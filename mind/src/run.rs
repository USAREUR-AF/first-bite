//! The capture loop: frame in, record out.

use crate::error::Error;
use crate::pipeline::{Pipeline, Skip};
use crate::source::{CaptureStats, FrameSource};
use chrono::Utc;
use datamodels::packets::PacketInfoWithParsedMessage;
use log::{debug, info, log_enabled, warn, Level};
use serde::Serialize;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Kind of a structured log line. Log shippers key on this.
#[derive(Serialize, Debug)]
pub enum MessageType {
    Misc,
    Packet,
    Telemetry,
    Heartbeat,
}

/// A structured log line: `{"message_type": ..., "message": ...}`.
#[derive(Serialize, Debug)]
pub struct LogMessage<'a, T: Serialize> {
    pub message_type: MessageType,
    pub message: &'a T,
}

/// Where records go besides the log.
pub trait RecordSink {
    fn publish(&mut self, record: &PacketInfoWithParsedMessage, json: &str);
}

impl<F: FnMut(&PacketInfoWithParsedMessage, &str)> RecordSink for F {
    fn publish(&mut self, record: &PacketInfoWithParsedMessage, json: &str) {
        self(record, json)
    }
}

/// Counts kept by the loop.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    pub frames: u64,
    pub records: u64,
    pub decoded: u64,
    pub skipped: u64,
    pub malformed: u64,
}

/// The file `--output` writes: one pretty-printed record after another.
pub struct OutputFile {
    writer: BufWriter<File>,
}

impl OutputFile {
    /// Create `completelog_<UTC time>.log` in the working directory.
    pub fn create() -> Result<Self, Error> {
        let path = format!("completelog_{}.log", Utc::now().format("%Y%m%d%H%M%S"));
        let file = create_private(&path).map_err(|source| Error::OutputFile {
            path: path.clone(),
            source,
        })?;
        info!("writing records to {path}");
        Ok(OutputFile {
            writer: BufWriter::new(file),
        })
    }

    fn write(&mut self, record: &PacketInfoWithParsedMessage) -> Result<(), Error> {
        serde_json::to_writer_pretty(&mut self.writer, record)?;
        self.writer.write_all(b"\n")?;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        Ok(self.writer.flush()?)
    }
}

/// Create or truncate `path` for writing. The file holds records, so on Unix
/// it is created readable by its owner and group only, whatever the umask
/// allows beyond that.
fn create_private(path: &str) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o640);
    }
    options.open(path)
}

/// Read frames until the source ends or fails, or `stop` is set.
///
/// A live source never ends by itself; setting `stop` (the process does so on
/// SIGINT and SIGTERM) ends the loop within one poll interval, after which the
/// output file is flushed and the loss counters are reported. A file source
/// returns the counts once the file is exhausted.
pub fn run(
    source: &mut dyn FrameSource,
    pipeline: &Pipeline,
    sink: &mut dyn RecordSink,
    mut output: Option<&mut OutputFile>,
    stats_interval: Option<Duration>,
    stop: &AtomicBool,
) -> Result<Stats, Error> {
    let mut stats = Stats::default();
    let mut loss = LossReport::new(stats_interval);
    while !stop.load(Ordering::Relaxed) {
        loss.maybe_report(source);
        let Some(frame) = source.next_frame()? else {
            if source.finished() {
                break;
            }
            // Nothing arrived within the poll interval; keep the output file
            // current while the link is quiet.
            if let Some(output) = output.as_deref_mut() {
                output.flush()?;
            }
            continue;
        };
        stats.frames += 1;
        let records = match pipeline.process_all(&frame) {
            Ok(records) => records,
            Err(Skip::NotTransport) => {
                stats.skipped += 1;
                continue;
            }
            Err(Skip::Malformed(reason)) => {
                stats.malformed += 1;
                debug!("malformed frame of {} bytes: {reason}", frame.data.len());
                continue;
            }
        };
        // A packet of several concatenated messages yields one record each.
        for record in records {
            stats.records += 1;
            if record.message.is_some() {
                stats.decoded += 1;
            }

            let json = serde_json::to_string(&record)?;
            if log_enabled!(Level::Info) {
                // The record is embedded as raw JSON rather than serialised twice.
                info!(r#"{{"message_type":"Packet","message":{json}}}"#);
            }
            sink.publish(&record, &json);
            if let Some(output) = output.as_deref_mut() {
                output.write(&record)?;
            }
        }
    }
    if let Some(output) = output {
        output.flush()?;
    }
    loss.report(source);
    if stats.malformed > 0 {
        warn!("{} malformed frames were dropped", stats.malformed);
    }
    Ok(stats)
}

/// Logs capture loss: periodically at info, and at warn whenever the number of
/// dropped frames has grown since the last report.
pub struct LossReport {
    interval: Option<Duration>,
    last: Instant,
    dropped_before: u64,
    /// For each interface the reading its next rate is counted from.
    counted_from: Option<Vec<Reading>>,
}

/// The frames an interface had received, and when that was read.
type Reading = (u64, Option<Instant>);

/// The shortest time a rate is given for: over a shorter one a few frames
/// would look like many.
const RATE_TIME: Duration = Duration::from_millis(500);

impl LossReport {
    /// One report each `interval`; `None` for none but those asked for with
    /// [`LossReport::report`].
    pub fn new(interval: Option<Duration>) -> Self {
        LossReport {
            interval,
            last: Instant::now(),
            dropped_before: 0,
            counted_from: None,
        }
    }

    /// Reports if the interval has passed since the last report. Called for
    /// each frame; the first call reads the counts the first rate starts at.
    pub fn maybe_report(&mut self, source: &mut dyn FrameSource) {
        if self.counted_from.is_none() {
            self.counted_from = Some(source.stats().iter().map(reading).collect());
        }
        if self
            .interval
            .is_some_and(|interval| self.last.elapsed() >= interval)
        {
            self.report(source);
        }
    }

    pub fn report(&mut self, source: &mut dyn FrameSource) {
        self.last = Instant::now();
        let all = source.stats();
        let dropped: u64 = all.iter().map(CaptureStats::dropped).sum();
        let from = self.counted_from.get_or_insert_with(Vec::new);
        from.resize(all.len(), (0, None));
        for (stats, from) in all.iter().zip(from) {
            let line = loss_line(stats, from);
            if dropped > self.dropped_before {
                warn!("{line}");
            } else {
                info!("{line}");
            }
        }
        self.dropped_before = dropped;
    }
}

fn reading(stats: &CaptureStats) -> Reading {
    (stats.received, stats.read_at)
}

/// The line for one interface. It ends with the rate between the reading
/// `from` and this one, which then takes its place. With several interfaces
/// the counts are read once a second by the capture threads, so there may be
/// no newer reading; the line then has no rate.
fn loss_line(stats: &CaptureStats, from: &mut Reading) -> String {
    let mut line = format!(
        "capture {}: {} seen by kernel, {} dropped by kernel, {} by interface, {} in queue",
        stats.device,
        stats.received,
        stats.kernel_dropped,
        stats.interface_dropped,
        stats.queue_dropped
    );
    match (from.1, stats.read_at) {
        (Some(before), Some(now)) => {
            let time = now.saturating_duration_since(before);
            if time >= RATE_TIME {
                let frames = stats.received.saturating_sub(from.0);
                let rate = frames as f64 / time.as_secs_f64();
                line.push_str(&format!("; {rate:.0} frames per second"));
                *from = reading(stats);
            }
        }
        (None, Some(_)) => *from = reading(stats),
        (_, None) => {}
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    const COUNTS: &str = " seen by kernel, 1 dropped by kernel, 2 by interface, 3 in queue";

    #[test]
    fn the_rate_is_between_two_readings_of_the_counters() {
        let start = Instant::now();
        let mut from = (0, None);
        // Read once a second, at 500 frames a second; reported a little
        // faster, so one report finds no new reading and one finds two.
        let mut report = |millis: u64, received: u64| {
            let stats = CaptureStats {
                device: "tap0".into(),
                received,
                kernel_dropped: 1,
                interface_dropped: 2,
                queue_dropped: 3,
                read_at: Some(start + Duration::from_millis(millis)),
            };
            let line = loss_line(&stats, &mut from);
            let counts = format!("capture tap0: {received}{COUNTS}");
            line.strip_prefix(&counts).expect("the counts").to_string()
        };
        assert_eq!(report(0, 100), ""); // where the first rate starts
        assert_eq!(report(1_000, 600), "; 500 frames per second");
        assert_eq!(report(1_000, 600), "");
        assert_eq!(report(3_000, 1_600), "; 500 frames per second");
        // At shutdown, just after the last line.
        assert_eq!(report(3_010, 1_605), "");
        assert_eq!(report(4_000, 2_100), "; 500 frames per second");
        // A link that went quiet.
        assert_eq!(report(5_000, 2_100), "; 0 frames per second");
    }

    #[test]
    fn counts_that_were_never_read_have_no_rate() {
        let stats = CaptureStats {
            device: "tap0".into(),
            ..CaptureStats::default()
        };
        assert!(loss_line(&stats, &mut (0, None)).ends_with("0 in queue"));
        let mut from = (7, Some(Instant::now()));
        assert!(loss_line(&stats, &mut from).ends_with("0 in queue"));
        assert_eq!(from.0, 7);
    }
}
