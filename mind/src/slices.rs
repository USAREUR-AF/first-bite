//! Capture to rotating capture files ("slices") and publish each finished
//! slice.
//!
//! Every frame `mind` reads, after the BPF filter, is written to the current
//! slice under `--pcap-dir`. A slice is closed when it has covered
//! `--pcap-slice-seconds` or would pass `--pcap-slice-mb`, and the newest
//! `--pcap-keep` finished slices are kept; older ones are deleted. A slice
//! being written ends in `.part` and is renamed when it is closed, so nothing
//! reads a half-written file. Slices are pcap files unless
//! `--pcap-format` and `--pcap-compress` say otherwise.
//!
//! With `--pcap-publish`, each finished slice is sent with an HTTP `PUT` to
//! `<url>/<key>`, the REST interface of a Zenoh router (a local island), with
//! the content type [`content_type`] gives. A failed `PUT` is retried with
//! a doubling wait; a slice that still fails stays on disk, in the ring.

use crate::cap::output;
use crate::cli::{CaptureFormat, CompressKind};
use crate::source::{CaptureStats, Frame, FrameSource, LinkType, SourceError};
use capfile::pcap_file::pcap::PcapTsResolution;
use capfile::{CompressedWriter, NewCapture, NewInterface, NewPacket, Record, ToPcap, Writer};
use chrono::{DateTime, Utc};
use log::{info, warn};
use std::fs::{self, File};
use std::io::{self, BufWriter};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The content type of a published pcap slice.
pub const PCAP_CONTENT_TYPE: &str = "application/vnd.tcpdump.pcap";
/// The snapshot length of each interface: frames are written whole.
const SNAPLEN: u32 = 262_144;
const PART: &str = ".part";
/// How long after it was captured a frame may reach the slices: it waits in
/// the kernel's buffer, and in the queue when there are several interfaces.
const LATE_FRAMES: Duration = Duration::from_secs(1);

/// How slices are cut and how many are kept.
#[derive(Debug, Clone)]
pub struct SliceOptions {
    pub dir: PathBuf,
    /// File names are `<prefix>-<UTC time>-<sequence>.pcap`, or with the
    /// endings of `format` and `compress`.
    pub prefix: String,
    /// Close a slice once it has covered this long. `None`: no time limit.
    pub seconds: Option<u64>,
    /// Close it where the UTC clock passes a multiple of `seconds` instead.
    pub aligned: bool,
    /// Close a slice once it holds this many frames. `None`: no limit.
    pub packets: Option<u64>,
    /// Close a slice before it would pass this many bytes, counted before
    /// compression. `None`: no limit.
    pub max_bytes: Option<u64>,
    /// Finished slices kept on disk; older ones are deleted.
    pub keep: usize,
    /// Open no slice after this many. `None`: no limit.
    pub stop_after: Option<u64>,
    pub format: CaptureFormat,
    pub compress: CompressKind,
    /// What a pcapng slice says of itself; pcap keeps none of it.
    pub notes: Notes,
}

/// What each pcapng slice says of the capture.
#[derive(Debug, Clone, Default)]
pub struct Notes {
    pub comments: Vec<String>,
    /// Interface names and their descriptions.
    pub descriptions: Vec<(String, String)>,
    /// The filter expression the frames were captured with.
    pub filter: Option<String>,
}

impl Notes {
    fn interface<'a>(&'a self, frame: &Frame<'a>) -> NewInterface<'a> {
        let described = |name: &str| {
            let mut all = self.descriptions.iter();
            all.find(|(n, _)| n == name).map(|(_, d)| d.as_str())
        };
        NewInterface {
            link_type: network(frame.link),
            snaplen: SNAPLEN,
            name: frame.interface,
            description: frame.interface.and_then(described),
            filter: self.filter.as_deref(),
        }
    }
}

struct OpenSlice {
    file: output::Out,
    records: Records,
    part: PathBuf,
    path: PathBuf,
    started: SystemTime,
    bytes: u64,
    link: LinkType,
    frames: u64,
}

/// Makes the records of one slice from its frames.
struct Records {
    new: NewCapture,
    to_pcap: Option<ToPcap>,
    /// The interfaces described, by number.
    interfaces: Vec<(Option<String>, LinkType)>,
}

impl Records {
    /// For a file that starts with `frame`, and the records that come before
    /// its packets.
    fn new(
        format: CaptureFormat,
        notes: &Notes,
        frame: &Frame<'_>,
    ) -> Result<(Self, Vec<Record>), capfile::Error> {
        let (new, mut described) = NewCapture::new(&notes.interface(frame))?;
        if !notes.comments.is_empty() {
            let comments: Vec<&str> = notes.comments.iter().map(String::as_str).collect();
            described[0] = described[0].with_comments(&comments)?;
        }
        let mut records = Records {
            new,
            to_pcap: match format {
                CaptureFormat::Pcapng => None,
                CaptureFormat::Pcap => Some(ToPcap::new(PcapTsResolution::MicroSecond)),
                CaptureFormat::PcapNano => Some(ToPcap::new(PcapTsResolution::NanoSecond)),
            },
            interfaces: vec![(frame.interface.map(String::from), frame.link)],
        };
        let mut head = Vec::new();
        for r in described {
            head.extend(records.converted(r)?);
        }
        if let Some(convert) = &mut records.to_pcap {
            head.extend(convert.header()?);
        }
        Ok((records, head))
    }

    /// The records that `frame` adds to the file.
    fn add(&mut self, notes: &Notes, frame: &Frame<'_>) -> Result<Vec<Record>, capfile::Error> {
        let mut records = Vec::new();
        let known = self
            .interfaces
            .iter()
            .position(|(name, link)| name.as_deref() == frame.interface && *link == frame.link);
        let interface = match known {
            Some(n) => n as u32,
            None => {
                let (n, r) = self.new.interface(&notes.interface(frame))?;
                self.interfaces
                    .push((frame.interface.map(String::from), frame.link));
                records.extend(self.converted(r)?);
                n
            }
        };
        let time = frame.timestamp.duration_since(UNIX_EPOCH);
        let packet = self.new.packet(&NewPacket {
            time: time.unwrap_or_default(),
            data: frame.data,
            original_len: Some(frame.original_len),
            interface,
            ..Default::default()
        })?;
        records.extend(self.converted(packet)?);
        Ok(records)
    }

    fn converted(&mut self, r: Record) -> Result<Vec<Record>, capfile::Error> {
        match &mut self.to_pcap {
            None => Ok(vec![r]),
            Some(convert) => convert.add(&r),
        }
    }
}

fn io_error(e: capfile::Error) -> io::Error {
    match e {
        capfile::Error::Io(e) => e,
        e => io::Error::other(e),
    }
}

/// Writes frames to the current slice and rotates.
pub struct SliceWriter {
    options: SliceOptions,
    current: Option<OpenSlice>,
    sequence: u64,
    /// Slices finished.
    closed: u64,
    finished: Option<Sender<PathBuf>>,
}

fn network(link: LinkType) -> u32 {
    match link {
        LinkType::Ethernet => 1,
        LinkType::RawIp => 101,
        LinkType::LinuxSll => 113,
        LinkType::LinuxSll2 => 276,
    }
}

impl SliceOptions {
    /// Whether a slice started at `started` has covered its time by `now`.
    fn covered(&self, started: SystemTime, now: SystemTime) -> bool {
        let Some(seconds) = self.seconds.filter(|&s| s > 0) else {
            return false;
        };
        if self.aligned {
            let interval = |t: SystemTime| {
                let since = t.duration_since(UNIX_EPOCH).unwrap_or_default();
                since.as_secs() / seconds
            };
            return interval(now) > interval(started);
        }
        now.duration_since(started)
            .is_ok_and(|age| age >= Duration::from_secs(seconds))
    }
}

impl OpenSlice {
    /// Writes the records of one frame.
    fn write(&mut self, records: &[Record]) -> io::Result<()> {
        for r in records {
            self.file.write(r).map_err(io_error)?;
        }
        self.bytes += size(records);
        self.frames += 1;
        Ok(())
    }
}

fn size(records: &[Record]) -> u64 {
    records.iter().map(|r| r.bytes().len() as u64).sum()
}

impl SliceWriter {
    /// Create the directory if needed. `finished` receives the path of every
    /// slice that is closed, for a publisher.
    pub fn new(options: SliceOptions, finished: Option<Sender<PathBuf>>) -> io::Result<Self> {
        fs::create_dir_all(&options.dir)?;
        Ok(SliceWriter {
            options,
            current: None,
            sequence: 0,
            closed: 0,
            finished,
        })
    }

    pub fn options(&self) -> &SliceOptions {
        &self.options
    }

    /// Write one frame, opening or rotating the slice first when needed. A
    /// slice is cut by the frames' own timestamps, so a replayed file is cut
    /// the same way every time. False if the frame is in no slice, because
    /// the last one it may write is finished.
    pub fn write(&mut self, frame: &Frame<'_>) -> io::Result<bool> {
        if let Some(open) = &self.current {
            let too_old = self.options.covered(open.started, frame.timestamp);
            // A pcap file holds one link type.
            let other_link = open.link != frame.link && open.records.to_pcap.is_some();
            if too_old || other_link {
                self.finish()?;
            }
        }
        if let Some(open) = &mut self.current {
            let records = open
                .records
                .add(&self.options.notes, frame)
                .map_err(io_error)?;
            let full = self
                .options
                .max_bytes
                .is_some_and(|max| open.bytes + size(&records) > max);
            if !full {
                open.write(&records)?;
                self.close_if_full()?;
                return Ok(true);
            }
            self.finish()?;
        }
        if self.done() {
            return Ok(false);
        }
        let mut open = self.open(frame)?;
        let written = open
            .records
            .add(&self.options.notes, frame)
            .map_err(io_error)
            .and_then(|records| open.write(&records));
        // Kept after an error too, so the next frame goes to the same file.
        self.current = Some(open);
        written?;
        self.close_if_full()?;
        Ok(true)
    }

    /// Closes the slice once it holds all the frames it may.
    fn close_if_full(&mut self) -> io::Result<()> {
        let full = |open: &OpenSlice| self.options.packets.is_some_and(|n| open.frames >= n);
        if self.current.as_ref().is_some_and(full) {
            self.finish()?;
        }
        Ok(())
    }

    /// Whether every slice it may write is finished.
    pub fn done(&self) -> bool {
        self.current.is_none()
            && self
                .options
                .stop_after
                .is_some_and(|most| self.closed >= most)
    }

    /// Close the slice if it has covered its time by `now`, so a quiet link
    /// still yields finished slices.
    ///
    /// An aligned slice is given [`LATE_FRAMES`] more: a frame from before
    /// the boundary can still be on its way, and would open a slice of its
    /// own for the time that is over. The first frame after the boundary
    /// closes the slice at once.
    pub fn tick(&mut self, now: SystemTime) -> io::Result<()> {
        let now = if self.options.aligned {
            now.checked_sub(LATE_FRAMES).unwrap_or(UNIX_EPOCH)
        } else {
            now
        };
        let due = |open: &OpenSlice| self.options.covered(open.started, now);
        if self.current.as_ref().is_some_and(due) {
            self.finish()?;
        }
        Ok(())
    }

    fn open(&mut self, frame: &Frame<'_>) -> io::Result<OpenSlice> {
        let (records, head) =
            Records::new(self.options.format, &self.options.notes, frame).map_err(io_error)?;
        self.sequence += 1;
        let time: DateTime<Utc> = frame.timestamp.into();
        let name = format!(
            "{}-{}-{:06}{}{}",
            self.options.prefix,
            time.format("%Y%m%dT%H%M%SZ"),
            self.sequence,
            match self.options.format {
                CaptureFormat::Pcap | CaptureFormat::PcapNano => ".pcap",
                CaptureFormat::Pcapng => ".pcapng",
            },
            match self.options.compress {
                CompressKind::None => "",
                CompressKind::Gzip => ".gz",
                CompressKind::Zstd => ".zst",
                CompressKind::Lz4 => ".lz4",
            }
        );
        let path = self.options.dir.join(&name);
        let part = self.options.dir.join(format!("{name}{PART}"));
        let file = BufWriter::new(File::create(&part)?);
        let compression = output::compression(self.options.compress);
        let mut file = Writer::new(CompressedWriter::new(file, compression));
        for r in &head {
            file.write(r).map_err(io_error)?;
        }
        Ok(OpenSlice {
            file,
            records,
            part,
            path,
            started: frame.timestamp,
            bytes: size(&head),
            link: frame.link,
            frames: 0,
        })
    }

    /// Close the current slice, hand it to the publisher and trim the ring.
    pub fn finish(&mut self) -> io::Result<()> {
        let Some(open) = self.current.take() else {
            return Ok(());
        };
        // Closed before it is renamed.
        drop(
            open.file
                .into_inner()
                .finish()
                .map_err(io_error)?
                .into_inner()?,
        );
        fs::rename(&open.part, &open.path)?;
        self.closed += 1;
        info!(
            "pcap slice {} closed: {} frames, {} bytes",
            open.path.display(),
            open.frames,
            open.bytes
        );
        if let Some(finished) = &self.finished {
            // A publisher that has stopped leaves the slice on disk.
            let _ = finished.send(open.path.clone());
        }
        self.prune()
    }

    /// Delete the oldest finished slices beyond `keep`.
    fn prune(&self) -> io::Result<()> {
        let mut finished = finished_slices(&self.options.dir, &self.options.prefix)?;
        if finished.len() > self.options.keep {
            let excess = finished.len() - self.options.keep;
            for path in finished.drain(..excess) {
                if let Err(e) = fs::remove_file(&path) {
                    warn!("cannot delete old pcap slice {}: {e}", path.display());
                }
            }
        }
        Ok(())
    }
}

impl Drop for SliceWriter {
    fn drop(&mut self) {
        if let Err(e) = self.finish() {
            warn!("cannot close the last pcap slice: {e}");
        }
    }
}

/// The endings of finished slices, in every format.
pub(crate) const ENDINGS: [&str; 8] = [
    ".pcap",
    ".pcap.gz",
    ".pcap.zst",
    ".pcap.lz4",
    ".pcapng",
    ".pcapng.gz",
    ".pcapng.zst",
    ".pcapng.lz4",
];

/// Finished slices of `prefix` in `dir`, in any format, oldest first.
pub fn finished_slices(dir: &Path, prefix: &str) -> io::Result<Vec<PathBuf>> {
    let mut found: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_prefix(prefix)?.strip_prefix('-'))
                .is_some_and(is_slice)
        })
        .collect();
    found.sort();
    Ok(found)
}

/// Whether `rest`, a file name after its prefix, is a slice's:
/// `20260304T120000Z-000001.pcap`, or with another ending.
pub(crate) fn is_slice(rest: &str) -> bool {
    let digits = |s: &str, at_least| s.len() >= at_least && s.bytes().all(|b| b.is_ascii_digit());
    let parts = || {
        let (time, rest) = rest.split_once("Z-")?;
        let (day, time) = time.split_once('T')?;
        let (number, _) = rest.split_once('.')?;
        let ending = &rest[number.len()..];
        Some(digits(day, 8) && digits(time, 6) && digits(number, 6) && ENDINGS.contains(&ending))
    };
    parts().unwrap_or(false)
}

/// The content type a slice is published with, by its file name. Neither
/// pcapng nor LZ4 has a registered one; a reader knows both by their first
/// bytes.
pub fn content_type(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()) {
        Some("pcap") => PCAP_CONTENT_TYPE,
        Some("gz") => "application/gzip",
        Some("zst") => "application/zstd",
        _ => "application/octet-stream",
    }
}

/// A frame source that also writes every frame it yields to a slice. The
/// last slice is closed when the source is dropped, or by [`TeeSource::finish`].
pub struct TeeSource {
    inner: Box<dyn FrameSource>,
    writer: SliceWriter,
    failed: bool,
}

impl TeeSource {
    pub fn new(inner: Box<dyn FrameSource>, writer: SliceWriter) -> Self {
        TeeSource {
            inner,
            writer,
            failed: false,
        }
    }

    /// Close the last slice.
    pub fn finish(mut self) -> io::Result<()> {
        self.writer.finish()
    }
}

impl FrameSource for TeeSource {
    fn next_frame(&mut self) -> Result<Option<Frame<'_>>, SourceError> {
        // The frame borrows `inner`; it is written through split borrows of
        // the other fields before it is returned.
        let TeeSource {
            inner,
            writer,
            failed,
        } = self;
        if writer.done() {
            return Ok(None);
        }
        let frame = inner.next_frame()?;
        // A full disk must not stop decoding: a write error is reported once
        // and slices are tried again with the next frame.
        let result = match &frame {
            Some(frame) => writer.write(frame),
            None => writer.tick(SystemTime::now()).map(|()| true),
        };
        match result {
            Err(e) if !*failed => {
                warn!(
                    "cannot write pcap slice under {}: {e}",
                    writer.options().dir.display()
                );
                *failed = true;
            }
            Err(_) => {}
            Ok(written) => {
                *failed = false;
                // The source ends with the last slice.
                if !written {
                    return Ok(None);
                }
            }
        }
        Ok(frame)
    }

    fn finished(&self) -> bool {
        self.writer.done() || self.inner.finished()
    }

    fn describe(&self) -> String {
        format!(
            "{}, writing pcap slices to {}",
            self.inner.describe(),
            self.writer.options().dir.display()
        )
    }

    fn stats(&mut self) -> Vec<CaptureStats> {
        self.inner.stats()
    }
}

/// Where and how finished slices are published.
#[derive(Debug, Clone)]
pub struct PublishOptions {
    /// Base URL of the Zenoh REST interface, `http://host:port`.
    pub url: String,
    /// Zenoh key expression the slice is put on.
    pub key: String,
    /// Attempts after the first.
    pub retries: u32,
    /// Wait before the first retry; doubled for each one after.
    pub first_wait: Duration,
}

/// `key` with `{host}` replaced by this machine's host name.
pub fn expand_key(key: &str) -> String {
    if !key.contains("{host}") {
        return key.to_string();
    }
    key.replace("{host}", &host_name())
}

fn host_name() -> String {
    fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .or_else(|| {
            std::process::Command::new("hostname")
                .output()
                .ok()
                .and_then(|out| String::from_utf8(out.stdout).ok())
        })
        .or_else(|| std::env::var("HOSTNAME").ok())
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "unknown-host".to_string())
}

/// Check the publish settings before capture starts.
pub fn check_publish(options: &PublishOptions) -> Result<(), String> {
    let url =
        reqwest::Url::parse(&options.url).map_err(|_| "--pcap-publish is not a URL".to_string())?;
    if url.scheme() != "http" {
        return Err(
            "--pcap-publish takes an http:// URL: the REST port of the local Zenoh island"
                .to_string(),
        );
    }
    if options.key.is_empty() || options.key.starts_with('/') || options.key.ends_with('/') {
        return Err("--pcap-key must be a key expression such as sensor/pcap/{host}".to_string());
    }
    Ok(())
}

/// Sends finished slices from a background thread.
pub struct SlicePublisher {
    sender: Option<Sender<PathBuf>>,
    handle: Option<JoinHandle<PublishCounts>>,
}

/// What the publisher did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PublishCounts {
    pub published: u64,
    pub failed: u64,
}

impl SlicePublisher {
    pub fn spawn(options: PublishOptions) -> Result<Self, String> {
        check_publish(&options)?;
        // The HTTP client needs the process's crypto provider even for plain
        // HTTP; `mind` installs it at start, and this call returns that one.
        static ACTIVATED: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();
        ACTIVATED
            .get_or_init(|| {
                flow::security::activate()
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            })
            .clone()
            .map_err(|e| format!("pcap publisher: {e}"))?;
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(30))
            // A slice goes to the address given and nowhere else.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("pcap publisher: {e}"))?;
        let (sender, receiver) = mpsc::channel();
        let handle = thread::spawn(move || publish_loop(&client, &options, &receiver));
        Ok(SlicePublisher {
            sender: Some(sender),
            handle: Some(handle),
        })
    }

    /// The sender a [`SliceWriter`] hands finished slices to.
    pub fn sender(&self) -> Sender<PathBuf> {
        self.sender.clone().expect("present until finish")
    }

    /// Stop taking slices, wait up to `timeout` for the queue to be sent.
    /// `None` if the thread did not finish in time.
    pub fn finish(mut self, timeout: Duration) -> Option<PublishCounts> {
        self.sender.take();
        let handle = self.handle.take()?;
        let deadline = Instant::now() + timeout;
        while !handle.is_finished() {
            if Instant::now() >= deadline {
                return None;
            }
            thread::sleep(Duration::from_millis(20));
        }
        handle.join().ok()
    }
}

fn publish_loop(
    client: &reqwest::blocking::Client,
    options: &PublishOptions,
    receiver: &Receiver<PathBuf>,
) -> PublishCounts {
    let url = format!("{}/{}", options.url.trim_end_matches('/'), options.key);
    let mut counts = PublishCounts::default();
    for path in receiver {
        let body = match fs::read(&path) {
            Ok(body) => body,
            Err(e) => {
                warn!("pcap slice {} not published: {e}", path.display());
                counts.failed += 1;
                continue;
            }
        };
        let mut wait = options.first_wait;
        let mut attempt = 0;
        loop {
            let outcome = client
                .put(&url)
                .header(reqwest::header::CONTENT_TYPE, content_type(&path))
                .body(body.clone())
                .send()
                .map_err(|e| e.without_url().to_string())
                .and_then(|response| {
                    let status = response.status();
                    if status.is_success() {
                        Ok(())
                    } else {
                        Err(format!("HTTP {status}"))
                    }
                });
            match outcome {
                Ok(()) => {
                    info!(
                        "pcap slice {} published to key {} ({} bytes)",
                        path.display(),
                        options.key,
                        body.len()
                    );
                    counts.published += 1;
                    break;
                }
                Err(reason) if attempt < options.retries => {
                    warn!(
                        "pcap slice {} not published ({reason}); retrying in {wait:?}",
                        path.display()
                    );
                    thread::sleep(wait);
                    wait = wait.saturating_mul(2);
                    attempt += 1;
                }
                Err(reason) => {
                    warn!(
                        "pcap slice {} not published after {} attempts ({reason}); it stays on disk",
                        path.display(),
                        attempt + 1
                    );
                    counts.failed += 1;
                    break;
                }
            }
        }
    }
    counts
}
