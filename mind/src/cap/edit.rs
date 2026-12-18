//! `mind cap edit`: copy a capture file record by record, with the changes
//! the options ask for. The behaviour follows the editcap manual page for
//! the options built here.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::time::Duration;

use capfile::{CompressedWriter, Compression, Format, PacketEdit, Reader, Record, Tracker, Writer};

use super::time::utc_compact;
use crate::cli::{CapEditOpt, CompressKind};

type Out = Writer<CompressedWriter<BufWriter<File>>>;

pub fn run(opt: &CapEditOpt) -> Result<(), String> {
    let input = File::open(&opt.input).map_err(|e| format!("{}: {e}", opt.input.display()))?;
    let reader =
        Reader::open(BufReader::new(input)).map_err(|e| format!("{}: {e}", opt.input.display()))?;
    if !opt.comment.is_empty() && reader.format() == Format::Pcap {
        return Err(format!(
            "{}: a pcap file holds no comments; --comment needs a pcapng file",
            opt.input.display()
        ));
    }
    // For a packet named twice, the last comment counts.
    let comments: BTreeMap<u64, &str> = opt.comment.iter().map(|(n, c)| (*n, c.as_str())).collect();
    let snaplen_or_shift = opt.snaplen.is_some() || opt.time_shift.is_some();

    let resized = changes_section_length(opt);
    let mut tracker = Tracker::default();
    let mut out = Output::new(opt);
    for record in reader {
        let mut record = record.map_err(|e| format!("{}: {e}", opt.input.display()))?;
        if resized {
            record = record.without_section_length();
        }
        let Some(packet) = tracker.add(&record) else {
            out.other(record, &tracker)?;
            continue;
        };
        let listed = opt
            .packets
            .iter()
            .any(|&(a, b)| (a..=b).contains(&packet.number));
        if listed != opt.keep {
            continue;
        }
        if let Some(t) = packet.time {
            if opt.from.is_some_and(|from| t < from) || opt.before.is_some_and(|before| t >= before)
            {
                continue;
            }
        }
        let time = match (packet.time, opt.time_shift) {
            (Some(t), Some(shift)) => Some(shift.apply(t).ok_or_else(|| {
                format!("packet {}: the shifted time is before 1970", packet.number)
            })?),
            (t, _) => t,
        };
        let mut record = if snaplen_or_shift {
            let edit = PacketEdit {
                snaplen: opt.snaplen,
                adjust_original: opt.adjust_original,
                time: opt.time_shift.and(time),
            };
            tracker
                .rewrite(&record, &edit)
                .map_err(|e| format!("packet {}: {e}", packet.number))?
        } else {
            record
        };
        if let Some(comment) = comments.get(&packet.number) {
            let mut list = if opt.keep_comments {
                record
                    .comments()
                    .map_err(|e| format!("packet {}: {e}", packet.number))?
            } else {
                Vec::new()
            };
            list.push(comment.to_string());
            let refs: Vec<&str> = list.iter().map(String::as_str).collect();
            record = record
                .with_comments(&refs)
                .map_err(|e| format!("packet {}: {e}", packet.number))?;
        }
        out.packet(&record, time, &tracker)?;
    }
    out.finish()
}

/// Whether an option can make a section longer or shorter than its header
/// says. The options are all named here so that a new one has to be placed.
fn changes_section_length(opt: &CapEditOpt) -> bool {
    let CapEditOpt {
        packets,
        keep,
        from,
        before,
        snaplen,
        comment,
        split_packets,
        split_seconds,
        // These replace fields by others of the same size, or go with an
        // option above, or change the file around the records.
        input: _,
        output: _,
        adjust_original: _,
        time_shift: _,
        keep_comments: _,
        compress: _,
    } = opt;
    !packets.is_empty()
        || *keep
        || from.is_some()
        || before.is_some()
        || snaplen.is_some()
        || !comment.is_empty()
        || split_packets.is_some()
        || split_seconds.is_some()
}

/// Whether both paths lead to one regular file, through links as well.
/// False when either does not exist.
fn same_file(a: &Path, b: &Path) -> bool {
    let (Ok(ma), Ok(mb)) = (std::fs::metadata(a), std::fs::metadata(b)) else {
        return false;
    };
    if !ma.is_file() || !mb.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (ma.dev(), ma.ino()) == (mb.dev(), mb.ino())
    }
    #[cfg(not(unix))]
    {
        matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b)
    }
}

/// The output file, or the series of them when the output is split.
struct Output {
    input: PathBuf,
    base: PathBuf,
    compression: Compression,
    split_packets: Option<u64>,
    split_seconds: Option<Duration>,
    writer: Option<Out>,
    files: u64,
    in_file: u64,
    interval_start: Option<Duration>,
    /// Records that are neither headers nor packets, read while no split
    /// file is open; they go into the next file after its headers.
    pending: Vec<Record>,
}

impl Output {
    fn new(opt: &CapEditOpt) -> Output {
        Output {
            input: opt.input.clone(),
            base: opt.output.clone(),
            compression: match opt.compress {
                CompressKind::None => Compression::None,
                CompressKind::Gzip => Compression::Gzip,
                CompressKind::Zstd => Compression::Zstd,
                CompressKind::Lz4 => Compression::Lz4,
            },
            split_packets: opt.split_packets,
            split_seconds: opt.split_seconds,
            writer: None,
            files: 0,
            in_file: 0,
            interval_start: None,
            pending: Vec::new(),
        }
    }

    fn split(&self) -> bool {
        self.split_packets.is_some() || self.split_seconds.is_some()
    }

    /// A record that is not a packet: written where it falls, or, between
    /// split files, kept for the next one.
    fn other(&mut self, record: Record, tracker: &Tracker) -> Result<(), String> {
        if !self.split() && self.writer.is_none() {
            let path = self.base.clone();
            self.open(&path)?;
        }
        match &mut self.writer {
            Some(w) => w.write(&record).map_err(|e| write_error(&self.base, e)),
            None => {
                let is_header = tracker
                    .headers()
                    .iter()
                    .any(|h| h.bytes() == record.bytes());
                if !is_header {
                    self.pending.push(record);
                }
                Ok(())
            }
        }
    }

    fn packet(
        &mut self,
        record: &Record,
        time: Option<Duration>,
        tracker: &Tracker,
    ) -> Result<(), String> {
        if self.split() {
            let next = match (self.split_packets, self.split_seconds) {
                _ if self.writer.is_none() => true,
                (Some(n), _) => self.in_file >= n,
                (_, Some(interval)) => match (time, self.interval_start) {
                    (Some(t), Some(start)) => t >= start + interval,
                    _ => false,
                },
                _ => false,
            };
            if next {
                self.next_file(time, tracker)?;
            }
            if self.interval_start.is_none() {
                self.interval_start = time;
            }
        }
        let w = self
            .writer
            .as_mut()
            .expect("a file is open before a packet");
        w.write(record).map_err(|e| write_error(&self.base, e))?;
        self.in_file += 1;
        Ok(())
    }

    fn next_file(&mut self, time: Option<Duration>, tracker: &Tracker) -> Result<(), String> {
        self.close()?;
        if let (Some(interval), Some(t)) = (self.split_seconds, time) {
            let start = match self.interval_start {
                None => t,
                // The start of the interval that holds t.
                Some(start) => {
                    let step = interval.as_nanos();
                    let into = (t - start).as_nanos() / step * step;
                    start + Duration::from_nanos(u64::try_from(into).unwrap_or(u64::MAX))
                }
            };
            self.interval_start = Some(start);
        }
        let path = numbered(&self.base, self.files, time);
        self.files += 1;
        self.in_file = 0;
        self.open(&path)?;
        let w = self.writer.as_mut().expect("just opened");
        for h in tracker.headers() {
            w.write(h).map_err(|e| write_error(&path, e))?;
        }
        for r in self.pending.drain(..) {
            w.write(&r).map_err(|e| write_error(&path, e))?;
        }
        Ok(())
    }

    fn open(&mut self, path: &Path) -> Result<(), String> {
        // Creating the file would empty the input before it has been read.
        if same_file(&self.input, path) {
            return Err(format!(
                "{}: the output is the input file; name another file",
                path.display()
            ));
        }
        let file = File::create(path).map_err(|e| format!("{}: {e}", path.display()))?;
        self.writer = Some(Writer::new(CompressedWriter::new(
            BufWriter::new(file),
            self.compression,
        )));
        Ok(())
    }

    fn close(&mut self) -> Result<(), String> {
        if let Some(w) = self.writer.take() {
            let mut file = w
                .into_inner()
                .finish()
                .map_err(|e| write_error(&self.base, e))?;
            std::io::Write::flush(&mut file)
                .map_err(|e| format!("{}: {e}", self.base.display()))?;
        }
        Ok(())
    }

    fn finish(mut self) -> Result<(), String> {
        self.close()
    }
}

fn write_error(path: &Path, e: capfile::Error) -> String {
    format!("{}: {e}", path.display())
}

/// `dir/name_NNNNN_YYYYmmddHHMMSS.ext` for `dir/name.ext`; the time is left
/// out when the first packet has none.
fn numbered(base: &Path, n: u64, time: Option<Duration>) -> PathBuf {
    let name = base
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name.as_str(), ""),
    };
    let stamp = time
        .map(|t| format!("_{}", utc_compact(t)))
        .unwrap_or_default();
    base.with_file_name(format!("{stem}_{n:05}{stamp}{ext}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_files_are_named_before_the_extension() {
        let t = Some(Duration::new(1_772_625_600, 5));
        assert_eq!(
            numbered(Path::new("/d/out.pcapng"), 0, t),
            PathBuf::from("/d/out_00000_20260304120000.pcapng")
        );
        assert_eq!(
            numbered(Path::new("out.pcapng.gz"), 12, None),
            PathBuf::from("out.pcapng_00012.gz")
        );
        assert_eq!(
            numbered(Path::new("out"), 1, None),
            PathBuf::from("out_00001")
        );
        assert_eq!(
            numbered(Path::new(".hidden"), 1, None),
            PathBuf::from(".hidden_00001")
        );
    }
}
