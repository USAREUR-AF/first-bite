//! `mind cap edit`: copy a capture file record by record, with the changes
//! the options ask for. The behaviour follows the editcap manual page for
//! the options built here.

use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::time::Duration;

use capfile::pcap_file::pcap::PcapTsResolution;
use capfile::pcap_file::pcapng::Block;
use capfile::{
    CompressedWriter, Compression, Format, PacketEdit, Reader, Record, ToPcap, ToPcapNg, Tracker,
    View, Writer,
};
use sha2::{Digest, Sha256};

use super::time::utc_compact;
use crate::cli::{CapEditOpt, CaptureFormat, CompressKind};

type Out = Writer<CompressedWriter<BufWriter<File>>>;

pub fn run(opt: &CapEditOpt) -> Result<(), String> {
    let input = File::open(&opt.input).map_err(|e| format!("{}: {e}", opt.input.display()))?;
    let reader =
        Reader::open(BufReader::new(input)).map_err(|e| format!("{}: {e}", opt.input.display()))?;
    let writes_pcap = match opt.format {
        None => reader.format() == Format::Pcap,
        Some(CaptureFormat::Pcap | CaptureFormat::PcapNano) => true,
        Some(CaptureFormat::Pcapng) => false,
    };
    if !opt.comment.is_empty() && writes_pcap {
        return Err(format!(
            "{}: a pcap file holds no comments; --comment needs pcapng, the input's format or --format pcapng",
            opt.output.display()
        ));
    }
    // For a packet named twice, the last comment or time counts.
    let comments: BTreeMap<u64, &str> = opt.comment.iter().map(|(n, c)| (*n, c.as_str())).collect();
    let set_times: BTreeMap<u64, Duration> = opt.set_time.iter().copied().collect();
    let chop_start = one_chop(opt, false)?;
    let chop_end = one_chop(opt, true)?;
    let mut dedup = Dedup::new(opt);
    let mut previous_time: Option<Duration> = None;

    let resized = changes_section_length(opt);
    let mut tracker = Tracker::default();
    let mut out = Output::new(opt);
    // To pcapng on the way in, so every edit works on pcapng records; to pcap
    // on the way out, so only the packets written have to fit.
    let mut to_pcapng = (opt.format == Some(CaptureFormat::Pcapng)).then(ToPcapNg::default);
    let records = reader.flat_map(|record| {
        let converted = match (record, &mut to_pcapng) {
            (Ok(r), Some(convert)) => convert.add(&r),
            (record, _) => record.map(|r| vec![r]),
        };
        match converted {
            Ok(records) => records.into_iter().map(Ok).collect(),
            Err(e) => vec![Err(e)],
        }
    });
    for record in records {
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
        let data = packet_data(&record);
        if let Some(data) = data {
            if dedup.is_duplicate(data, packet.time) {
                continue;
            }
        }
        let mut time = match (packet.time, opt.time_shift) {
            (Some(t), Some(shift)) => Some(shift.apply(t).ok_or_else(|| {
                format!("packet {}: the shifted time is before 1970", packet.number)
            })?),
            (t, _) => t,
        };
        if let Some(t) = set_times.get(&packet.number) {
            time = Some(*t);
        }
        if let (Some(strict), Some(t), Some(previous)) = (opt.strict_order, time, previous_time) {
            if strict.negative || t < previous {
                time = Some(previous + strict.by);
            }
        }
        previous_time = time.or(previous_time);
        let edit = PacketEdit {
            chop_start,
            chop_end,
            snaplen: opt.snaplen,
            adjust_original: opt.adjust_original,
            time: if time != packet.time { time } else { None },
        };
        let changes = edit.chop_start.is_some()
            || edit.chop_end.is_some()
            || edit.snaplen.is_some()
            || edit.time.is_some();
        let mut record = if changes {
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
        out.packet(&record, packet.number, time, &tracker)?;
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
        dedup,
        dedup_window,
        dedup_seconds,
        chop,
        comment,
        split_packets,
        split_seconds,
        // These replace fields by others of the same size, or go with an
        // option above, or change the file around the records.
        input: _,
        output: _,
        adjust_original: _,
        dedup_ignore: _,
        strict_order: _,
        set_time: _,
        link_type: _,
        format: _,
        time_shift: _,
        keep_comments: _,
        compress: _,
    } = opt;
    !packets.is_empty()
        || *keep
        || from.is_some()
        || before.is_some()
        || snaplen.is_some()
        || *dedup
        || dedup_window.is_some()
        || dedup_seconds.is_some()
        || !chop.is_empty()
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
    link_type: Option<u32>,
    to_pcap: Option<ToPcap>,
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
            link_type: opt.link_type,
            to_pcap: match opt.format {
                Some(CaptureFormat::Pcap) => Some(ToPcap::new(PcapTsResolution::MicroSecond)),
                Some(CaptureFormat::PcapNano) => Some(ToPcap::new(PcapTsResolution::NanoSecond)),
                Some(CaptureFormat::Pcapng) | None => None,
            },
        }
    }

    /// A pcap header or interface description with the --link-type value.
    fn relink(&self, r: &Record) -> Result<Record, String> {
        match (self.link_type, r.view()) {
            (Some(t), View::PcapHeader(_) | View::Block(Block::InterfaceDescription(_))) => {
                r.with_link_type(t).map_err(|e| e.to_string())
            }
            _ => Ok(r.clone()),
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
        // The tracker holds the headers for the next file, as they were read.
        let is_header = tracker
            .headers()
            .iter()
            .any(|h| h.bytes() == record.bytes());
        let record = self.relink(&record)?;
        if let Some(convert) = &mut self.to_pcap {
            // The header comes with the first packet; pcap holds no other
            // block.
            convert
                .add(&record)
                .map_err(|e| write_error(&self.base, e))?;
            return Ok(());
        }
        match &mut self.writer {
            Some(w) => w.write(&record).map_err(|e| write_error(&self.base, e)),
            None => {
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
        number: u64,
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
        match &mut self.to_pcap {
            Some(convert) => {
                let records = convert
                    .add(record)
                    .map_err(|e| format!("packet {number}: {e}"))?;
                for r in &records {
                    w.write(r).map_err(|e| write_error(&self.base, e))?;
                }
            }
            None => w.write(record).map_err(|e| write_error(&self.base, e))?,
        }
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
        let headers = tracker
            .headers()
            .iter()
            .map(|h| self.relink(h))
            .collect::<Result<Vec<_>, _>>()?;
        self.open(&path)?;
        if let Some(convert) = &mut self.to_pcap {
            convert.restart();
            return Ok(());
        }
        let w = self.writer.as_mut().expect("just opened");
        for h in &headers {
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
        // A pcap file that got no packet still needs its header.
        if let (Some(convert), Some(w)) = (&mut self.to_pcap, &mut self.writer) {
            if let Some(header) = convert.header().map_err(|e| write_error(&self.base, e))? {
                w.write(&header).map_err(|e| write_error(&self.base, e))?;
            }
        }
        self.close()
    }
}

/// The bytes a packet captured, if its record parsed.
fn packet_data(r: &Record) -> Option<&[u8]> {
    match r.view() {
        View::PcapPacket(p) => Some(&p.data),
        View::Block(Block::EnhancedPacket(p)) => Some(&p.data),
        View::Block(Block::SimplePacket(p)) => Some(&p.data),
        View::Block(Block::Packet(p)) => Some(&p.data),
        _ => None,
    }
}

/// The one --chop from the start, or from the end.
fn one_chop(opt: &CapEditOpt, from_end: bool) -> Result<Option<(usize, usize)>, String> {
    let mut chops = opt.chop.iter().filter(|c| c.from_end == from_end);
    let first = chops.next().map(|c| (c.offset, c.len));
    if chops.next().is_some() {
        return Err("give at most one --chop from the start and one from the end".into());
    }
    Ok(first)
}

/// Packets already written, for --dedup, --dedup-window and
/// --dedup-seconds: each one's captured length, the SHA-256 of its bytes
/// past --dedup-ignore, and its time.
struct Dedup {
    window: Option<usize>,
    seconds: Option<Duration>,
    ignore: usize,
    seen: VecDeque<(usize, [u8; 32], Option<Duration>)>,
}

/// How many packets back --dedup-seconds looks at most.
const DEDUP_SECONDS_LIMIT: usize = 1_000_000;

impl Dedup {
    fn new(opt: &CapEditOpt) -> Dedup {
        let window = if opt.dedup {
            Some(5)
        } else {
            opt.dedup_window.map(|n| n as usize)
        };
        Dedup {
            window,
            seconds: opt.dedup_seconds,
            ignore: opt.dedup_ignore,
            seen: VecDeque::new(),
        }
    }

    /// True for a packet equal to one the window holds; otherwise the packet
    /// is added to the window, as it will be written.
    fn is_duplicate(&mut self, data: &[u8], time: Option<Duration>) -> bool {
        if self.window.is_none() && self.seconds.is_none() {
            return false;
        }
        let hashed = if data.len() > self.ignore {
            &data[self.ignore..]
        } else {
            data
        };
        let digest: [u8; 32] = Sha256::digest(hashed).into();
        let len = data.len();
        let duplicate = match (self.window, self.seconds) {
            (Some(_), _) => self.seen.iter().any(|(l, d, _)| *l == len && *d == digest),
            (None, Some(span)) => self
                .seen
                .iter()
                .rev()
                .take_while(|(_, _, t)| match (time, t) {
                    (Some(now), Some(then)) => now.saturating_sub(*then) <= span,
                    _ => true,
                })
                .any(|(l, d, _)| *l == len && *d == digest),
            (None, None) => false,
        };
        if !duplicate {
            self.seen.push_back((len, digest, time));
            let limit = self
                .window
                .map_or(DEDUP_SECONDS_LIMIT, |n| n.saturating_sub(1));
            while self.seen.len() > limit {
                self.seen.pop_front();
            }
        }
        duplicate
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
