//! Several capture files merged into one pcapng section, and one file's
//! packets put in time order.
//!
//! The behaviour follows the mergecap and reordercap manual pages. Interface
//! numbers count within a section (draft-ietf-opsawg-pcapng section 4.2), so
//! packets and interface statistics get their interface's number in the
//! section written.

use std::collections::VecDeque;
use std::io::Read;
use std::time::Duration;

use pcap_file::pcapng::{Block, PcapNgParser};
use pcap_file::Endianness;

use crate::convert::section_header;
use crate::edit::{put_u16, put_u32};
use crate::{parsed_block, Error, Format, PacketEdit, Reader, Record, ToPcapNg, Tracker, View};

const PACKET: u32 = 2;
const SIMPLE_PACKET: u32 = 3;
const INTERFACE_STATISTICS: u32 = 5;
const ENHANCED_PACKET: u32 = 6;
/// A custom block that a program changing the file should leave out (section
/// 5.2 of the draft).
const CUSTOM_NOT_COPIED: u32 = 0x4000_0BAD;

/// Which interface descriptions become one. Two match when their blocks are
/// equal: link type, snaplen and every option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MergeInterfaces {
    /// None: every description is copied.
    None,
    /// Those before the first packet, if each file has the same number of
    /// them and each matches the one in the same place in the other files;
    /// then later ones too, with any they match. Otherwise none.
    #[default]
    All,
    /// Any that match, within one file or across files.
    Any,
}

#[derive(Debug, Clone, Default)]
pub struct MergeOptions {
    /// Write each file after the one before it, whatever the packets' times.
    pub append: bool,
    pub interfaces: MergeInterfaces,
    /// Keep at most this many captured bytes of each packet.
    pub snaplen: Option<usize>,
    /// The comment of the section written. One longer than an option can
    /// hold, 65535 bytes, is left out.
    pub comment: Option<String>,
}

/// An error of one of the files merged.
#[derive(Debug, thiserror::Error)]
#[error("{source}")]
pub struct MergeError {
    /// The file's place in the list of readers.
    pub input: usize,
    pub source: Error,
}

/// The records of the merged file: one section header, then every interface,
/// packet and other block. A packet without a time follows the packet before
/// it in its file. Left out are the section headers of the files, their
/// comments included, and custom blocks marked as not to be copied.
pub struct Merge<R> {
    inputs: Vec<Input<R>>,
    append: bool,
    section: OneSection,
    ready: VecDeque<Record>,
    done: bool,
}

struct Input<R> {
    reader: Reader<R>,
    /// Records converted to pcapng and not yet taken.
    ahead: VecDeque<Record>,
    convert: ToPcapNg,
    tracker: Tracker,
    snaplen: Option<usize>,
    /// The next packet, and the time it is written at.
    packet: Option<(Duration, Record)>,
    time: Duration,
}

impl<R: Read> Merge<R> {
    /// Reads each file up to its first packet.
    pub fn new(readers: Vec<Reader<R>>, options: &MergeOptions) -> Result<Self, MergeError> {
        let mut inputs: Vec<Input<R>> = readers
            .into_iter()
            .map(|reader| Input {
                reader,
                ahead: VecDeque::new(),
                convert: ToPcapNg::default(),
                tracker: Tracker::default(),
                snaplen: options.snaplen,
                packet: None,
                time: Duration::ZERO,
            })
            .collect();
        let mut initial = Vec::new();
        let mut before_packets = Vec::new();
        for (input, i) in inputs.iter_mut().enumerate() {
            let records = i
                .next_packet()
                .map_err(|source| MergeError { input, source })?;
            initial.push(
                records
                    .iter()
                    .filter(|r| is_interface(r))
                    .map(|r| r.bytes().to_vec())
                    .collect::<Vec<_>>(),
            );
            before_packets.push(records);
        }
        let rule = match options.interfaces {
            MergeInterfaces::None => Rule::Copy,
            MergeInterfaces::Any => Rule::Equal,
            MergeInterfaces::All if initial.windows(2).all(|w| w[0] == w[1]) => {
                Rule::Place(initial.first().map_or(0, Vec::len))
            }
            MergeInterfaces::All => Rule::Copy,
        };
        let endianness = before_packets
            .iter()
            .flatten()
            .next()
            .map_or(Endianness::Little, Record::endianness);
        let first = |source| MergeError { input: 0, source };
        let mut header = section_header(endianness).map_err(first)?;
        if let Some(c) = options.comment.as_deref().filter(|c| c.len() <= 65535) {
            header = header.with_comments(&[c]).map_err(first)?;
        }
        let mut section = OneSection::new(inputs.len(), rule, &header).map_err(first)?;
        let mut ready = VecDeque::from([header]);
        for (input, records) in before_packets.into_iter().enumerate() {
            for r in records {
                let r = section.add(input, r);
                ready.extend(r.map_err(|source| MergeError { input, source })?);
            }
        }
        Ok(Merge {
            inputs,
            append: options.append,
            section,
            ready,
            done: false,
        })
    }

    /// Takes the next packet, then the records that follow it in its file.
    fn advance(&mut self) -> Result<bool, MergeError> {
        let waiting = self
            .inputs
            .iter()
            .enumerate()
            .filter_map(|(n, i)| i.packet.as_ref().map(|(t, _)| (*t, n)));
        let next = if self.append {
            waiting.map(|(_, n)| n).next()
        } else {
            waiting.min().map(|(_, n)| n)
        };
        let Some(input) = next else {
            return Ok(false);
        };
        let failed = |source| MergeError { input, source };
        let i = &mut self.inputs[input];
        let packet = i.packet.take().map(|(_, r)| r);
        for r in packet.into_iter().chain(i.next_packet().map_err(failed)?) {
            self.ready
                .extend(self.section.add(input, r).map_err(failed)?);
        }
        Ok(true)
    }
}

impl<R: Read> Iterator for Merge<R> {
    type Item = Result<Record, MergeError>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.ready.is_empty() && !self.done {
            match self.advance() {
                Ok(more) => self.done = !more,
                Err(e) => {
                    self.done = true;
                    return Some(Err(e));
                }
            }
        }
        self.ready.pop_front().map(Ok)
    }
}

impl<R: Read> Input<R> {
    /// Reads to the next packet, cuts it to the snaplen and keeps it;
    /// returns the records before it.
    fn next_packet(&mut self) -> Result<Vec<Record>, Error> {
        let mut before = Vec::new();
        loop {
            let record = match self.ahead.pop_front() {
                Some(r) => r,
                None => match self.reader.next() {
                    None => return Ok(before),
                    Some(r) => {
                        self.ahead.extend(self.convert.add(&r?)?);
                        continue;
                    }
                },
            };
            let Some(packet) = self.tracker.add(&record) else {
                before.push(record);
                continue;
            };
            self.time = packet.time.unwrap_or(self.time);
            let record = match self.snaplen {
                Some(s) if packet.captured > s => self.tracker.rewrite(
                    &record,
                    &PacketEdit {
                        snaplen: Some(s),
                        ..PacketEdit::default()
                    },
                )?,
                _ => record,
            };
            self.packet = Some((self.time, record));
            return Ok(before);
        }
    }
}

fn is_interface(r: &Record) -> bool {
    matches!(r.view(), View::Block(Block::InterfaceDescription(_)))
}

enum Rule {
    Copy,
    Equal,
    /// The first so many interfaces of each file are those in the same place
    /// of the first file; later ones merge with any they match.
    Place(usize),
}

/// Puts the records of one or more files into one section.
struct OneSection {
    endianness: Endianness,
    rule: Rule,
    parser: PcapNgParser,
    /// The interface descriptions written, by number.
    written: Vec<Vec<u8>>,
    files: Vec<File>,
}

#[derive(Clone, Default)]
struct File {
    /// How many interfaces it has had, over all its sections.
    interfaces: usize,
    /// The number written for each interface of its current section.
    numbers: Vec<u32>,
}

impl OneSection {
    fn new(files: usize, rule: Rule, header: &Record) -> Result<Self, Error> {
        let (_, parser) = PcapNgParser::new(header.bytes()).map_err(|e| crate::malformed(0, e))?;
        Ok(OneSection {
            endianness: header.endianness,
            rule,
            parser,
            written: Vec::new(),
            files: vec![File::default(); files],
        })
    }

    /// The record to write for the next record of a file, if there is one.
    fn add(&mut self, file: usize, r: Record) -> Result<Option<Record>, Error> {
        if r.endianness != self.endianness {
            return Err(Error::Unencodable(
                "its byte order is not that of the first section, and one section has one byte order"
                    .into(),
            ));
        }
        let block_type = match r.view() {
            View::Block(Block::SectionHeader(_)) => {
                self.files[file].numbers.clear();
                return Ok(None);
            }
            View::Block(Block::InterfaceDescription(_)) => return self.interface(file, r),
            View::Unparsed { block_type, reason } => {
                if matches!(
                    *block_type,
                    1 | PACKET | SIMPLE_PACKET | INTERFACE_STATISTICS | ENHANCED_PACKET
                ) {
                    return Err(Error::Malformed {
                        offset: r.offset,
                        reason: reason.clone(),
                    });
                }
                *block_type
            }
            _ => crate::u32_at(r.bytes(), 0, r.endianness),
        };
        let number = match r.view() {
            View::Block(Block::EnhancedPacket(p)) => p.interface_id,
            View::Block(Block::Packet(p)) => p.interface_id.into(),
            View::Block(Block::InterfaceStatistics(s)) => s.interface_id,
            View::Block(Block::SimplePacket(_)) => 0,
            _ if block_type == CUSTOM_NOT_COPIED => return Ok(None),
            _ => return Ok(Some(r)),
        };
        let Some(&new) = self.files[file].numbers.get(number as usize) else {
            return Err(Error::Malformed {
                offset: r.offset,
                reason: format!("interface {number} is not described before it is used"),
            });
        };
        self.renumber(r, number, new).map(Some)
    }

    fn interface(&mut self, file: usize, r: Record) -> Result<Option<Record>, Error> {
        let place = self.files[file].interfaces;
        let equal = || self.written.iter().position(|w| w == r.bytes());
        let same = match self.rule {
            Rule::Copy => None,
            Rule::Equal => equal(),
            Rule::Place(n) if place < n => (file > 0).then_some(place),
            Rule::Place(_) => equal(),
        };
        self.files[file].interfaces += 1;
        self.files[file]
            .numbers
            .push(same.unwrap_or(self.written.len()) as u32);
        if same.is_some() {
            return Ok(None);
        }
        self.written.push(r.bytes().to_vec());
        // The parser counts the interfaces written, for the packets' views.
        parsed_block(&mut self.parser, r.bytes(), r.offset)?;
        Ok(Some(r))
    }

    fn renumber(&mut self, mut r: Record, old: u32, new: u32) -> Result<Record, Error> {
        if old == new {
            return Ok(r);
        }
        let e = r.endianness;
        match r.view() {
            View::Block(Block::Packet(_)) => {
                let new = u16::try_from(new).map_err(|_| {
                    Error::Unencodable(format!(
                        "interface number {new} does not fit a packet block's 16 bits"
                    ))
                })?;
                r.bytes[8..10].copy_from_slice(&put_u16(e, new));
            }
            View::Block(Block::SimplePacket(_)) => {
                return Err(Error::Unencodable(format!(
                    "a simple packet block always belongs to interface 0, and its interface is number {new} in the output"
                )))
            }
            _ => r.bytes[8..12].copy_from_slice(&put_u32(e, new)),
        }
        r.view = parsed_block(&mut self.parser, &r.bytes, r.offset)?;
        Ok(r)
    }
}

/// What [`reorder`] gives back.
pub struct Reordered {
    pub records: Vec<Record>,
    /// The packets were in order already; the records are as they were read.
    pub was_in_order: bool,
}

/// The records of one file with its packets in time order; packets with
/// equal times keep their order, and a packet without a time stays after the
/// packet before it. A file already in order is given back as it is.
///
/// Otherwise a pcapng file becomes one section, with the first section's
/// header: the interfaces and other blocks first, so that no packet comes
/// before a block it needs, then the packets, then the interface statistics.
/// Custom blocks marked as not to be copied are left out.
pub fn reorder(records: Vec<Record>) -> Result<Reordered, Error> {
    let mut tracker = Tracker::default();
    let mut last = Duration::ZERO;
    let mut was_in_order = true;
    let times: Vec<Option<Duration>> = records
        .iter()
        .map(|r| {
            let packet = tracker.add(r)?;
            let time = packet.time.unwrap_or(last);
            was_in_order &= time >= last;
            last = time;
            Some(time)
        })
        .collect();
    if was_in_order {
        return Ok(Reordered {
            records,
            was_in_order,
        });
    }

    let mut section = match records.first() {
        Some(r) if r.format() == Format::PcapNg => Some(OneSection::new(1, Rule::Copy, r)?),
        _ => None,
    };
    let (mut head, mut packets, mut statistics) = (Vec::new(), Vec::new(), Vec::new());
    for (r, time) in records.into_iter().zip(times) {
        let r = match &mut section {
            None => r,
            Some(_) if head.is_empty() => {
                head.push(r.without_section_length());
                continue;
            }
            Some(section) => match section.add(0, r)? {
                Some(r) => r,
                None => continue,
            },
        };
        match (time, r.view()) {
            (Some(t), _) => packets.push((t, r)),
            (None, View::Block(Block::InterfaceStatistics(_))) => statistics.push(r),
            (None, _) => head.push(r),
        }
    }
    packets.sort_by_key(|(t, _)| *t);
    head.extend(packets.into_iter().map(|(_, r)| r));
    head.extend(statistics);
    Ok(Reordered {
        records: head,
        was_in_order,
    })
}
