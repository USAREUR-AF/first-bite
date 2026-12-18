//! Reads and writes pcap and pcapng capture files one record at a time.
//!
//! A record is the pcap file header, one pcap packet with its record header,
//! or one pcapng block. [`Reader`] frames each record from the bytes of the
//! file and checks its length against [`Limits`] before it reads the record
//! or makes room for it. Every [`Record`] keeps the exact bytes it was read
//! from, next to a parsed [`View`] of them; [`Writer`] writes those bytes, so
//! a file copied record by record is identical to the original, including
//! options and blocks this crate does not know.
//!
//! The layouts come from the pcap file format (draft-ietf-opsawg-pcap) and
//! the pcapng file format (draft-ietf-opsawg-pcapng). Parsing of a framed
//! record uses the slice parsers of the `pcap-file` crate. [`Reader::open`]
//! also reads files compressed with gzip, Zstandard or LZ4, and
//! [`CompressedWriter`] writes them.

use std::io::{self, Read, Write};

use pcap_file::pcap::{PcapHeader, PcapParser, RawPcapPacket};
use pcap_file::pcapng::{Block, PcapNgParser};
use pcap_file::Endianness;

pub use pcap_file;

mod annotations;
mod build;
mod compression;
mod convert;
mod edit;
mod merge;
mod summary;
pub use annotations::{Address, NameRecord, ProcessThread};
pub use build::{Direction, NewCapture, NewInterface, NewPacket};
pub use compression::{decompress, CompressedWriter, Compression};
pub use convert::{ToPcap, ToPcapNg};
pub use edit::{Packet, PacketEdit, Tracker};
pub use merge::{reorder, Merge, MergeError, MergeInterfaces, MergeOptions, Reordered};
pub use summary::{InterfaceSummary, Summary};

/// The two capture file formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// pcap: a 24-byte file header, then packet records.
    Pcap,
    /// pcapng: blocks, each section opened by a section header block.
    PcapNg,
}

/// Bounds on what a [`Reader`] accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The longest record, in bytes, the reader will hold: a whole pcapng
    /// block, or a pcap record header and its packet data.
    pub max_record: usize,
}

impl Default for Limits {
    /// 16 MiB: above any packet a capture tool writes, and small enough that
    /// a corrupt length cannot make the reader ask for gigabytes.
    fn default() -> Self {
        Limits {
            max_record: 16 * 1024 * 1024,
        }
    }
}

/// Why a file could not be read or a record could not be written. Offsets
/// count bytes from the start of the file to the start of the record.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("reading or writing the capture file: {0}")]
    Io(#[from] io::Error),
    #[error("not a pcap or pcapng file: its first four bytes are no magic number of either")]
    NotACaptureFile,
    #[error("the record at byte {offset} is {len} bytes long, more than the limit of {max} bytes")]
    TooLarge { offset: u64, len: u64, max: usize },
    #[error("the file ends inside the record at byte {offset}")]
    Truncated { offset: u64 },
    #[error("the record at byte {offset} is malformed: {reason}")]
    Malformed { offset: u64, reason: String },
    #[error("the first record written must be a pcap file header or a pcapng section header")]
    NoHeader,
    #[error("the record is of the other capture format than the file being written")]
    OtherFormat,
    #[error("a pcap file has one file header, and it has been written")]
    SecondPcapHeader,
    #[error("the record has no option list: only pcapng section headers, interfaces, packets, interface statistics and name resolution blocks have one")]
    NoOptions,
    #[error("the block is in the other byte order from the section it is written into")]
    OtherByteOrder,
    #[error("cannot encode: {0}")]
    Unencodable(String),
}

/// What a record holds, parsed.
#[derive(Debug, Clone)]
pub enum View {
    /// The pcap file header.
    PcapHeader(PcapHeader),
    /// One pcap packet. Its fields are as the file has them: a timestamp
    /// fraction or a length the pcap rules refuse is kept, not corrected.
    PcapPacket(RawPcapPacket<'static>),
    /// One pcapng block. A block type this crate does not know is
    /// [`Block::Unknown`], with its body unread.
    Block(Block<'static>),
    /// A pcapng block that is framed correctly but whose body `pcap-file`
    /// cannot parse, such as a packet naming an interface the section lacks.
    Unparsed { block_type: u32, reason: String },
}

/// One record of a capture file: its bytes, where it starts, and its view.
#[derive(Debug, Clone)]
pub struct Record {
    pub(crate) offset: u64,
    pub(crate) bytes: Vec<u8>,
    pub(crate) view: View,
    pub(crate) endianness: Endianness,
}

impl Record {
    /// The byte at which the record starts in the file it was read from;
    /// 0 for a record built rather than read.
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// The record exactly as the file holds it.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn view(&self) -> &View {
        &self.view
    }

    /// The byte order of the record: that of the pcap file, or of the
    /// pcapng section the block belongs to.
    pub fn endianness(&self) -> Endianness {
        self.endianness
    }

    pub fn format(&self) -> Format {
        match self.view {
            View::PcapHeader(_) | View::PcapPacket(_) => Format::Pcap,
            View::Block(_) | View::Unparsed { .. } => Format::PcapNg,
        }
    }

    /// True for the pcap file header and for a pcapng section header.
    pub fn is_header(&self) -> bool {
        matches!(
            self.view,
            View::PcapHeader(_) | View::Block(Block::SectionHeader(_))
        )
    }
}

const PCAPNG_MAGIC: [u8; 4] = [0x0A, 0x0D, 0x0D, 0x0A];
const PCAP_MAGICS: [[u8; 4]; 4] = [
    [0xA1, 0xB2, 0xC3, 0xD4],
    [0xA1, 0xB2, 0x3C, 0x4D],
    [0xD4, 0xC3, 0xB2, 0xA1],
    [0x4D, 0x3C, 0xB2, 0xA1],
];
const PCAP_FILE_HEADER: usize = 24;
const PCAP_RECORD_HEADER: usize = 16;

enum State {
    Pcap(Option<PcapParser>),
    PcapNg(Option<PcapNgParser>),
}

/// Reads a capture file record by record. It stops at the first error: the
/// next call after one returns `None`.
pub struct Reader<R> {
    src: R,
    limits: Limits,
    magic: Option<[u8; 4]>,
    offset: u64,
    state: State,
    done: bool,
    pub(crate) compression: Compression,
}

impl<R: Read> Reader<R> {
    /// A reader with the default [`Limits`]. Reads the first four bytes to
    /// learn the format.
    pub fn new(src: R) -> Result<Self, Error> {
        Self::with_limits(src, Limits::default())
    }

    pub fn with_limits(mut src: R, limits: Limits) -> Result<Self, Error> {
        let mut magic = [0u8; 4];
        if read_full(&mut src, &mut magic)? < magic.len() {
            return Err(Error::NotACaptureFile);
        }
        let state = if magic == PCAPNG_MAGIC {
            State::PcapNg(None)
        } else if PCAP_MAGICS.contains(&magic) {
            State::Pcap(None)
        } else {
            return Err(Error::NotACaptureFile);
        };
        Ok(Reader {
            src,
            limits,
            magic: Some(magic),
            offset: 0,
            state,
            done: false,
            compression: Compression::None,
        })
    }

    /// How the file was compressed: [`Compression::None`] unless the reader
    /// came from [`Reader::open`], which recognises a compressed file.
    pub fn compression(&self) -> Compression {
        self.compression
    }

    pub fn format(&self) -> Format {
        match self.state {
            State::Pcap(_) => Format::Pcap,
            State::PcapNg(_) => Format::PcapNg,
        }
    }

    fn next_record(&mut self) -> Result<Option<Record>, Error> {
        let offset = self.offset;
        let record = match self.state {
            State::Pcap(None) => self.pcap_header(offset)?,
            State::Pcap(Some(_)) => match self.pcap_packet(offset)? {
                Some(r) => r,
                None => return Ok(None),
            },
            State::PcapNg(_) => match self.pcapng_block(offset)? {
                Some(r) => r,
                None => return Ok(None),
            },
        };
        self.offset += record.bytes.len() as u64;
        Ok(Some(record))
    }

    fn pcap_header(&mut self, offset: u64) -> Result<Record, Error> {
        let mut bytes = vec![0u8; PCAP_FILE_HEADER];
        bytes[..4].copy_from_slice(&self.magic.take().unwrap_or_default());
        if read_full(&mut self.src, &mut bytes[4..])? < PCAP_FILE_HEADER - 4 {
            return Err(Error::Truncated { offset });
        }
        let (_, parser) = PcapParser::new(&bytes).map_err(|e| malformed(offset, e))?;
        let header = parser.header();
        self.state = State::Pcap(Some(parser));
        Ok(Record {
            offset,
            bytes,
            view: View::PcapHeader(header),
            endianness: header.endianness,
        })
    }

    fn pcap_packet(&mut self, offset: u64) -> Result<Option<Record>, Error> {
        let State::Pcap(Some(parser)) = &self.state else {
            unreachable!("called after the file header");
        };
        let endianness = parser.header().endianness;
        let mut head = [0u8; PCAP_RECORD_HEADER];
        match read_full(&mut self.src, &mut head)? {
            0 => return Ok(None),
            PCAP_RECORD_HEADER => {}
            _ => return Err(Error::Truncated { offset }),
        }
        let incl_len = u32_at(&head, 8, endianness);
        let len = PCAP_RECORD_HEADER as u64 + u64::from(incl_len);
        let bytes = self.read_rest(offset, &head, len)?;
        let State::Pcap(Some(parser)) = &self.state else {
            unreachable!("called after the file header");
        };
        let (rest, packet) = parser
            .next_raw_packet(&bytes)
            .map_err(|e| malformed(offset, e))?;
        debug_assert!(rest.is_empty());
        let view = View::PcapPacket(packet.into_owned());
        Ok(Some(Record {
            offset,
            bytes,
            view,
            endianness,
        }))
    }

    fn pcapng_block(&mut self, offset: u64) -> Result<Option<Record>, Error> {
        // Type and total length; a section header adds its byte-order magic,
        // which says how to read the length.
        let mut head = [0u8; 12];
        let got = match self.magic.take() {
            Some(m) => {
                head[..4].copy_from_slice(&m);
                4 + read_full(&mut self.src, &mut head[4..8])?
            }
            None => read_full(&mut self.src, &mut head[..8])?,
        };
        match got {
            0 => return Ok(None),
            8 => {}
            _ => return Err(Error::Truncated { offset }),
        }
        let (head, endianness) = if head[..4] == PCAPNG_MAGIC {
            if read_full(&mut self.src, &mut head[8..12])? < 4 {
                return Err(Error::Truncated { offset });
            }
            let endianness = match head[8..12] {
                [0x1A, 0x2B, 0x3C, 0x4D] => Endianness::Big,
                [0x4D, 0x3C, 0x2B, 0x1A] => Endianness::Little,
                _ => {
                    return Err(Error::Malformed {
                        offset,
                        reason: "the section header's byte-order magic is neither order".into(),
                    })
                }
            };
            (&head[..12], endianness)
        } else {
            let State::PcapNg(Some(parser)) = &self.state else {
                unreachable!("the file starts with the section header magic");
            };
            (&head[..8], parser.state().endianness())
        };
        let len = u32_at(head, 4, endianness);
        if len < 12 || !len.is_multiple_of(4) {
            return Err(Error::Malformed {
                offset,
                reason: format!("block length {len} is under 12 or not a multiple of 4"),
            });
        }
        let bytes = self.read_rest(offset, head, u64::from(len))?;

        let view = match &mut self.state {
            State::PcapNg(slot @ None) => {
                let (_, parser) = PcapNgParser::new(&bytes).map_err(|e| malformed(offset, e))?;
                let view = View::Block(Block::SectionHeader(parser.section().clone()));
                *slot = Some(parser);
                view
            }
            State::PcapNg(Some(parser)) => parsed_block(parser, &bytes, offset)?,
            State::Pcap(_) => unreachable!("pcapng blocks are read from pcapng files only"),
        };
        Ok(Some(Record {
            offset,
            bytes,
            view,
            endianness,
        }))
    }

    /// Checks `len` against the limit, then reads the record's bytes after
    /// the `head` already read.
    fn read_rest(&mut self, offset: u64, head: &[u8], len: u64) -> Result<Vec<u8>, Error> {
        let max = self.limits.max_record;
        if len > max as u64 {
            return Err(Error::TooLarge { offset, len, max });
        }
        let len = len as usize;
        let mut bytes = vec![0u8; len];
        bytes[..head.len()].copy_from_slice(head);
        if read_full(&mut self.src, &mut bytes[head.len()..])? < len - head.len() {
            return Err(Error::Truncated { offset });
        }
        Ok(bytes)
    }
}

impl<R: Read> Iterator for Reader<R> {
    type Item = Result<Record, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        match self.next_record() {
            Ok(Some(r)) => Some(Ok(r)),
            Ok(None) => {
                self.done = true;
                None
            }
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

/// Writes records as they were read. The first record names the format;
/// pcapng may open further sections, pcap has one file header, and a pcapng
/// block must be in the byte order of the section it is written into.
pub struct Writer<W> {
    dst: W,
    format: Option<Format>,
    section: Option<Endianness>,
}

impl<W: Write> Writer<W> {
    pub fn new(dst: W) -> Self {
        Writer {
            dst,
            format: None,
            section: None,
        }
    }

    pub fn write(&mut self, record: &Record) -> Result<(), Error> {
        match self.format {
            None if !record.is_header() => return Err(Error::NoHeader),
            None => self.format = Some(record.format()),
            Some(f) if f != record.format() => return Err(Error::OtherFormat),
            Some(Format::Pcap) if record.is_header() => return Err(Error::SecondPcapHeader),
            Some(_) => {}
        }
        if record.format() == Format::PcapNg {
            if record.is_header() {
                self.section = Some(record.endianness);
            } else if self.section != Some(record.endianness) {
                return Err(Error::OtherByteOrder);
            }
        }
        self.dst.write_all(&record.bytes)?;
        Ok(())
    }

    pub fn into_inner(self) -> W {
        self.dst
    }
}

/// The view of the one block in `bytes`, at `offset` in its file. A section
/// header or interface description also updates the parser's state.
pub(crate) fn parsed_block(
    parser: &mut PcapNgParser,
    bytes: &[u8],
    offset: u64,
) -> Result<View, Error> {
    let (rest, raw) = parser
        .next_raw_block(bytes)
        .map_err(|e| malformed(offset, e))?;
    debug_assert!(rest.is_empty());
    let block_type = raw.type_;
    Ok(match raw.try_into_block(parser.state()) {
        Ok(block) => View::Block(block.into_owned()),
        Err(e) => View::Unparsed {
            block_type,
            reason: error_chain(&e),
        },
    })
}

/// Fills `buf` from `src`; returns how many bytes it got, fewer only at the
/// end of the input.
pub(crate) fn read_full<R: Read>(src: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut got = 0;
    while got < buf.len() {
        match src.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(got)
}

pub(crate) fn u32_at(bytes: &[u8], at: usize, endianness: Endianness) -> u32 {
    let b = [bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]];
    match endianness {
        Endianness::Big => u32::from_be_bytes(b),
        Endianness::Little => u32::from_le_bytes(b),
    }
}

fn malformed(offset: u64, e: impl std::error::Error) -> Error {
    Error::Malformed {
        offset,
        reason: error_chain(&e),
    }
}

/// The error and each of its sources, joined: `pcap-file` puts the detail in
/// the sources.
pub(crate) fn error_chain(e: &dyn std::error::Error) -> String {
    let mut text = e.to_string();
    let mut source = e.source();
    while let Some(s) = source {
        text.push_str(": ");
        text.push_str(&s.to_string());
        source = s.source();
    }
    text
}
