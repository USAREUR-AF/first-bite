//! Records converted between pcap and pcapng.
//!
//! The fields come from draft-ietf-opsawg-pcap sections 4 and 5 and from
//! draft-ietf-opsawg-pcapng sections 4.1 (section header), 4.2 (interface
//! description) and 4.3 (enhanced packet). Both formats hold a packet's time,
//! captured bytes and original length, and the link type, frame check
//! sequence length and snaplen of where it was captured. pcap holds nothing
//! else, so [`ToPcap`] leaves out comments, other options, name resolution
//! and every other block.

use std::borrow::Cow;
use std::time::Duration;

use pcap_file::pcap::{PcapHeader, PcapTsResolution, RawPcapPacket};
use pcap_file::pcapng::blocks::interface_description::InterfaceDescriptionOption;
use pcap_file::pcapng::{Block, PcapNgParser};
use pcap_file::Endianness;

use crate::edit::{framed, padded, put_u16, put_u32};
use crate::{
    malformed, parsed_block, u32_at, Error, Record, View, PCAPNG_MAGIC, PCAP_FILE_HEADER,
    PCAP_RECORD_HEADER,
};

const SECTION_HEADER: u32 = u32::from_be_bytes(PCAPNG_MAGIC);
const INTERFACE_DESCRIPTION: u32 = 1;
const ENHANCED_PACKET: u32 = 6;
const IF_TSRESOL: u16 = 9;
const IF_FCSLEN: u16 = 13;

/// The P bit of a pcap header's link type field: the FCS length is present.
const FCS_PRESENT: u32 = 1 << 26;
/// The R and Reserved3 bits of that field, zero in a valid file.
const RESERVED: u32 = 0x0BFF_0000;

/// The snaplen written to a pcap file whose interfaces name no limit: pcap
/// does not allow 0.
const NO_LIMIT_SNAPLEN: u32 = 262_144;

fn unencodable<T>(reason: impl Into<String>) -> Result<T, Error> {
    Err(Error::Unencodable(reason.into()))
}

/// A section header block without options, its section length not given.
pub(crate) fn section_header(e: Endianness) -> Result<Record, Error> {
    let mut body = Vec::new();
    body.extend(put_u32(e, 0x1A2B_3C4D));
    body.extend(put_u16(e, 1));
    body.extend(put_u16(e, 0));
    body.extend([0xFF; 8]); // section length -1: not given
    let bytes = framed(e, SECTION_HEADER, &body);
    let (_, parser) = PcapNgParser::new(&bytes).map_err(|err| malformed(0, err))?;
    Ok(Record {
        offset: 0,
        view: View::Block(Block::SectionHeader(parser.section().clone())),
        bytes,
        endianness: e,
    })
}

/// Converts a pcap file to pcapng: one section, in the file's byte order,
/// with one interface, and an enhanced packet block for each packet. Records
/// of a pcapng file are given back as they are.
#[derive(Default)]
pub struct ToPcapNg {
    parser: Option<PcapNgParser>,
    /// What the fraction of a pcap time counts: a million or a billion to
    /// the second.
    units_per_second: u64,
}

impl ToPcapNg {
    /// The records that stand for `r`, the next record of the file.
    pub fn add(&mut self, r: &Record) -> Result<Vec<Record>, Error> {
        match r.view() {
            View::PcapHeader(h) => self.headers(r, h),
            View::PcapPacket(p) => Ok(vec![self.packet(r, p)?]),
            View::Block(_) | View::Unparsed { .. } => Ok(vec![r.clone()]),
        }
    }

    fn headers(&mut self, r: &Record, h: &PcapHeader) -> Result<Vec<Record>, Error> {
        let e = r.endianness;
        let field = u32_at(r.bytes(), 20, e);
        if field & RESERVED != 0 {
            return unencodable(format!(
                "the pcap header's link type field {field:#010x} has reserved bits set"
            ));
        }

        let mut body = Vec::new();
        body.extend(put_u16(e, field as u16));
        body.extend(put_u16(e, 0));
        body.extend(put_u32(e, h.snaplen));
        let mut options = Vec::new();
        self.units_per_second = match h.ts_resolution {
            PcapTsResolution::MicroSecond => 1_000_000, // without if_tsresol
            PcapTsResolution::NanoSecond => {
                options.extend(octet_option(e, IF_TSRESOL, 9));
                1_000_000_000
            }
        };
        if field & FCS_PRESENT != 0 {
            // At most 15 words of 16 bits, so it fits.
            options.extend(octet_option(e, IF_FCSLEN, (field >> 28) as u8 * 16));
        }
        if !options.is_empty() {
            options.extend([0; 4]); // opt_endofopt
        }
        body.extend(options);
        let interface = framed(e, INTERFACE_DESCRIPTION, &body);

        let mut section = section_header(e)?;
        section.offset = r.offset;
        let (_, parser) =
            PcapNgParser::new(section.bytes()).map_err(|err| malformed(r.offset, err))?;
        self.parser = Some(parser);
        Ok(vec![section, self.record(r, interface)?])
    }

    fn packet(&mut self, r: &Record, p: &RawPcapPacket<'static>) -> Result<Record, Error> {
        let e = r.endianness;
        let ts = u64::from(p.ts_sec) * self.units_per_second + u64::from(p.ts_frac);
        let mut body = Vec::with_capacity(20 + padded(p.data.len()));
        body.extend(put_u32(e, 0)); // interface
        body.extend(put_u32(e, (ts >> 32) as u32));
        body.extend(put_u32(e, ts as u32));
        body.extend(put_u32(e, p.data.len() as u32));
        body.extend(put_u32(e, p.orig_len));
        body.extend_from_slice(&p.data);
        body.resize(20 + padded(p.data.len()), 0);
        self.record(r, framed(e, ENHANCED_PACKET, &body))
    }

    /// The block in `bytes`, at the offset of the record it stands for.
    fn record(&mut self, from: &Record, bytes: Vec<u8>) -> Result<Record, Error> {
        let Some(parser) = &mut self.parser else {
            return unencodable("a pcap packet before its file header");
        };
        Ok(Record {
            offset: from.offset,
            view: parsed_block(parser, &bytes, from.offset)?,
            bytes,
            endianness: from.endianness,
        })
    }
}

/// What a pcap header says of where its packets came from.
#[derive(Clone, Copy)]
struct Interface {
    /// The link type field: type, and FCS length when known.
    field: u32,
    snaplen: u32,
}

/// Converts a file to pcap with times in the units given. The file header
/// comes with the first packet, when its link type is known. A packet is
/// refused when the pcap file cannot hold it: it has no time, its time is
/// past 2106, it has another link type or frame check sequence length than
/// the packets before it, or it is longer than the snaplen in the header
/// already written.
pub struct ToPcap {
    resolution: PcapTsResolution,
    /// The byte order of the first header read.
    endianness: Option<Endianness>,
    /// A pcap input's file header.
    source: Option<Record>,
    interfaces: Vec<Interface>,
    /// The header written, until a restart.
    written: Option<Interface>,
}

impl ToPcap {
    pub fn new(resolution: PcapTsResolution) -> Self {
        ToPcap {
            resolution,
            endianness: None,
            source: None,
            interfaces: Vec::new(),
            written: None,
        }
    }

    /// The records that stand for `r`, the next record of the file: none for
    /// a header or a block pcap does not hold.
    pub fn add(&mut self, r: &Record) -> Result<Vec<Record>, Error> {
        let (interface, time, data, original) = match r.view() {
            View::PcapHeader(h) => {
                self.endianness = Some(r.endianness);
                self.interfaces = vec![Interface {
                    field: u32_at(r.bytes(), 20, r.endianness),
                    snaplen: h.snaplen,
                }];
                self.source = Some(r.clone());
                return Ok(Vec::new());
            }
            View::Block(Block::SectionHeader(_)) => {
                self.endianness.get_or_insert(r.endianness);
                self.interfaces.clear();
                return Ok(Vec::new());
            }
            View::Block(Block::InterfaceDescription(i)) => {
                let fcs_bits = i.options.iter().find_map(|o| match o {
                    InterfaceDescriptionOption::IfFcsLen(bits) => Some(u32::from(*bits)),
                    _ => None,
                });
                let mut field = u32::from(i.linktype);
                // Lengths pcap cannot count in 16-bit words are left out.
                if let Some(bits) = fcs_bits.filter(|b| b % 16 == 0) {
                    field |= (bits / 16) << 28 | FCS_PRESENT;
                }
                self.interfaces.push(Interface {
                    field,
                    snaplen: i.snaplen,
                });
                return Ok(Vec::new());
            }
            View::PcapPacket(p) => {
                let nanos = match self.source.as_ref().map(Record::view) {
                    Some(View::PcapHeader(h))
                        if h.ts_resolution == PcapTsResolution::NanoSecond =>
                    {
                        u64::from(p.ts_frac)
                    }
                    _ => u64::from(p.ts_frac) * 1000,
                };
                let time = Duration::from_secs(p.ts_sec.into()) + Duration::from_nanos(nanos);
                (0, time, &p.data, p.orig_len)
            }
            View::Block(Block::EnhancedPacket(p)) => {
                (p.interface_id, p.timestamp, &p.data, p.original_len)
            }
            View::Block(Block::Packet(p)) => {
                (p.interface_id.into(), p.timestamp, &p.data, p.original_len)
            }
            View::Block(Block::SimplePacket(_)) => {
                return unencodable(
                    "a simple packet block has no time, and a pcap packet needs one",
                )
            }
            View::Unparsed {
                block_type: 2 | 3 | 6,
                reason,
            } => return unencodable(format!("the packet block does not parse: {reason}")),
            View::Block(_) | View::Unparsed { .. } => return Ok(Vec::new()),
        };

        let Some(&interface) = self.interfaces.get(interface as usize) else {
            return unencodable(format!(
                "the packet names interface {interface}, not described"
            ));
        };
        let mut out = Vec::with_capacity(2);
        let header = match self.written {
            Some(h) => h,
            None => {
                let (h, record) = self.build_header(interface, data.len() as u32)?;
                out.push(record);
                h
            }
        };
        if interface.field != header.field {
            return unencodable(format!(
                "the packet has {}, and the pcap file holds {}",
                describe(interface.field),
                describe(header.field)
            ));
        }
        if data.len() as u64 > u64::from(header.snaplen) {
            return unencodable(format!(
                "the packet holds {} bytes, more than the snaplen {} in the pcap header already written",
                data.len(),
                header.snaplen
            ));
        }
        out.push(self.packet(r, time, data, original)?);
        self.written = Some(header);
        Ok(out)
    }

    /// Starts another pcap file: the next packet brings a file header.
    pub fn restart(&mut self) {
        self.written = None;
    }

    /// The header of a file that got no packet, from the first interface
    /// read; `None` when a packet has brought it.
    pub fn header(&mut self) -> Result<Option<Record>, Error> {
        if self.written.is_some() {
            return Ok(None);
        }
        let Some(&first) = self.interfaces.first() else {
            return unencodable("no interface names the link type a pcap header needs");
        };
        let (header, record) = self.build_header(first, 0)?;
        self.written = Some(header);
        Ok(Some(record))
    }

    /// The file header for packets of `interface`, of which the first has
    /// `captured` bytes.
    fn build_header(
        &self,
        interface: Interface,
        captured: u32,
    ) -> Result<(Interface, Record), Error> {
        let e = self.endianness.unwrap_or(Endianness::Little);
        let magic = match self.resolution {
            PcapTsResolution::MicroSecond => 0xA1B2_C3D4,
            PcapTsResolution::NanoSecond => 0xA1B2_3C4D,
        };
        let mut bytes = match &self.source {
            Some(r) => r.bytes().to_vec(),
            None => {
                let mut b = vec![0; PCAP_FILE_HEADER];
                b[4..6].copy_from_slice(&put_u16(e, 2));
                b[6..8].copy_from_slice(&put_u16(e, 4));
                b
            }
        };
        let snaplen = self
            .interfaces
            .iter()
            .map(|i| match i.snaplen {
                0 => NO_LIMIT_SNAPLEN,
                n => n,
            })
            .max()
            .unwrap_or(NO_LIMIT_SNAPLEN)
            .max(captured);
        bytes[..4].copy_from_slice(&put_u32(e, magic));
        bytes[16..20].copy_from_slice(&put_u32(e, snaplen));
        bytes[20..24].copy_from_slice(&put_u32(e, interface.field));
        let (_, header) = PcapHeader::from_slice(&bytes).map_err(|err| malformed(0, err))?;
        Ok((
            Interface {
                field: interface.field,
                snaplen,
            },
            Record {
                offset: 0,
                bytes,
                view: View::PcapHeader(header),
                endianness: e,
            },
        ))
    }

    fn packet(
        &self,
        r: &Record,
        time: Duration,
        data: &[u8],
        original: u32,
    ) -> Result<Record, Error> {
        let e = self.endianness.unwrap_or(Endianness::Little);
        let Ok(ts_sec) = u32::try_from(time.as_secs()) else {
            return unencodable(format!(
                "{} s is past what a pcap time holds",
                time.as_secs()
            ));
        };
        let ts_frac = match self.resolution {
            PcapTsResolution::MicroSecond => time.subsec_micros(),
            PcapTsResolution::NanoSecond => time.subsec_nanos(),
        };
        let incl_len = data.len() as u32;
        let mut bytes = Vec::with_capacity(PCAP_RECORD_HEADER + data.len());
        for field in [ts_sec, ts_frac, incl_len, original] {
            bytes.extend(put_u32(e, field));
        }
        bytes.extend_from_slice(data);
        Ok(Record {
            offset: r.offset,
            bytes,
            view: View::PcapPacket(RawPcapPacket {
                ts_sec,
                ts_frac,
                incl_len,
                orig_len: original,
                data: Cow::Owned(data.to_vec()),
            }),
            endianness: e,
        })
    }
}

/// A link type field in words, for an error.
fn describe(field: u32) -> String {
    let link_type = field & 0xFFFF;
    if field & FCS_PRESENT != 0 {
        let bits = (field >> 28) * 16;
        format!("link type {link_type} with a {bits}-bit frame check sequence")
    } else {
        format!("link type {link_type}")
    }
}

/// A pcapng option whose value is one octet, padded to 32 bits.
fn octet_option(e: Endianness, code: u16, value: u8) -> Vec<u8> {
    let mut v = Vec::with_capacity(8);
    v.extend(put_u16(e, code));
    v.extend(put_u16(e, 1));
    v.extend([value, 0, 0, 0]);
    v
}
