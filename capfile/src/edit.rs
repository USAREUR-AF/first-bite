//! Packets numbered and timed as a file is read, and rewritten: cut to a
//! snaplen, given a new time, their original length adjusted.
//!
//! A pcap packet record follows draft-ietf-opsawg-pcap section 5; an
//! enhanced packet block, draft-ietf-opsawg-pcapng section 4.3, with its time
//! in the units and offset of its interface (if_tsresol, if_tsoffset, 4.2).
//! A rewritten record keeps every byte it does not change, its options
//! included.

use std::borrow::Cow;
use std::time::Duration;

use pcap_file::pcap::{PcapHeader, PcapTsResolution, RawPcapPacket};
use pcap_file::pcapng::{Block, PcapNgState};
use pcap_file::Endianness;

use crate::{error_chain, u32_at, Error, Record, View};

const PACKET: u32 = 2;
const SIMPLE_PACKET: u32 = 3;
const ENHANCED_PACKET: u32 = 6;

/// One packet as the file holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    /// Its number in the file, counted from 1.
    pub number: u64,
    /// Its time since 1970-01-01 UTC; `None` for a packet that has none (a
    /// simple packet block, or a block that does not parse).
    pub time: Option<Duration>,
    pub captured: usize,
    pub original: u32,
}

/// What to change in a packet. The default changes nothing. The chops come
/// first, then the snaplen.
#[derive(Debug, Clone, Default)]
pub struct PacketEdit {
    /// Remove `len` captured bytes starting `offset` bytes from the start:
    /// `(offset, len)`.
    pub chop_start: Option<(usize, usize)>,
    /// Remove `len` captured bytes ending `offset` bytes before the end:
    /// `(offset, len)`.
    pub chop_end: Option<(usize, usize)>,
    /// Keep at most this many captured bytes.
    pub snaplen: Option<usize>,
    /// Lower the original length by the bytes the chops and the snaplen
    /// remove.
    pub adjust_original: bool,
    /// The packet's new time.
    pub time: Option<Duration>,
}

/// Follows a file record by record: numbers its packets, knows each
/// interface's time units, and keeps the header records a new file needs
/// before the next packet: the pcap file header, or the current section
/// header and its interface descriptions.
#[derive(Default)]
pub struct Tracker {
    pcap: Option<PcapHeader>,
    state: PcapNgState,
    headers: Vec<Record>,
    packets: u64,
}

impl Tracker {
    /// Takes the next record of the file; returns the packet it is, if it
    /// is one.
    pub fn add(&mut self, r: &Record) -> Option<Packet> {
        let (time, captured, original) = match r.view() {
            View::PcapHeader(h) => {
                self.pcap = Some(*h);
                self.headers = vec![r.clone()];
                return None;
            }
            View::PcapPacket(p) => {
                let nanos = match self.pcap.map(|h| h.ts_resolution) {
                    Some(PcapTsResolution::NanoSecond) => u64::from(p.ts_frac),
                    _ => u64::from(p.ts_frac) * 1000,
                };
                let time = Duration::from_secs(u64::from(p.ts_sec)) + Duration::from_nanos(nanos);
                (Some(time), p.data.len(), p.orig_len)
            }
            View::Block(b @ Block::SectionHeader(_)) => {
                self.state.update_from_block(b);
                self.headers = vec![r.clone()];
                return None;
            }
            View::Block(b @ Block::InterfaceDescription(_)) => {
                self.state.update_from_block(b);
                self.headers.push(r.clone());
                return None;
            }
            View::Block(Block::EnhancedPacket(p)) => {
                (Some(p.timestamp), p.data.len(), p.original_len)
            }
            View::Block(Block::Packet(p)) => (Some(p.timestamp), p.data.len(), p.original_len),
            View::Block(Block::SimplePacket(p)) => (None, p.data.len(), p.original_len),
            View::Unparsed {
                block_type: PACKET | ENHANCED_PACKET,
                ..
            } if r.bytes().len() >= 32 => {
                let e = r.endianness();
                (
                    None,
                    u32_at(r.bytes(), 20, e) as usize,
                    u32_at(r.bytes(), 24, e),
                )
            }
            View::Unparsed {
                block_type: SIMPLE_PACKET,
                ..
            } if r.bytes().len() >= 16 => {
                let original = u32_at(r.bytes(), 8, r.endianness());
                (
                    None,
                    (original as usize).min(r.bytes().len() - 16),
                    original,
                )
            }
            _ => return None,
        };
        self.packets += 1;
        Some(Packet {
            number: self.packets,
            time,
            captured,
            original,
        })
    }

    /// The records a new file must start with to hold the next packet.
    pub fn headers(&self) -> &[Record] {
        &self.headers
    }

    /// The LINKTYPE of `r`, a packet that was just added.
    pub fn link_type(&self, r: &Record) -> Option<u32> {
        let interface = match r.view() {
            View::PcapPacket(_) => return self.pcap.map(|h| u32::from(h.datalink) & 0xFFFF),
            View::Block(Block::EnhancedPacket(p)) => p.interface_id as usize,
            View::Block(Block::Packet(p)) => usize::from(p.interface_id),
            View::Block(Block::SimplePacket(_)) => 0,
            _ => return None,
        };
        let interface = self.state.interfaces().get(interface)?;
        Some(u32::from(interface.linktype))
    }

    /// `r`, a pcap packet or an enhanced packet block read through this
    /// tracker, with `edit` applied. A packet the edit does not change is
    /// returned as it is.
    pub fn rewrite(&self, r: &Record, edit: &PacketEdit) -> Result<Record, Error> {
        match r.view() {
            View::PcapPacket(p) => self.rewrite_pcap(r, p, edit),
            View::Block(Block::EnhancedPacket(p)) => {
                let captured = p.data.len();
                let data = edited_data(&p.data, edit);
                let keep = data.len();
                if keep == captured && edit.time.is_none() {
                    return Ok(r.clone());
                }
                let e = r.endianness();
                let (high, low) = match edit.time {
                    Some(t) => self
                        .state
                        .encode_timestamp(p.interface_id, t)
                        .map_err(|err| Error::Unencodable(error_chain(&err)))?,
                    None => (u32_at(r.bytes(), 12, e), u32_at(r.bytes(), 16, e)),
                };
                let original = adjusted(p.original_len, captured, keep, edit.adjust_original);
                let options = &r.bytes()[28 + padded(captured)..r.bytes().len() - 4];

                let mut body = Vec::with_capacity(20 + padded(keep) + options.len());
                body.extend(put_u32(e, p.interface_id));
                body.extend(put_u32(e, high));
                body.extend(put_u32(e, low));
                body.extend(put_u32(e, keep as u32));
                body.extend(put_u32(e, original));
                body.extend_from_slice(&data);
                body.resize(20 + padded(keep), 0);
                body.extend_from_slice(options);

                let mut view = p.clone();
                view.timestamp = edit.time.unwrap_or(p.timestamp);
                view.original_len = original;
                view.data = Cow::Owned(data);
                Ok(Record {
                    offset: r.offset,
                    bytes: framed(e, ENHANCED_PACKET, &body),
                    view: View::Block(Block::EnhancedPacket(view)),
                    endianness: e,
                })
            }
            View::Block(Block::SimplePacket(_) | Block::Packet(_)) | View::Unparsed { .. } => {
                Err(Error::Unencodable(
                    "only pcap packets and enhanced packet blocks that parse can be cut or retimed"
                        .into(),
                ))
            }
            _ => Err(Error::Unencodable("the record is not a packet".into())),
        }
    }

    fn rewrite_pcap(
        &self,
        r: &Record,
        p: &RawPcapPacket<'static>,
        edit: &PacketEdit,
    ) -> Result<Record, Error> {
        let header = self
            .pcap
            .ok_or_else(|| Error::Unencodable("a pcap packet before its file header".into()))?;
        let captured = p.data.len();
        let data = edited_data(&p.data, edit);
        let keep = data.len();
        if keep == captured && edit.time.is_none() {
            return Ok(r.clone());
        }
        let (ts_sec, ts_frac) = match edit.time {
            Some(t) => {
                let sec = u32::try_from(t.as_secs()).map_err(|_| {
                    Error::Unencodable(format!("{} s is past what a pcap time holds", t.as_secs()))
                })?;
                let frac = match header.ts_resolution {
                    PcapTsResolution::NanoSecond => t.subsec_nanos(),
                    PcapTsResolution::MicroSecond => t.subsec_micros(),
                };
                (sec, frac)
            }
            None => (p.ts_sec, p.ts_frac),
        };
        let original = adjusted(p.orig_len, captured, keep, edit.adjust_original);
        let e = header.endianness;
        let mut bytes = Vec::with_capacity(16 + keep);
        bytes.extend(put_u32(e, ts_sec));
        bytes.extend(put_u32(e, ts_frac));
        bytes.extend(put_u32(e, keep as u32));
        bytes.extend(put_u32(e, original));
        bytes.extend_from_slice(&data);
        Ok(Record {
            offset: r.offset,
            bytes,
            view: View::PcapPacket(RawPcapPacket {
                ts_sec,
                ts_frac,
                incl_len: keep as u32,
                orig_len: original,
                data: Cow::Owned(data),
            }),
            endianness: e,
        })
    }
}

impl Record {
    /// A pcap file header or an interface description block with its link
    /// type replaced. Only the field changes: in a pcapng interface it is 16
    /// bits wide (draft-ietf-opsawg-pcapng section 4.2), in a pcap header 32.
    pub fn with_link_type(&self, link_type: u32) -> Result<Record, Error> {
        let e = self.endianness;
        let mut out = self.clone();
        match &mut out.view {
            View::PcapHeader(h) => {
                out.bytes[20..24].copy_from_slice(&put_u32(e, link_type));
                h.datalink = link_type.into();
            }
            View::Block(Block::InterfaceDescription(i)) => {
                let narrow = u16::try_from(link_type).map_err(|_| {
                    Error::Unencodable(format!(
                        "link type {link_type} is wider than a pcapng interface's 16 bits"
                    ))
                })?;
                out.bytes[8..10].copy_from_slice(&put_u16(e, narrow));
                i.linktype = link_type.into();
            }
            _ => {
                return Err(Error::Unencodable(
                    "only a pcap file header or an interface description has a link type".into(),
                ))
            }
        }
        Ok(out)
    }
}

/// The packet's data after the chops and the snaplen.
fn edited_data(data: &[u8], edit: &PacketEdit) -> Vec<u8> {
    let len = data.len();
    let mut keep = vec![true; len];
    if let Some((offset, n)) = edit.chop_start {
        let from = offset.min(len);
        keep[from..from.saturating_add(n).min(len)].fill(false);
    }
    if let Some((offset, n)) = edit.chop_end {
        let to = len.saturating_sub(offset);
        keep[to.saturating_sub(n)..to].fill(false);
    }
    let mut out: Vec<u8> = data
        .iter()
        .zip(&keep)
        .filter(|(_, k)| **k)
        .map(|(b, _)| *b)
        .collect();
    if let Some(s) = edit.snaplen {
        out.truncate(s);
    }
    out
}

impl Record {
    /// A section header block with its section length set to -1, "not given"
    /// (draft-ietf-opsawg-pcapng section 4.1), for a file whose section will
    /// not have the length it had. Any other record is returned as it is.
    pub fn without_section_length(mut self) -> Record {
        if let View::Block(Block::SectionHeader(s)) = &mut self.view {
            self.bytes[16..24].fill(0xff);
            s.section_length = -1;
        }
        self
    }
}

fn adjusted(original: u32, captured: usize, keep: usize, adjust: bool) -> u32 {
    if adjust {
        original.saturating_sub((captured - keep) as u32)
    } else {
        original
    }
}

pub(crate) fn framed(e: Endianness, block_type: u32, body: &[u8]) -> Vec<u8> {
    let len = (body.len() + 12) as u32;
    let mut v = Vec::with_capacity(len as usize);
    v.extend(put_u32(e, block_type));
    v.extend(put_u32(e, len));
    v.extend_from_slice(body);
    v.extend(put_u32(e, len));
    v
}

pub(crate) fn padded(len: usize) -> usize {
    len.saturating_add(3) & !3
}

pub(crate) fn put_u32(e: Endianness, x: u32) -> [u8; 4] {
    match e {
        Endianness::Big => x.to_be_bytes(),
        Endianness::Little => x.to_le_bytes(),
    }
}

pub(crate) fn put_u16(e: Endianness, x: u16) -> [u8; 2] {
    match e {
        Endianness::Big => x.to_be_bytes(),
        Endianness::Little => x.to_le_bytes(),
    }
}
