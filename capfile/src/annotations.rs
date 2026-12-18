//! Comments, the process and thread of a packet, and name resolution, read
//! from and written into the bytes of pcapng blocks.
//!
//! Option lists follow draft-ietf-opsawg-pcapng section 3.5, the process and
//! thread option section 4.3 (epb_processid_threadid), and name resolution
//! records section 4.5. These are read here, not through `pcap-file`, which
//! does not parse EUI-48 and EUI-64 name records or enhanced packet options
//! 5 to 8.

use std::borrow::Cow;
use std::ops::Range;

use pcap_file::pcapng::blocks::opt_common::CommonOption;
use pcap_file::pcapng::{Block, PcapNgParser};
use pcap_file::Endianness;

use crate::{error_chain, u32_at, Error, Record, View};

const SECTION_HEADER: u32 = 0x0A0D_0D0A;
const INTERFACE_DESCRIPTION: u32 = 1;
const PACKET: u32 = 2;
const NAME_RESOLUTION: u32 = 4;
const INTERFACE_STATISTICS: u32 = 5;
const ENHANCED_PACKET: u32 = 6;

const OPT_END: u16 = 0;
const OPT_COMMENT: u16 = 1;
const EPB_PROCESSID_THREADID: u16 = 8;

/// An address a name resolution record names (section 4.5).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Address {
    Ipv4([u8; 4]),
    Ipv6([u8; 16]),
    /// An EUI-48 (MAC) address.
    Eui48([u8; 6]),
    Eui64([u8; 8]),
}

impl Address {
    fn record_type(&self) -> u16 {
        match self {
            Address::Ipv4(_) => 1,
            Address::Ipv6(_) => 2,
            Address::Eui48(_) => 3,
            Address::Eui64(_) => 4,
        }
    }

    fn octets(&self) -> &[u8] {
        match self {
            Address::Ipv4(a) => a,
            Address::Ipv6(a) => a,
            Address::Eui48(a) => a,
            Address::Eui64(a) => a,
        }
    }
}

/// One name resolution record: an address and the names given for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameRecord {
    pub address: Address,
    pub names: Vec<String>,
}

/// A process and thread that could have sent or received a packet; 0 for
/// either when it is not known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessThread {
    pub process: u32,
    pub thread: u32,
}

/// One option of a list: its code, and where its value and the whole
/// option, padding included, lie in the block's bytes.
struct OptionAt {
    code: u16,
    value: Range<usize>,
    whole: Range<usize>,
}

impl Record {
    /// The opt_comment options of the block, in order. A comment ends at its
    /// first zero octet, if it has one. Records with no option list have none.
    pub fn comments(&self) -> Result<Vec<String>, Error> {
        let Some(options) = self.options()? else {
            return Ok(Vec::new());
        };
        Ok(options
            .iter()
            .filter(|o| o.code == OPT_COMMENT)
            .map(|o| {
                let value = &self.bytes[o.value.clone()];
                let text = value.split(|&b| b == 0).next().unwrap_or_default();
                String::from_utf8_lossy(text).into_owned()
            })
            .collect())
    }

    /// The block with its comments replaced by `comments`. Every other
    /// option keeps its bytes and its place; the comments follow them, then
    /// opt_endofopt. A block left with no option has no option list.
    pub fn with_comments(&self, comments: &[&str]) -> Result<Record, Error> {
        let Some(options) = self.options()? else {
            return Err(Error::NoOptions);
        };
        let start = options_start(self)?.ok_or(Error::NoOptions)?;
        let e = self.endianness;

        let mut list = Vec::new();
        for o in options.iter().filter(|o| o.code != OPT_COMMENT) {
            list.extend_from_slice(&self.bytes[o.whole.clone()]);
        }
        for c in comments {
            if c.as_bytes().contains(&0) {
                return Err(Error::Unencodable(
                    "a comment holds a zero octet, which ends it when read".into(),
                ));
            }
            push_tlv(&mut list, e, OPT_COMMENT, c.as_bytes())?;
        }
        if !list.is_empty() {
            push_tlv(&mut list, e, OPT_END, b"")?;
        }

        let mut bytes = self.bytes[..start].to_vec();
        bytes.extend_from_slice(&list);
        let len = u32::try_from(bytes.len() + 4)
            .map_err(|_| Error::Unencodable("the block would be longer than 4 GiB".into()))?;
        bytes.extend(put_u32(e, len));
        bytes[4..8].copy_from_slice(&put_u32(e, len));

        let mut view = self.view.clone();
        if let View::Block(block) = &mut view {
            replace_view_comments(block, comments);
        }
        Ok(Record {
            offset: self.offset,
            bytes,
            view,
            endianness: e,
        })
    }

    /// The epb_processid_threadid options of an enhanced packet block, in
    /// order, read in the section's byte order. Other records have none.
    pub fn process_threads(&self) -> Result<Vec<ProcessThread>, Error> {
        if self.block_type() != Some(ENHANCED_PACKET) {
            return Ok(Vec::new());
        }
        let Some(options) = self.options()? else {
            return Ok(Vec::new());
        };
        options
            .iter()
            .filter(|o| o.code == EPB_PROCESSID_THREADID)
            .map(|o| {
                if o.value.len() != 8 {
                    return Err(self.malformed(format!(
                        "epb_processid_threadid is {} octets long, not 8",
                        o.value.len()
                    )));
                }
                Ok(ProcessThread {
                    process: u32_at(&self.bytes, o.value.start, self.endianness),
                    thread: u32_at(&self.bytes, o.value.start + 4, self.endianness),
                })
            })
            .collect()
    }

    /// The records of a name resolution block, in order. Record types other
    /// than IPv4, IPv6, EUI-48 and EUI-64 are skipped, as section 4.5 says.
    /// Other blocks have none.
    pub fn name_records(&self) -> Result<Vec<NameRecord>, Error> {
        if self.block_type() != Some(NAME_RESOLUTION) {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let end = self.bytes.len() - 4;
        let mut at = 8;
        loop {
            if at + 4 > end {
                return Err(self.malformed("the name records have no nrb_record_end".into()));
            }
            let record_type = u16_at(&self.bytes, at, self.endianness);
            let len = usize::from(u16_at(&self.bytes, at + 2, self.endianness));
            let value = at + 4..at + 4 + len;
            if value.end > end {
                return Err(
                    self.malformed(format!("a name record of {len} octets runs past the block"))
                );
            }
            at = value.start + padded(len);
            let address_len = match record_type {
                0 => break,
                1 => 4,
                2 => 16,
                3 => 6,
                4 => 8,
                _ => continue,
            };
            let value = &self.bytes[value];
            if value.len() < address_len + 2 || value.last() != Some(&0) {
                return Err(self.malformed(format!(
                    "a name record of type {record_type} holds no name ended by a zero octet"
                )));
            }
            let (octets, names) = value.split_at(address_len);
            let address = match record_type {
                1 => Address::Ipv4(octets.try_into().expect("4 octets")),
                2 => Address::Ipv6(octets.try_into().expect("16 octets")),
                3 => Address::Eui48(octets.try_into().expect("6 octets")),
                _ => Address::Eui64(octets.try_into().expect("8 octets")),
            };
            let names = names[..names.len() - 1]
                .split(|&b| b == 0)
                .map(|n| String::from_utf8_lossy(n).into_owned())
                .collect();
            out.push(NameRecord { address, names });
        }
        Ok(out)
    }

    /// A name resolution block holding `records`, in the byte order of the
    /// section it will be written into. Each record needs at least one name,
    /// and no name may be empty or hold a zero octet.
    pub fn name_resolution(
        endianness: Endianness,
        records: &[NameRecord],
    ) -> Result<Record, Error> {
        let mut body = Vec::new();
        for r in records {
            if r.names.is_empty() {
                return Err(Error::Unencodable(
                    "a name record needs at least one name".into(),
                ));
            }
            let mut value = r.address.octets().to_vec();
            for n in &r.names {
                if n.is_empty() || n.as_bytes().contains(&0) {
                    return Err(Error::Unencodable(format!(
                        "the name {n:?} is empty or holds a zero octet"
                    )));
                }
                value.extend_from_slice(n.as_bytes());
                value.push(0);
            }
            push_tlv(&mut body, endianness, r.address.record_type(), &value)?;
        }
        push_tlv(&mut body, endianness, 0, b"")?;

        let len = u32::try_from(body.len() + 12)
            .map_err(|_| Error::Unencodable("the block would be longer than 4 GiB".into()))?;
        let mut bytes = Vec::with_capacity(len as usize);
        bytes.extend(put_u32(endianness, NAME_RESOLUTION));
        bytes.extend(put_u32(endianness, len));
        bytes.extend_from_slice(&body);
        bytes.extend(put_u32(endianness, len));

        // pcap-file parses a block only within a section, so the view is
        // parsed after a bare section header of the same byte order.
        let mut section = Vec::with_capacity(28 + bytes.len());
        section.extend(put_u32(endianness, SECTION_HEADER));
        section.extend(put_u32(endianness, 28));
        section.extend(put_u32(endianness, 0x1A2B_3C4D));
        section.extend(put_u16(endianness, 1));
        section.extend(put_u16(endianness, 0));
        section.extend(put_u32(endianness, u32::MAX));
        section.extend(put_u32(endianness, u32::MAX));
        section.extend(put_u32(endianness, 28));
        section.extend_from_slice(&bytes);
        let parsed = PcapNgParser::new(&section)
            .map_err(|e| error_chain(&e))
            .and_then(|(rest, mut parser)| parser.next_block(rest).map_err(|e| error_chain(&e)))
            .map(|(_, block)| block);
        let view = match parsed {
            Ok(block) => View::Block(block.into_owned()),
            Err(reason) => View::Unparsed {
                block_type: NAME_RESOLUTION,
                reason,
            },
        };
        Ok(Record {
            offset: 0,
            bytes,
            view,
            endianness,
        })
    }

    fn block_type(&self) -> Option<u32> {
        match self.view {
            View::Block(_) | View::Unparsed { .. } => Some(u32_at(&self.bytes, 0, self.endianness)),
            View::PcapHeader(_) | View::PcapPacket(_) => None,
        }
    }

    /// The block's option list, or `None` for a record that has none. A
    /// list may end without opt_endofopt at the end of the block.
    fn options(&self) -> Result<Option<Vec<OptionAt>>, Error> {
        let Some(start) = options_start(self)? else {
            return Ok(None);
        };
        let end = self.bytes.len() - 4;
        let mut out = Vec::new();
        let mut at = start;
        while at < end {
            if at + 4 > end {
                return Err(self.malformed("the option list ends inside an option header".into()));
            }
            let code = u16_at(&self.bytes, at, self.endianness);
            let len = usize::from(u16_at(&self.bytes, at + 2, self.endianness));
            if code == OPT_END {
                break;
            }
            let value = at + 4..at + 4 + len;
            let whole_end = value.start + padded(len);
            if whole_end > end {
                return Err(
                    self.malformed(format!("option {code} of {len} octets runs past the block"))
                );
            }
            out.push(OptionAt {
                code,
                value,
                whole: at..whole_end,
            });
            at = whole_end;
        }
        Ok(Some(out))
    }

    fn malformed(&self, reason: String) -> Error {
        Error::Malformed {
            offset: self.offset,
            reason,
        }
    }
}

/// Where the option list of a block starts, counted from the block's first
/// byte, or `None` for a block with no option list this crate reads.
fn options_start(r: &Record) -> Result<Option<usize>, Error> {
    let Some(block_type) = r.block_type() else {
        return Ok(None);
    };
    let e = r.endianness;
    let b = &r.bytes;
    let start = match block_type {
        // Type, length, byte-order magic, version, section length.
        SECTION_HEADER => 24,
        // Type, length, link type, reserved, snap length.
        INTERFACE_DESCRIPTION => 16,
        // Type, length, interface, timestamp; then the counters' options.
        INTERFACE_STATISTICS => 20,
        // Type, length, five 32-bit fields, then the captured octets, padded.
        PACKET | ENHANCED_PACKET => {
            if b.len() < 32 {
                return Err(r.malformed("the packet block is shorter than its fixed fields".into()));
            }
            let captured = u32_at(b, 20, e) as usize;
            28usize.saturating_add(padded(captured))
        }
        NAME_RESOLUTION => {
            let end = b.len() - 4;
            let mut at = 8;
            loop {
                if at + 4 > end {
                    return Err(r.malformed("the name records have no nrb_record_end".into()));
                }
                let record_type = u16_at(b, at, e);
                let len = usize::from(u16_at(b, at + 2, e));
                at += 4 + padded(len);
                if record_type == 0 {
                    break at;
                }
            }
        }
        _ => return Ok(None),
    };
    if start > b.len() - 4 {
        return Err(r.malformed("the block is shorter than the fields before its options".into()));
    }
    Ok(Some(start))
}

macro_rules! replace_comments {
    ($block:expr, $option:path, $comments:expr) => {{
        $block
            .options
            .retain(|o| !matches!(o, $option(CommonOption::Comment(_))));
        $block.options.extend(
            $comments
                .iter()
                .map(|c| $option(CommonOption::Comment(Cow::Owned(c.to_string())))),
        );
    }};
}

fn replace_view_comments(block: &mut Block<'static>, comments: &[&str]) {
    use pcap_file::pcapng::blocks::{
        enhanced_packet::EnhancedPacketOption, interface_description::InterfaceDescriptionOption,
        interface_statistics::InterfaceStatisticsOption, name_resolution::NameResolutionOption,
        packet::PacketOption, section_header::SectionHeaderOption,
    };
    match block {
        Block::SectionHeader(b) => replace_comments!(b, SectionHeaderOption::Common, comments),
        Block::InterfaceDescription(b) => {
            replace_comments!(b, InterfaceDescriptionOption::Common, comments)
        }
        Block::EnhancedPacket(b) => replace_comments!(b, EnhancedPacketOption::Common, comments),
        Block::Packet(b) => replace_comments!(b, PacketOption::Common, comments),
        Block::InterfaceStatistics(b) => {
            replace_comments!(b, InterfaceStatisticsOption::Common, comments)
        }
        Block::NameResolution(b) => replace_comments!(b, NameResolutionOption::Common, comments),
        _ => {}
    }
}

/// A type-length-value field padded to 32 bits, as options and name
/// resolution records are written.
fn push_tlv(out: &mut Vec<u8>, e: Endianness, code: u16, value: &[u8]) -> Result<(), Error> {
    let len = u16::try_from(value.len()).map_err(|_| {
        Error::Unencodable(format!("a value of {} octets is over 65535", value.len()))
    })?;
    out.extend(put_u16(e, code));
    out.extend(put_u16(e, len));
    out.extend_from_slice(value);
    out.resize(out.len() + padded(value.len()) - value.len(), 0);
    Ok(())
}

fn padded(len: usize) -> usize {
    len.saturating_add(3) & !3
}

fn u16_at(bytes: &[u8], at: usize, e: Endianness) -> u16 {
    let b = [bytes[at], bytes[at + 1]];
    match e {
        Endianness::Big => u16::from_be_bytes(b),
        Endianness::Little => u16::from_le_bytes(b),
    }
}

fn put_u16(e: Endianness, x: u16) -> [u8; 2] {
    match e {
        Endianness::Big => x.to_be_bytes(),
        Endianness::Little => x.to_le_bytes(),
    }
}

fn put_u32(e: Endianness, x: u32) -> [u8; 4] {
    match e {
        Endianness::Big => x.to_be_bytes(),
        Endianness::Little => x.to_le_bytes(),
    }
}
