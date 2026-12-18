//! A pcapng file built from packets that did not come from a capture file.

use std::time::Duration;

use pcap_file::pcapng::PcapNgParser;
use pcap_file::Endianness;

use crate::convert::section_header;
use crate::edit::{framed, padded, put_u16, put_u32};
use crate::{parsed_block, Error, Record};

const E: Endianness = Endianness::Little;

/// Which way a packet went through the interface (epb_flags, section 4.3.1
/// of draft-ietf-opsawg-pcapng).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Inbound,
    Outbound,
}

/// A packet to write. The default has no bytes, and is of interface 0 at the
/// start of 1970.
#[derive(Debug, Clone, Copy, Default)]
pub struct NewPacket<'a> {
    pub time: Duration,
    pub data: &'a [u8],
    /// Its length on the link, when `data` is only its start.
    pub original_len: Option<u32>,
    /// The number [`NewCapture::interface`] gave, or 0 for the first one.
    pub interface: u32,
    pub direction: Option<Direction>,
    /// Its epb_packetid, which the draft asks to be unique to the packet.
    pub id: Option<u64>,
}

/// One section whose interfaces' times count nanoseconds.
pub struct NewCapture {
    parser: PcapNgParser,
    interfaces: u32,
}

impl NewCapture {
    /// The section header and the first interface description, which the file
    /// starts with, and the builder of its packets. A snaplen of 0 is no
    /// limit.
    pub fn new(
        link_type: u32,
        snaplen: u32,
        interface_name: Option<&str>,
    ) -> Result<(Self, Vec<Record>), Error> {
        let section = section_header(E)?;
        let (_, parser) = PcapNgParser::new(section.bytes()).map_err(|e| crate::malformed(0, e))?;
        let mut new = NewCapture {
            parser,
            interfaces: 0,
        };
        let (_, interface) = new.interface(link_type, snaplen, interface_name)?;
        Ok((new, vec![section, interface]))
    }

    /// Another interface: its number and its description, which goes before
    /// its packets.
    pub fn interface(
        &mut self,
        link_type: u32,
        snaplen: u32,
        name: Option<&str>,
    ) -> Result<(u32, Record), Error> {
        let link_type = u16::try_from(link_type).map_err(|_| {
            Error::Unencodable(format!(
                "link type {link_type} is wider than a pcapng interface's 16 bits"
            ))
        })?;
        let mut body = Vec::new();
        body.extend(put_u16(E, link_type));
        body.extend(put_u16(E, 0));
        body.extend(put_u32(E, snaplen));
        if let Some(name) = name {
            option(&mut body, 2, name.as_bytes())?; // if_name
        }
        option(&mut body, 9, &[9])?; // if_tsresol: 10^-9 s
        option(&mut body, 0, &[])?;
        let record = self.record(framed(E, 1, &body))?;
        let number = self.interfaces;
        self.interfaces += 1;
        Ok((number, record))
    }

    /// An enhanced packet block.
    pub fn packet(&mut self, p: &NewPacket<'_>) -> Result<Record, Error> {
        if p.interface >= self.interfaces {
            return Err(Error::Unencodable(format!(
                "the packet names interface {}, not described",
                p.interface
            )));
        }
        let too_big = |what: &str| Error::Unencodable(format!("the packet's {what} does not fit"));
        let nanos = u64::try_from(p.time.as_nanos()).map_err(|_| too_big("time"))?;
        let len = u32::try_from(p.data.len()).map_err(|_| too_big("length"))?;
        let original = p.original_len.unwrap_or(len);
        if original < len {
            return Err(Error::Unencodable(format!(
                "the packet has {len} bytes, more than its original length of {original}"
            )));
        }
        let mut body = Vec::with_capacity(44 + padded(p.data.len()));
        body.extend(put_u32(E, p.interface));
        body.extend(put_u32(E, (nanos >> 32) as u32));
        body.extend(put_u32(E, nanos as u32));
        body.extend(put_u32(E, len));
        body.extend(put_u32(E, original));
        body.extend_from_slice(p.data);
        body.resize(20 + padded(p.data.len()), 0);
        if let Some(d) = p.direction {
            let flags = match d {
                Direction::Inbound => 1,
                Direction::Outbound => 2,
            };
            option(&mut body, 2, &put_u32(E, flags))?; // epb_flags
        }
        if let Some(id) = p.id {
            option(&mut body, 5, &id.to_le_bytes())?; // epb_packetid, in the order of E
        }
        if p.direction.is_some() || p.id.is_some() {
            option(&mut body, 0, &[])?;
        }
        self.record(framed(E, 6, &body))
    }

    fn record(&mut self, bytes: Vec<u8>) -> Result<Record, Error> {
        Ok(Record {
            offset: 0,
            view: parsed_block(&mut self.parser, &bytes, 0)?,
            bytes,
            endianness: E,
        })
    }
}

fn option(body: &mut Vec<u8>, code: u16, value: &[u8]) -> Result<(), Error> {
    let len = u16::try_from(value.len())
        .map_err(|_| Error::Unencodable("an option value is longer than 65535 bytes".into()))?;
    body.extend(put_u16(E, code));
    body.extend(put_u16(E, len));
    body.extend_from_slice(value);
    body.resize(padded(body.len()), 0);
    Ok(())
}
