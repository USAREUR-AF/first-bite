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

/// One section with one interface whose times count nanoseconds.
pub struct NewCapture {
    parser: PcapNgParser,
}

impl NewCapture {
    /// The section header and the interface description the file starts
    /// with, and the builder of its packets. A snaplen of 0 is no limit.
    pub fn new(
        link_type: u32,
        snaplen: u32,
        interface_name: Option<&str>,
    ) -> Result<(Self, Vec<Record>), Error> {
        let link_type = u16::try_from(link_type).map_err(|_| {
            Error::Unencodable(format!(
                "link type {link_type} is wider than a pcapng interface's 16 bits"
            ))
        })?;
        let mut body = Vec::new();
        body.extend(put_u16(E, link_type));
        body.extend(put_u16(E, 0));
        body.extend(put_u32(E, snaplen));
        if let Some(name) = interface_name {
            option(&mut body, 2, name.as_bytes())?; // if_name
        }
        option(&mut body, 9, &[9])?; // if_tsresol: 10^-9 s
        option(&mut body, 0, &[])?;

        let section = section_header(E)?;
        let (_, parser) = PcapNgParser::new(section.bytes()).map_err(|e| crate::malformed(0, e))?;
        let mut new = NewCapture { parser };
        let interface = new.record(framed(E, 1, &body))?;
        Ok((new, vec![section, interface]))
    }

    /// An enhanced packet block for a whole packet. `id` is its epb_packetid,
    /// which the draft asks to be unique to the packet.
    pub fn packet(
        &mut self,
        time: Duration,
        data: &[u8],
        direction: Option<Direction>,
        id: Option<u64>,
    ) -> Result<Record, Error> {
        let too_big = |what: &str| Error::Unencodable(format!("the packet's {what} does not fit"));
        let nanos = u64::try_from(time.as_nanos()).map_err(|_| too_big("time"))?;
        let len = u32::try_from(data.len()).map_err(|_| too_big("length"))?;
        let mut body = Vec::with_capacity(32 + padded(data.len()));
        body.extend(put_u32(E, 0)); // interface
        body.extend(put_u32(E, (nanos >> 32) as u32));
        body.extend(put_u32(E, nanos as u32));
        body.extend(put_u32(E, len));
        body.extend(put_u32(E, len));
        body.extend_from_slice(data);
        body.resize(20 + padded(data.len()), 0);
        if let Some(d) = direction {
            let flags = match d {
                Direction::Inbound => 1,
                Direction::Outbound => 2,
            };
            option(&mut body, 2, &put_u32(E, flags))?; // epb_flags
        }
        if let Some(id) = id {
            option(&mut body, 5, &id.to_le_bytes())?; // epb_packetid, in the order of E
        }
        if direction.is_some() || id.is_some() {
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
