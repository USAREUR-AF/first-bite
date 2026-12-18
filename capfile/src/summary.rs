//! What a capture file holds, summed over its records: the facts the
//! capinfos manual page lists for a capture file.

use std::io::Read;
use std::time::Duration;

use pcap_file::pcap::PcapTsResolution;
use pcap_file::pcapng::blocks::interface_description::InterfaceDescriptionOption;
use pcap_file::pcapng::Block;

use crate::{u32_at, Address, Compression, Error, Format, Reader, Record, View};

const PACKET: u32 = 2;
const SIMPLE_PACKET: u32 = 3;
const ENHANCED_PACKET: u32 = 6;

/// One interface: the pcap file header, or one pcapng interface description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceSummary {
    /// The pcapng section it belongs to, from 0; always 0 in a pcap file.
    pub section: u64,
    /// Its LINKTYPE value.
    pub link_type: u32,
    /// 0 when none is given.
    pub snaplen: u32,
    /// if_name and if_description, when the interface has them.
    pub name: Option<String>,
    pub description: Option<String>,
    pub packets: u64,
}

/// The facts of a capture file. Packets are pcap records and pcapng
/// enhanced, simple and (obsolete) packet blocks.
#[derive(Debug, Clone)]
pub struct Summary {
    pub format: Option<Format>,
    pub compression: Compression,
    pub packets: u64,
    /// The sum of the packets' original lengths, as they were on the wire.
    pub data_bytes: u64,
    /// The sum of what the file holds of them.
    pub captured_bytes: u64,
    /// Packets the file holds less of than their original length.
    pub truncated_packets: u64,
    /// The earliest and latest packet times, as time since 1970-01-01 UTC.
    /// Packets with no time (simple packet blocks, or a packet whose
    /// interface the section lacks) are not counted here.
    pub earliest: Option<Duration>,
    pub latest: Option<Duration>,
    /// False when some packet is earlier than the packet before it.
    pub in_time_order: bool,
    /// The largest snaplen any header gives; `None` when none gives one.
    pub snaplen: Option<u32>,
    /// The LINKTYPE values of the interfaces, each once, in first-seen order.
    pub link_types: Vec<u32>,
    pub sections: u64,
    pub interfaces: Vec<InterfaceSummary>,
    /// The comments of the pcapng section headers.
    pub capture_comments: Vec<String>,
    /// Each packet comment with the number of its packet, counted from 1.
    pub packet_comments: Vec<(u64, String)>,
    /// IPv4 and IPv6 name resolution records.
    pub resolved_ipv4: u64,
    pub resolved_ipv6: u64,
    pcap_nanoseconds: bool,
    section_base: usize,
    last_time: Option<Duration>,
}

impl Default for Summary {
    fn default() -> Self {
        Summary {
            format: None,
            compression: Compression::None,
            packets: 0,
            data_bytes: 0,
            captured_bytes: 0,
            truncated_packets: 0,
            earliest: None,
            latest: None,
            in_time_order: true,
            snaplen: None,
            link_types: Vec::new(),
            sections: 0,
            interfaces: Vec::new(),
            capture_comments: Vec::new(),
            packet_comments: Vec::new(),
            resolved_ipv4: 0,
            resolved_ipv6: 0,
            pcap_nanoseconds: false,
            section_base: 0,
            last_time: None,
        }
    }
}

impl Summary {
    /// Reads every record of `reader` into a summary.
    pub fn read<R: Read>(reader: Reader<R>) -> Result<Summary, Error> {
        let mut s = Summary {
            compression: reader.compression(),
            ..Summary::default()
        };
        for record in reader {
            s.add(&record?)?;
        }
        Ok(s)
    }

    /// Adds one record, read in the order of the file.
    pub fn add(&mut self, r: &Record) -> Result<(), Error> {
        match r.view() {
            View::PcapHeader(h) => {
                self.format = Some(Format::Pcap);
                self.sections = 1;
                self.pcap_nanoseconds = h.ts_resolution == PcapTsResolution::NanoSecond;
                self.interface(u32::from(h.datalink), h.snaplen, None, None);
            }
            View::PcapPacket(p) => {
                let nanos = if self.pcap_nanoseconds {
                    u64::from(p.ts_frac)
                } else {
                    u64::from(p.ts_frac) * 1000
                };
                let time = Duration::from_secs(u64::from(p.ts_sec)) + Duration::from_nanos(nanos);
                self.packet(r, Some(0), p.orig_len, p.data.len(), Some(time))?;
            }
            View::Block(Block::SectionHeader(_)) => {
                self.format = Some(Format::PcapNg);
                self.sections += 1;
                self.section_base = self.interfaces.len();
                self.capture_comments.extend(r.comments()?);
            }
            View::Block(Block::InterfaceDescription(i)) => {
                let mut name = None;
                let mut description = None;
                for o in &i.options {
                    match o {
                        InterfaceDescriptionOption::IfName(n) if name.is_none() => {
                            name = Some(n.to_string())
                        }
                        InterfaceDescriptionOption::IfDescription(d) if description.is_none() => {
                            description = Some(d.to_string())
                        }
                        _ => {}
                    }
                }
                self.interface(u32::from(i.linktype), i.snaplen, name, description);
            }
            View::Block(Block::EnhancedPacket(p)) => {
                let iface = Some(p.interface_id as usize);
                self.packet(r, iface, p.original_len, p.data.len(), Some(p.timestamp))?;
            }
            View::Block(Block::Packet(p)) => {
                let iface = Some(usize::from(p.interface_id));
                self.packet(r, iface, p.original_len, p.data.len(), Some(p.timestamp))?;
            }
            View::Block(Block::SimplePacket(p)) => {
                self.packet(r, Some(0), p.original_len, p.data.len(), None)?;
            }
            View::Block(Block::NameResolution(_)) => self.names(r)?,
            View::Unparsed { block_type, .. } => match *block_type {
                // The fixed fields are framed even when the block does not
                // parse: interface, time, captured and original lengths.
                PACKET | ENHANCED_PACKET if r.bytes().len() >= 32 => {
                    let e = r.endianness();
                    let captured = u32_at(r.bytes(), 20, e) as usize;
                    let original = u32_at(r.bytes(), 24, e);
                    self.packet(r, None, original, captured, None)?;
                }
                SIMPLE_PACKET if r.bytes().len() >= 16 => {
                    let original = u32_at(r.bytes(), 8, r.endianness());
                    let captured = (original as usize).min(r.bytes().len() - 16);
                    self.packet(r, None, original, captured, None)?;
                }
                4 => self.names(r)?,
                _ => {}
            },
            View::Block(_) => {}
        }
        Ok(())
    }

    /// The time from the earliest packet to the latest.
    pub fn duration(&self) -> Option<Duration> {
        Some(self.latest?.saturating_sub(self.earliest?))
    }

    /// Original bytes per second over the duration; `None` when there is
    /// no duration or it is zero.
    pub fn data_bytes_per_second(&self) -> Option<f64> {
        Some(self.data_bytes as f64 / self.seconds()?)
    }

    pub fn packets_per_second(&self) -> Option<f64> {
        Some(self.packets as f64 / self.seconds()?)
    }

    /// Original bytes per packet; `None` when there are no packets.
    pub fn average_packet_size(&self) -> Option<f64> {
        (self.packets > 0).then(|| self.data_bytes as f64 / self.packets as f64)
    }

    fn seconds(&self) -> Option<f64> {
        let s = self.duration()?.as_secs_f64();
        (s > 0.0).then_some(s)
    }

    fn interface(
        &mut self,
        link_type: u32,
        snaplen: u32,
        name: Option<String>,
        description: Option<String>,
    ) {
        if !self.link_types.contains(&link_type) {
            self.link_types.push(link_type);
        }
        if snaplen > 0 && self.snaplen.is_none_or(|s| snaplen > s) {
            self.snaplen = Some(snaplen);
        }
        self.interfaces.push(InterfaceSummary {
            section: self.sections.saturating_sub(1),
            link_type,
            snaplen,
            name,
            description,
            packets: 0,
        });
    }

    fn packet(
        &mut self,
        r: &Record,
        interface: Option<usize>,
        original: u32,
        captured: usize,
        time: Option<Duration>,
    ) -> Result<(), Error> {
        self.packets += 1;
        self.data_bytes += u64::from(original);
        self.captured_bytes += captured as u64;
        if (captured as u64) < u64::from(original) {
            self.truncated_packets += 1;
        }
        if let Some(i) = interface.map(|i| self.section_base + i) {
            if let Some(iface) = self.interfaces.get_mut(i) {
                iface.packets += 1;
            }
        }
        if let Some(t) = time {
            self.earliest = Some(self.earliest.map_or(t, |e| e.min(t)));
            self.latest = Some(self.latest.map_or(t, |l| l.max(t)));
            if self.last_time.is_some_and(|last| t < last) {
                self.in_time_order = false;
            }
            self.last_time = Some(t);
        }
        let number = self.packets;
        self.packet_comments
            .extend(r.comments()?.into_iter().map(|c| (number, c)));
        Ok(())
    }

    fn names(&mut self, r: &Record) -> Result<(), Error> {
        for n in r.name_records()? {
            match n.address {
                Address::Ipv4(_) => self.resolved_ipv4 += 1,
                Address::Ipv6(_) => self.resolved_ipv6 += 1,
                Address::Eui48(_) | Address::Eui64(_) => {}
            }
        }
        Ok(())
    }
}
