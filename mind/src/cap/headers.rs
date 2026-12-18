//! Dummy Ethernet, IP, UDP, TCP and SCTP headers for `mind cap import`, after
//! the text2pcap manual page.
//!
//! The addresses are in the ranges kept for documentation (RFC 5737, RFC
//! 3849) unless they are given. The source is this side: an inbound packet
//! has source and destination exchanged.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use capfile::Direction;
use etherparse::{
    EtherType, Ethernet2Header, IpNumber, Ipv4Header, Ipv6Header, TcpHeader, UdpHeader,
};

use crate::cli::HeaderOpt;

const MACS: [[u8; 6]; 2] = [[2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]];
const IPV4: Pair<Ipv4Addr> = (Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2));
const IPV6: Pair<Ipv6Addr> = (
    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
);
const HOPS: u8 = 64;

const LINK_ETHERNET: u32 = 1;
const LINK_RAW: u32 = 101;
const LINK_IPV4: u32 = 228;
const LINK_IPV6: u32 = 229;

/// A source and a destination.
pub type Pair<T> = (T, T);

#[derive(Clone, Copy)]
enum Addresses {
    V4(Pair<Ipv4Addr>),
    V6(Pair<Ipv6Addr>),
}

#[derive(Clone, Copy)]
enum Transport {
    /// The dump holds the transport header already.
    None(IpNumber),
    Udp(Pair<u16>),
    Tcp(Pair<u16>),
    Sctp {
        ports: Pair<u16>,
        tag: u32,
    },
    SctpData {
        ports: Pair<u16>,
        protocol: u32,
    },
}

#[derive(Clone, Copy)]
enum Kind {
    Ethernet(EtherType),
    Ip {
        ethernet: bool,
        addresses: Addresses,
        transport: Transport,
    },
}

/// Puts the headers before each packet, and counts what they number.
pub struct Headers {
    kind: Kind,
    /// What has been sent by the source and by the destination: payload
    /// bytes for TCP, DATA chunks for SCTP.
    sent: [u32; 2],
}

impl Headers {
    /// None if no header is asked for.
    pub fn new(opt: &HeaderOpt, link_type: u32) -> Result<Option<Self>, String> {
        let transport = if let Some(ethertype) = opt.ethertype {
            if link_type != LINK_ETHERNET {
                return Err(format!(
                    "--ethertype writes Ethernet headers; link type {link_type} has none"
                ));
            }
            return Ok(Some(Headers {
                kind: Kind::Ethernet(EtherType(ethertype)),
                sent: [0; 2],
            }));
        } else if let Some(protocol) = opt.ip_protocol {
            Transport::None(IpNumber(protocol))
        } else if let Some(ports) = opt.udp {
            Transport::Udp(ports)
        } else if let Some(ports) = opt.tcp {
            Transport::Tcp(ports)
        } else if let Some((from, to, tag)) = opt.sctp {
            let ports = (from, to);
            Transport::Sctp { ports, tag }
        } else if let Some((from, to, protocol)) = opt.sctp_data {
            let ports = (from, to);
            Transport::SctpData { ports, protocol }
        } else {
            return Ok(None);
        };
        let addresses = match (opt.ipv4, opt.ipv6) {
            (Some(pair), _) => Addresses::V4(pair),
            (None, Some(pair)) => Addresses::V6(pair),
            (None, None) if link_type == LINK_IPV6 => Addresses::V6(IPV6),
            (None, None) => Addresses::V4(IPV4),
        };
        match (link_type, addresses) {
            (LINK_ETHERNET | LINK_RAW, _)
            | (LINK_IPV4, Addresses::V4(_))
            | (LINK_IPV6, Addresses::V6(_)) => {}
            (LINK_IPV4 | LINK_IPV6, _) => {
                return Err(format!(
                    "the addresses are of the IP version link type {link_type} does not hold"
                ))
            }
            _ => {
                return Err(format!(
                    "IP headers need link type ETHERNET, RAW, IPV4 or IPV6, not {link_type}"
                ))
            }
        }
        Ok(Some(Headers {
            kind: Kind::Ip {
                ethernet: link_type == LINK_ETHERNET,
                addresses,
                transport,
            },
            sent: [0; 2],
        }))
    }

    /// The most bytes `wrap` adds to a packet.
    pub fn longest(&self) -> u32 {
        let Kind::Ip {
            ethernet,
            addresses,
            transport,
        } = self.kind
        else {
            return 14;
        };
        let link = if ethernet { 14 } else { 0 };
        let ip = match addresses {
            Addresses::V4(_) => 20,
            Addresses::V6(_) => 40,
        };
        let transport = match transport {
            Transport::None(_) => 0,
            Transport::Udp(_) => 8,
            Transport::Tcp(_) => 20,
            Transport::Sctp { .. } => 12,
            Transport::SctpData { .. } => 12 + 16 + 3,
        };
        link + ip + transport
    }

    /// The packet with its headers; None if it is too long for their length
    /// fields.
    pub fn wrap(&mut self, data: &[u8], direction: Option<Direction>) -> Option<Vec<u8>> {
        let inbound = direction == Some(Direction::Inbound);
        let (ethernet, addresses, transport) = match self.kind {
            Kind::Ethernet(ethertype) => return Some(framed(ethertype, inbound, data)),
            Kind::Ip {
                ethernet,
                addresses,
                transport,
            } => (ethernet, addresses, transport),
        };
        let (me, peer) = if inbound { (1, 0) } else { (0, 1) };
        let sent = self.sent[me];
        let (protocol, segment, advance) = match transport {
            Transport::None(protocol) => (protocol, data.to_vec(), 0),
            Transport::Udp(ports) => {
                let (from, to) = oriented(ports, inbound);
                let mut header = UdpHeader::without_ipv4_checksum(from, to, data.len()).ok()?;
                header.checksum = match addresses {
                    Addresses::V4(pair) => {
                        let (s, d) = oriented(pair, inbound);
                        header.calc_checksum_ipv4_raw(s.octets(), d.octets(), data)
                    }
                    Addresses::V6(pair) => {
                        let (s, d) = oriented(pair, inbound);
                        header.calc_checksum_ipv6_raw(s.octets(), d.octets(), data)
                    }
                }
                .ok()?;
                (IpNumber::UDP, joined(&header.to_bytes(), data), 0)
            }
            Transport::Tcp(ports) => {
                let (from, to) = oriented(ports, inbound);
                let mut header = TcpHeader::new(from, to, sent, u16::MAX);
                header.ack = true;
                header.acknowledgment_number = self.sent[peer];
                header.checksum = match addresses {
                    Addresses::V4(pair) => {
                        let (s, d) = oriented(pair, inbound);
                        header.calc_checksum_ipv4_raw(s.octets(), d.octets(), data)
                    }
                    Addresses::V6(pair) => {
                        let (s, d) = oriented(pair, inbound);
                        header.calc_checksum_ipv6_raw(s.octets(), d.octets(), data)
                    }
                }
                .ok()?;
                let advance = u32::try_from(data.len()).ok()?;
                (IpNumber::TCP, joined(&header.to_bytes(), data), advance)
            }
            Transport::Sctp { ports, tag } => {
                let packet = sctp(oriented(ports, inbound), tag, data);
                (IpNumber::SCTP, packet, 0)
            }
            Transport::SctpData { ports, protocol } => {
                let chunk = sctp_data(sent, protocol, data)?;
                let packet = sctp(oriented(ports, inbound), 0, &chunk);
                (IpNumber::SCTP, packet, 1)
            }
        };
        let len = u16::try_from(segment.len()).ok()?;
        let (ethertype, packet) = match addresses {
            Addresses::V4(pair) => {
                let (s, d) = oriented(pair, inbound);
                // Identification 0 with "don't fragment" set: RFC 6864.
                let mut header =
                    Ipv4Header::new(len, HOPS, protocol, s.octets(), d.octets()).ok()?;
                header.header_checksum = header.calc_header_checksum();
                (EtherType::IPV4, joined(&header.to_bytes(), &segment))
            }
            Addresses::V6(pair) => {
                let (s, d) = oriented(pair, inbound);
                let header = Ipv6Header {
                    payload_length: len,
                    next_header: protocol,
                    hop_limit: HOPS,
                    source: s.octets(),
                    destination: d.octets(),
                    ..Default::default()
                };
                (EtherType::IPV6, joined(&header.to_bytes(), &segment))
            }
        };
        self.sent[me] = sent.wrapping_add(advance);
        Some(if ethernet {
            framed(ethertype, inbound, &packet)
        } else {
            packet
        })
    }
}

fn oriented<T>((source, destination): Pair<T>, inbound: bool) -> Pair<T> {
    if inbound {
        (destination, source)
    } else {
        (source, destination)
    }
}

fn joined(header: &[u8], payload: &[u8]) -> Vec<u8> {
    [header, payload].concat()
}

fn framed(ether_type: EtherType, inbound: bool, payload: &[u8]) -> Vec<u8> {
    let (source, destination) = oriented((MACS[0], MACS[1]), inbound);
    let header = Ethernet2Header {
        source,
        destination,
        ether_type,
    };
    joined(&header.to_bytes(), payload)
}

/// An SCTP common header (RFC 9260 section 3.1) and the chunks after it.
fn sctp((from, to): Pair<u16>, tag: u32, chunks: &[u8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(12 + chunks.len());
    packet.extend(from.to_be_bytes());
    packet.extend(to.to_be_bytes());
    packet.extend(tag.to_be_bytes());
    packet.extend([0; 4]);
    packet.extend_from_slice(chunks);
    let checksum = crc32c(&packet);
    packet[8..12].copy_from_slice(&checksum.to_le_bytes());
    packet
}

/// A DATA chunk (RFC 9260 section 3.3.1) that holds one whole message of
/// stream 0; `number` counts the direction's chunks.
fn sctp_data(number: u32, protocol: u32, data: &[u8]) -> Option<Vec<u8>> {
    let len = u16::try_from(16 + data.len()).ok()?;
    let mut chunk = Vec::with_capacity(16 + data.len().next_multiple_of(4));
    chunk.extend([0, 0b11]); // DATA; first and last fragment
    chunk.extend(len.to_be_bytes());
    chunk.extend(number.to_be_bytes()); // TSN
    chunk.extend([0; 2]); // stream
    chunk.extend((number as u16).to_be_bytes()); // stream sequence number
    chunk.extend(protocol.to_be_bytes());
    chunk.extend_from_slice(data);
    chunk.resize(chunk.len().next_multiple_of(4), 0);
    Some(chunk)
}

/// CRC32c with the reflected polynomial, as RFC 9260 appendix A uses it.
fn crc32c(bytes: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut table = [0; 256];
        let mut i = 0;
        while i < 256 {
            let mut c = i as u32;
            let mut bit = 0;
            while bit < 8 {
                c = if c & 1 == 1 {
                    (c >> 1) ^ 0x82F6_3B78
                } else {
                    c >> 1
                };
                bit += 1;
            }
            table[i] = c;
            i += 1;
        }
        table
    };
    !bytes.iter().fold(!0, |c, &b| {
        (c >> 8) ^ TABLE[((c ^ u32::from(b)) & 0xFF) as usize]
    })
}

/// An EtherType in hex, with or without 0x.
pub fn parse_ethertype(text: &str) -> Result<u16, String> {
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    // from_str_radix would take a sign.
    digits
        .bytes()
        .all(|b| b.is_ascii_hexdigit())
        .then(|| u16::from_str_radix(digits, 16).ok())
        .flatten()
        .filter(|&v| v >= 0x600)
        .ok_or_else(|| format!("{text:?} is not an EtherType in hex, from 0600 to ffff"))
}

/// `SRC,DST`: two ports, or two addresses of one IP version.
pub fn parse_pair<T: FromStr>(text: &str) -> Result<Pair<T>, String> {
    let pair = text
        .split_once(',')
        .and_then(|(a, b)| Some((a.parse().ok()?, b.parse().ok()?)));
    pair.ok_or_else(|| format!("{text:?} is not a source and a destination with a comma between"))
}

/// `SRC,DST,NUMBER`: two ports and a 32-bit number.
pub fn parse_ports_and_number(text: &str) -> Result<(u16, u16, u32), String> {
    let parse = || {
        let (ports, number) = text.rsplit_once(',')?;
        let (from, to) = parse_pair(ports).ok()?;
        Some((from, to, number.parse().ok()?))
    };
    parse()
        .ok_or_else(|| format!("{text:?} is not two ports and a 32-bit number with commas between"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_gives_its_check_value() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    }

    #[test]
    fn arguments_are_read_whole() {
        assert_eq!(parse_ethertype("0x806"), Ok(0x806));
        assert_eq!(parse_ethertype("88B5"), Ok(0x88B5));
        for bad in ["", "0x", "+806", "5ff", "10000", "ip"] {
            assert!(parse_ethertype(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_pair::<u16>("1000,69"), Ok((1000, 69)));
        for bad in ["1000", "1000,", "1000,65536", "1,2,3"] {
            assert!(parse_pair::<u16>(bad).is_err(), "{bad}");
        }
        assert!(parse_pair::<Ipv4Addr>("192.0.2.1,2001:db8::1").is_err());
        assert_eq!(parse_ports_and_number("1,2,4294967295"), Ok((1, 2, !0)));
        for bad in ["1,2", "1,2,4294967296", "1,2,3,4"] {
            assert!(parse_ports_and_number(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn longest_is_what_the_headers_add() {
        let ports = Some((1, 2));
        let cases = [
            HeaderOpt {
                ethertype: Some(0x800),
                ..Default::default()
            },
            HeaderOpt {
                ip_protocol: Some(46),
                ..Default::default()
            },
            HeaderOpt {
                udp: ports,
                ipv6: Some(IPV6),
                ..Default::default()
            },
            HeaderOpt {
                tcp: ports,
                ..Default::default()
            },
            HeaderOpt {
                sctp: Some((1, 2, 3)),
                ..Default::default()
            },
            HeaderOpt {
                sctp_data: Some((1, 2, 3)),
                ..Default::default()
            },
        ];
        for opt in cases {
            let mut headers = Headers::new(&opt, LINK_ETHERNET).unwrap().unwrap();
            // One byte takes the most padding an SCTP chunk can have.
            let added = headers.wrap(&[0], None).unwrap().len() - 1;
            assert_eq!(added, headers.longest() as usize, "{opt:?}");
        }
    }

    #[test]
    fn a_packet_too_long_for_its_headers_is_refused_and_not_counted() {
        for (opt, most) in [
            (
                HeaderOpt {
                    udp: Some((1, 2)),
                    ..Default::default()
                },
                65_535 - 28,
            ),
            (
                HeaderOpt {
                    tcp: Some((1, 2)),
                    ..Default::default()
                },
                65_535 - 40,
            ),
            (
                HeaderOpt {
                    tcp: Some((1, 2)),
                    ipv6: Some(IPV6),
                    ..Default::default()
                },
                65_535 - 20,
            ),
            (
                HeaderOpt {
                    udp: Some((1, 2)),
                    ipv6: Some(IPV6),
                    ..Default::default()
                },
                65_535 - 8,
            ),
            (
                HeaderOpt {
                    ip_protocol: Some(46),
                    ..Default::default()
                },
                65_535 - 20,
            ),
            (
                HeaderOpt {
                    sctp_data: Some((1, 2, 3)),
                    ..Default::default()
                },
                65_532 - 48,
            ),
        ] {
            let mut headers = Headers::new(&opt, LINK_RAW).unwrap().unwrap();
            assert!(headers.wrap(&vec![0; most + 1], None).is_none(), "{opt:?}");
            assert_eq!(headers.sent, [0; 2], "{opt:?}");
            assert!(headers.wrap(&vec![0; most], None).is_some(), "{opt:?}");
        }
    }

    #[test]
    fn counters_go_round_at_32_bits() {
        let opt = HeaderOpt {
            tcp: Some((1, 2)),
            ..Default::default()
        };
        let mut headers = Headers::new(&opt, LINK_RAW).unwrap().unwrap();
        headers.sent[0] = u32::MAX;
        headers.wrap(&[0, 0], None).unwrap();
        assert_eq!(headers.sent, [1, 0]);
    }
}
