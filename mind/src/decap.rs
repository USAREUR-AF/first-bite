//! Finding the IP packet in a frame: past the link header and MPLS labels, and
//! inside the tunnels that carry mirrored traffic.
//!
//! A mirror port on the same switch delivers frames as they were. A remote
//! mirror delivers each frame wrapped in an outer IP packet: in GRE (plain
//! GRE-tunnelled mirroring and ERSPAN) or in VXLAN or Geneve (traffic mirroring
//! in virtualised networks). The record must describe the mirrored packet, not
//! the tunnel, so the pipeline unwraps these before it looks for a message.

use etherparse::{EtherType, SlicedPacket};

use crate::pipeline::Skip;
use crate::source::LinkType;

/// What a tunnel header was found to carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tunnel {
    /// GRE carrying an Ethernet frame (protocol type 0x6558).
    GreEthernet,
    /// GRE carrying an IPv4 or IPv6 packet.
    GreIp,
    /// ERSPAN type I: GRE protocol 0x88BE with no ERSPAN header.
    ErspanI,
    /// ERSPAN type II: GRE protocol 0x88BE with an 8-byte ERSPAN header.
    ErspanII,
    /// ERSPAN type III: GRE protocol 0x22EB with a 12-byte header and an
    /// optional 8-byte sub-header.
    ErspanIII,
    /// VXLAN: an 8-byte header after UDP, carrying an Ethernet frame.
    Vxlan,
    /// Geneve: an 8-byte header and its options after UDP, carrying an
    /// Ethernet frame or an IP packet.
    Geneve,
}

const GRE_CHECKSUM: u8 = 0x80;
const GRE_ROUTING: u8 = 0x40;
const GRE_KEY: u8 = 0x20;
const GRE_SEQUENCE: u8 = 0x10;

const PROTO_TRANSPARENT_ETHERNET: u16 = 0x6558;
const PROTO_ERSPAN_I_II: u16 = 0x88BE;
const PROTO_ERSPAN_III: u16 = 0x22EB;
const PROTO_IPV4: u16 = 0x0800;
const PROTO_IPV6: u16 = 0x86DD;
const PROTO_MPLS: u16 = 0x8847;
const PROTO_MPLS_MULTICAST: u16 = 0x8848;

/// The headers of a frame, from the link header to the transport. A Linux
/// cooked header and MPLS labels, which `etherparse` does not slice, are
/// skipped.
pub fn slice(link: LinkType, data: &[u8]) -> Result<SlicedPacket<'_>, Skip> {
    let malformed = |e: etherparse::err::packet::SliceError| Skip::Malformed(e.to_string());
    let mut sliced = match link {
        LinkType::Ethernet => SlicedPacket::from_ethernet(data),
        LinkType::RawIp => SlicedPacket::from_ip(data),
        LinkType::LinuxSll | LinkType::LinuxSll2 => {
            let cooked = cooked(link, data)
                .ok_or_else(|| Skip::Malformed("a cut Linux cooked header".to_string()))?;
            let protocol = cooked.protocol.ok_or(Skip::NotTransport)?;
            SlicedPacket::from_ether_type(EtherType(protocol), cooked.payload)
        }
    }
    .map_err(malformed)?;
    // Each pass takes at least one label off, so this ends.
    while let Some(payload) = sliced.ether_payload().filter(|p| is_mpls(p.ether_type.0)) {
        let (link, inner) = mpls_inner(payload.payload).ok_or(Skip::NotTransport)?;
        sliced = match link {
            LinkType::Ethernet => SlicedPacket::from_ethernet(inner),
            _ => SlicedPacket::from_ip(inner),
        }
        .map_err(malformed)?;
    }
    Ok(sliced)
}

/// What a Linux cooked header says.
#[derive(Debug, PartialEq, Eq)]
pub struct Cooked<'a> {
    /// The Ethernet protocol type of the payload, if it has one.
    pub protocol: Option<u16>,
    /// The sender's link-layer address.
    pub address: &'a [u8],
    pub payload: &'a [u8],
}

/// Reads a cooked header by the description of LINKTYPE_LINUX_SLL or
/// LINKTYPE_LINUX_SLL2. `None` if it is cut.
pub fn cooked(link: LinkType, data: &[u8]) -> Option<Cooked<'_>> {
    let word = |at: usize| u16::from_be_bytes([data[at], data[at + 1]]);
    let (hardware, length, address, protocol, payload) = if link == LinkType::LinuxSll2 {
        let payload = data.get(20..)?;
        (
            word(8),
            usize::from(data[11]),
            &data[12..20],
            word(0),
            payload,
        )
    } else {
        let payload = data.get(16..)?;
        (
            word(2),
            usize::from(word(4)),
            &data[6..14],
            word(14),
            payload,
        )
    };
    // Netlink, radiotap and Frame Relay: the protocol field is none of
    // Ethernet's. Values under 0x0600 stand for other payloads.
    let other = matches!(hardware, 824 | 803 | 770) || protocol < 0x0600;
    Some(Cooked {
        protocol: (!other).then_some(protocol),
        address: &address[..length.min(8)],
        payload,
    })
}

pub fn is_mpls(ethertype: u16) -> bool {
    matches!(ethertype, PROTO_MPLS | PROTO_MPLS_MULTICAST)
}

/// What follows an MPLS label stack (RFC 3032). The stack does not say what
/// it carries: the first four bits after it are 4 or 6 for an IP packet, and 0
/// for a pseudowire's control word (RFC 4385), after which comes an Ethernet
/// frame. A pseudowire without a control word cannot be told apart.
fn mpls_inner(stack: &[u8]) -> Option<(LinkType, &[u8])> {
    let mut labels = stack.as_chunks::<4>().0.iter();
    let count = labels.position(|label| label[2] & 1 == 1)? + 1;
    let rest = &stack[count * 4..];
    match rest.first()? >> 4 {
        4 | 6 => Some((LinkType::RawIp, rest)),
        0 => Some((LinkType::Ethernet, rest.get(4..)?)),
        _ => None,
    }
}

/// The packet inside a GRE header, given the bytes that follow the outer IP
/// header. `None` when the header is not one this function understands or the
/// bytes are too short.
pub fn gre_inner(gre: &[u8]) -> Option<(Tunnel, LinkType, &[u8])> {
    let flags = *gre.first()?;
    let version = gre.get(1)? & 0x07;
    let protocol = u16::from_be_bytes([*gre.get(2)?, *gre.get(3)?]);
    // Version 1 is PPTP's variant; source routing was deprecated by RFC 2784.
    if version != 0 || flags & GRE_ROUTING != 0 {
        return None;
    }
    let mut offset = 4;
    if flags & GRE_CHECKSUM != 0 {
        offset += 4;
    }
    if flags & GRE_KEY != 0 {
        offset += 4;
    }
    let has_sequence = flags & GRE_SEQUENCE != 0;
    if has_sequence {
        offset += 4;
    }
    let rest = gre.get(offset..)?;
    match protocol {
        PROTO_TRANSPARENT_ETHERNET => Some((Tunnel::GreEthernet, LinkType::Ethernet, rest)),
        PROTO_IPV4 | PROTO_IPV6 => Some((Tunnel::GreIp, LinkType::RawIp, rest)),
        PROTO_MPLS | PROTO_MPLS_MULTICAST => {
            let (link, inner) = mpls_inner(rest)?;
            let tunnel = match link {
                LinkType::Ethernet => Tunnel::GreEthernet,
                _ => Tunnel::GreIp,
            };
            Some((tunnel, link, inner))
        }
        // Type II always carries a GRE sequence number; type I never does and
        // has no ERSPAN header at all.
        PROTO_ERSPAN_I_II if has_sequence => {
            Some((Tunnel::ErspanII, LinkType::Ethernet, rest.get(8..)?))
        }
        PROTO_ERSPAN_I_II => Some((Tunnel::ErspanI, LinkType::Ethernet, rest)),
        PROTO_ERSPAN_III => {
            let header = rest.get(..12)?;
            // The O bit, the last bit of the header, announces a sub-header.
            let sub_header = if header[11] & 0x01 != 0 { 8 } else { 0 };
            Some((
                Tunnel::ErspanIII,
                LinkType::Ethernet,
                rest.get(12 + sub_header..)?,
            ))
        }
        _ => None,
    }
}

/// The Ethernet frame inside a VXLAN header, given the UDP payload. `None`
/// unless the header's "VNI present" flag is set.
pub fn vxlan_inner(udp_payload: &[u8]) -> Option<(Tunnel, LinkType, &[u8])> {
    let header = udp_payload.get(..8)?;
    if header[0] & 0x08 == 0 {
        return None;
    }
    Some((Tunnel::Vxlan, LinkType::Ethernet, &udp_payload[8..]))
}

/// The packet inside a Geneve header (RFC 8926), given the UDP payload. `None`
/// for a control packet, an unknown version, and a header with a critical
/// option, which may change what the payload means.
pub fn geneve_inner(udp_payload: &[u8]) -> Option<(Tunnel, LinkType, &[u8])> {
    const CONTROL: u8 = 0x80;
    const CRITICAL: u8 = 0x40;
    let header = udp_payload.get(..8)?;
    if header[0] >> 6 != 0 || header[1] & (CONTROL | CRITICAL) != 0 {
        return None;
    }
    let options = usize::from(header[0] & 0x3F) * 4;
    let inner = udp_payload.get(8 + options..)?;
    let link = match u16::from_be_bytes([header[2], header[3]]) {
        PROTO_TRANSPARENT_ETHERNET => LinkType::Ethernet,
        PROTO_IPV4 | PROTO_IPV6 => LinkType::RawIp,
        _ => return None,
    };
    Some((Tunnel::Geneve, link, inner))
}

#[cfg(test)]
mod tests {
    use super::*;

    const INNER: &[u8] = &[0xAA, 0xBB, 0xCC];

    fn with(header: &[u8]) -> Vec<u8> {
        let mut bytes = header.to_vec();
        bytes.extend_from_slice(INNER);
        bytes
    }

    #[test]
    fn plain_gre_carrying_ethernet() {
        let bytes = with(&[0x00, 0x00, 0x65, 0x58]);
        assert_eq!(
            gre_inner(&bytes),
            Some((Tunnel::GreEthernet, LinkType::Ethernet, INNER))
        );
    }

    #[test]
    fn gre_with_key_and_checksum_carrying_ip() {
        let bytes = with(&[0xA0, 0x00, 0x08, 0x00, 0, 0, 0, 0, 0, 0, 0, 7]);
        assert_eq!(
            gre_inner(&bytes),
            Some((Tunnel::GreIp, LinkType::RawIp, INNER))
        );
    }

    #[test]
    fn erspan_type_i_has_no_erspan_header() {
        let bytes = with(&[0x00, 0x00, 0x88, 0xBE]);
        assert_eq!(
            gre_inner(&bytes),
            Some((Tunnel::ErspanI, LinkType::Ethernet, INNER))
        );
    }

    #[test]
    fn erspan_type_ii_skips_sequence_and_eight_byte_header() {
        let mut header = vec![0x10, 0x00, 0x88, 0xBE, 0, 0, 0, 1];
        header.extend_from_slice(&[0x10, 0x64, 0x00, 0x01, 0, 0, 0, 0]);
        let bytes = with(&header);
        assert_eq!(
            gre_inner(&bytes),
            Some((Tunnel::ErspanII, LinkType::Ethernet, INNER))
        );
    }

    #[test]
    fn erspan_type_iii_with_and_without_sub_header() {
        let mut header = vec![0x10, 0x00, 0x22, 0xEB, 0, 0, 0, 1];
        header.extend_from_slice(&[0x20, 0x64, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            gre_inner(&with(&header)),
            Some((Tunnel::ErspanIII, LinkType::Ethernet, INNER))
        );
        let last = header.len() - 1;
        header[last] |= 0x01;
        header.extend_from_slice(&[0u8; 8]);
        assert_eq!(
            gre_inner(&with(&header)),
            Some((Tunnel::ErspanIII, LinkType::Ethernet, INNER))
        );
    }

    #[test]
    fn unknown_or_truncated_gre_is_not_unwrapped() {
        assert_eq!(gre_inner(&[0x00, 0x00, 0x12, 0x34, 1, 2]), None);
        assert_eq!(gre_inner(&[0x00, 0x01, 0x65, 0x58, 1, 2]), None); // version 1
        assert_eq!(gre_inner(&[0x40, 0x00, 0x65, 0x58, 1, 2]), None); // routing
        assert_eq!(gre_inner(&[0x10, 0x00, 0x88, 0xBE, 0, 0, 0, 1, 0, 0]), None);
        assert_eq!(gre_inner(&[0x00, 0x00]), None);
        assert_eq!(gre_inner(&[]), None);
    }

    #[test]
    fn vxlan_needs_the_vni_flag() {
        let bytes = with(&[0x08, 0, 0, 0, 0, 0, 0x2A, 0]);
        assert_eq!(
            vxlan_inner(&bytes),
            Some((Tunnel::Vxlan, LinkType::Ethernet, INNER))
        );
        assert_eq!(vxlan_inner(&with(&[0x00, 0, 0, 0, 0, 0, 0x2A, 0])), None);
        assert_eq!(vxlan_inner(&[0x08, 0, 0]), None);
    }

    #[test]
    fn geneve_skips_its_options() {
        let plain = [0x00, 0x00, 0x65, 0x58, 0, 0, 0x2A, 0];
        let ethernet = Some((Tunnel::Geneve, LinkType::Ethernet, INNER));
        assert_eq!(geneve_inner(&with(&plain)), ethernet);
        let mut options = vec![0x02, 0x00, 0x65, 0x58, 0, 0, 0x2A, 0];
        options.extend([1, 2, 3, 1, 9, 9, 9, 9]);
        assert_eq!(geneve_inner(&with(&options)), ethernet);
        let ip = [0x00, 0x00, 0x08, 0x00, 0, 0, 0x2A, 0];
        assert_eq!(
            geneve_inner(&with(&ip)),
            Some((Tunnel::Geneve, LinkType::RawIp, INNER))
        );
        for refused in [
            [0x40, 0x00, 0x65, 0x58], // version 1
            [0x00, 0x80, 0x65, 0x58], // control
            [0x00, 0x40, 0x65, 0x58], // critical option
            [0x00, 0x00, 0x12, 0x34], // unknown payload
            [0x3F, 0x00, 0x65, 0x58], // options past the end
        ] {
            let header = [&refused[..], &[0, 0, 0x2A, 0]].concat();
            assert_eq!(geneve_inner(&with(&header)), None, "{refused:?}");
        }
        assert_eq!(geneve_inner(&plain[..7]), None);
    }

    #[test]
    fn a_label_stack_ends_at_its_bottom_bit() {
        let label = |bottom: u8| [0x00, 0x06, 0x40 | bottom, 64];
        let stack = |labels: &[u8], rest: &[u8]| {
            let mut bytes: Vec<u8> = labels.iter().flat_map(|&b| label(b)).collect();
            bytes.extend(rest);
            bytes
        };
        let ip = [0x45, 1, 2];
        for labels in [&[1][..], &[0, 1], &[0, 0, 0, 1]] {
            assert_eq!(
                mpls_inner(&stack(labels, &ip)),
                Some((LinkType::RawIp, &ip[..]))
            );
        }
        assert_eq!(
            mpls_inner(&stack(&[1], &[0, 0, 0, 7, 0xAA])),
            Some((LinkType::Ethernet, &[0xAA][..]))
        );
        assert_eq!(mpls_inner(&stack(&[0, 0], &ip)), None); // no bottom
        assert_eq!(mpls_inner(&stack(&[1], &[0x10, 0, 0, 0])), None);
        assert_eq!(mpls_inner(&stack(&[1], &[])), None);
        assert_eq!(mpls_inner(&stack(&[1], &[0, 0, 0])), None);
        let gre = [&[0, 0, 0x88, 0x47][..], &stack(&[1], &ip)].concat();
        assert_eq!(
            gre_inner(&gre),
            Some((Tunnel::GreIp, LinkType::RawIp, &ip[..]))
        );
    }

    #[test]
    fn cooked_headers_are_read_in_both_versions() {
        let address = [2, 0, 0, 0, 0, 1, 0, 0];
        let v1 = |hardware: u16, protocol: u16| {
            let mut h = vec![0, 0];
            h.extend(hardware.to_be_bytes());
            h.extend([0, 6]);
            h.extend(address);
            h.extend(protocol.to_be_bytes());
            with(&h)
        };
        let v2 = |hardware: u16, protocol: u16| {
            let mut h = protocol.to_be_bytes().to_vec();
            h.extend([0, 0, 0, 0, 0, 3]);
            h.extend(hardware.to_be_bytes());
            h.extend([4, 6]);
            h.extend(address);
            with(&h)
        };
        let read = |protocol| {
            Some(Cooked {
                protocol,
                address: &address[..6],
                payload: INNER,
            })
        };
        for (hardware, protocol, expected) in [
            (1, 0x0800, Some(0x0800)),
            (1, 0x0004, None),
            (824, 0x0800, None),
        ] {
            let (one, two) = (v1(hardware, protocol), v2(hardware, protocol));
            assert_eq!(cooked(LinkType::LinuxSll, &one), read(expected));
            assert_eq!(cooked(LinkType::LinuxSll2, &two), read(expected));
        }
        assert_eq!(cooked(LinkType::LinuxSll, &[0; 15]), None);
        assert_eq!(cooked(LinkType::LinuxSll2, &[0; 19]), None);
        // A length past the field, which holds only eight bytes.
        let mut long = v1(1, 0x0800);
        long[5] = 20;
        assert_eq!(
            cooked(LinkType::LinuxSll, &long).unwrap().address,
            &address[..]
        );
    }
}
