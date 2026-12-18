//! Capture files built byte by byte from the published layouts: the pcap
//! file format (draft-ietf-opsawg-pcap) and the pcapng file format
//! (draft-ietf-opsawg-pcapng). No file here comes from a capture.

#![allow(dead_code)]

/// Byte order of a pcap file or of one pcapng section.
#[derive(Clone, Copy)]
pub enum Order {
    Little,
    Big,
}

impl Order {
    pub fn u16(self, x: u16) -> [u8; 2] {
        match self {
            Order::Little => x.to_le_bytes(),
            Order::Big => x.to_be_bytes(),
        }
    }

    pub fn u32(self, x: u32) -> [u8; 4] {
        match self {
            Order::Little => x.to_le_bytes(),
            Order::Big => x.to_be_bytes(),
        }
    }
}

/// A pcapng block: type, total length, body, total length again.
pub fn block(o: Order, block_type: u32, body: &[u8]) -> Vec<u8> {
    let len = 12 + body.len() as u32;
    let mut v = Vec::new();
    v.extend(o.u32(block_type));
    v.extend(o.u32(len));
    v.extend_from_slice(body);
    v.extend(o.u32(len));
    v
}

/// A pcapng option, padded to 32 bits.
pub fn opt(o: Order, code: u16, value: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend(o.u16(code));
    v.extend(o.u16(value.len() as u16));
    v.extend_from_slice(value);
    while v.len() % 4 != 0 {
        v.push(0);
    }
    v
}

pub const END_OF_OPTIONS: (u16, &[u8]) = (0, b"");

pub fn options(o: Order, list: &[(u16, &[u8])]) -> Vec<u8> {
    list.iter().flat_map(|(c, v)| opt(o, *c, v)).collect()
}

/// Section Header Block: byte-order magic, version 1.0, section length -1.
pub fn shb(o: Order, opts: &[(u16, &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(o.u32(0x1A2B_3C4D));
    body.extend(o.u16(1));
    body.extend(o.u16(0));
    body.extend(match o {
        Order::Little => (-1i64).to_le_bytes(),
        Order::Big => (-1i64).to_be_bytes(),
    });
    body.extend(options(o, opts));
    block(o, 0x0A0D_0D0A, &body)
}

/// Interface Description Block for link type 1 (Ethernet).
pub fn idb(o: Order, snaplen: u32, opts: &[(u16, &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(o.u16(1));
    body.extend(o.u16(0));
    body.extend(o.u32(snaplen));
    body.extend(options(o, opts));
    block(o, 1, &body)
}

/// Enhanced Packet Block on interface `iface`; the timestamp is in the
/// interface's units (microseconds when the IDB has no if_tsresol).
pub fn epb(
    o: Order,
    iface: u32,
    ts: u64,
    data: &[u8],
    orig: u32,
    opts: &[(u16, &[u8])],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(o.u32(iface));
    body.extend(o.u32((ts >> 32) as u32));
    body.extend(o.u32(ts as u32));
    body.extend(o.u32(data.len() as u32));
    body.extend(o.u32(orig));
    body.extend_from_slice(data);
    while body.len() % 4 != 0 {
        body.push(0);
    }
    body.extend(options(o, opts));
    block(o, 6, &body)
}

/// One section with an unknown option on each of SHB, IDB and EPB, a block
/// of type 0x0A carried as opaque bytes, a block of an unknown type, and a
/// copiable custom block.
pub fn pcapng_mixed() -> Vec<u8> {
    let o = Order::Little;
    let mut file = Vec::new();
    file.extend(shb(
        o,
        &[
            (1, &b"a comment"[..]),
            (0x4321, &b"xyz"[..]),
            END_OF_OPTIONS,
        ],
    ));
    file.extend(idb(
        o,
        65535,
        &[
            (2, &b"eth0"[..]),
            (0x5555, &[1u8, 2, 3, 4, 5][..]),
            END_OF_OPTIONS,
        ],
    ));
    file.extend(epb(
        o,
        0,
        0x1_0000_0002,
        &[0xde, 0xad, 0xbe, 0xef, 0x01],
        60,
        &[(1, &b"note"[..]), (0x6666, &b"q"[..]), END_OF_OPTIONS],
    ));
    let mut opaque = Vec::new();
    opaque.extend(o.u32(0x5445_5354));
    opaque.extend(o.u32(4));
    opaque.extend_from_slice(b"ABCD");
    file.extend(block(o, 0x0A, &opaque));
    file.extend(block(o, 0x0BAD_BEEF, &[1, 2, 3, 4]));
    let mut custom = Vec::new();
    custom.extend(o.u32(32473));
    custom.extend_from_slice(b"pen!");
    file.extend(block(o, 0x0000_0BAD, &custom));
    file
}

/// A pcap file: global header, then a 16-byte record header and the data
/// for each packet. `nano` picks the nanosecond magic.
pub fn pcap(o: Order, nano: bool, snaplen: u32, packets: &[(u32, u32, &[u8], u32)]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend(o.u32(if nano { 0xA1B2_3C4D } else { 0xA1B2_C3D4 }));
    v.extend(o.u16(2));
    v.extend(o.u16(4));
    v.extend(o.u32(0));
    v.extend(o.u32(0));
    v.extend(o.u32(snaplen));
    v.extend(o.u32(1));
    for (sec, frac, data, orig) in packets {
        v.extend(o.u32(*sec));
        v.extend(o.u32(*frac));
        v.extend(o.u32(data.len() as u32));
        v.extend(o.u32(*orig));
        v.extend_from_slice(data);
    }
    v
}

/// Name Resolution Block: records as (type, value), the nrb_record_end
/// record, then options.
pub fn nrb(o: Order, records: &[(u16, &[u8])], opts: &[(u16, &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    for (t, v) in records {
        body.extend(opt(o, *t, v));
    }
    body.extend(opt(o, 0, b""));
    body.extend(options(o, opts));
    block(o, 4, &body)
}

/// A record value: the address octets, then each name with its zero octet.
pub fn name_value(address: &[u8], names: &[&str]) -> Vec<u8> {
    let mut v = address.to_vec();
    for n in names {
        v.extend_from_slice(n.as_bytes());
        v.push(0);
    }
    v
}

/// if_tsresol (code 9): 10^-n seconds per unit.
pub fn if_tsresol(n: u8) -> (u16, Vec<u8>) {
    (9, vec![n])
}

/// if_tsoffset (code 14): seconds added to every time, in section order.
pub fn if_tsoffset(o: Order, seconds: i64) -> (u16, Vec<u8>) {
    let v = match o {
        Order::Little => seconds.to_le_bytes(),
        Order::Big => seconds.to_be_bytes(),
    };
    (14, v.to_vec())
}
