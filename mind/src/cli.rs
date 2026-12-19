use clap::{Args, Parser, Subcommand};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

/// Capture packets, decode them against a dictionary, publish the records.
#[derive(Parser, Debug)]
#[command(name = "mind", version, about)]
pub struct Opt {
    /// Without a subcommand `mind` captures; the options below are the
    /// capture run's.
    #[command(subcommand)]
    pub command: Option<Command>,

    /// Network interfaces to capture on. Give two for a tap that presents each
    /// direction of the link on its own port.
    pub device_name: Vec<String>,

    /// Read frames from a pcap or pcapng file instead of an interface, then
    /// exit. - is standard input.
    #[arg(long, value_name = "FILE", conflicts_with_all = ["device_name", "mock"])]
    pub pcap_file: Option<PathBuf>,

    /// Read Ethernet frames from a UDP socket, one per datagram, instead of an
    /// interface. Needs no capture privileges.
    #[arg(long, conflicts_with = "device_name")]
    pub mock: bool,

    /// Address the --mock socket binds. Every datagram that reaches it is
    /// taken as a frame, so the default accepts them from this machine only.
    #[arg(long, value_name = "ADDR", default_value = "127.0.0.1:12345")]
    pub mock_address: String,

    /// Dictionary directory. Overrides BITE_DICT_PATH.
    #[arg(long, value_name = "DIR")]
    pub dictionary: Option<PathBuf>,

    /// Decode only this interface of the dictionary. May be given more than
    /// once. Packets of the others are published undecoded; --filter keeps
    /// them out altogether.
    #[arg(long, value_name = "INTERFACE", conflicts_with_all = ["no_decode", "tap_only"])]
    pub decode: Vec<String>,

    /// Do not decode this interface of the dictionary. May be given more than
    /// once.
    #[arg(long, value_name = "INTERFACE", conflicts_with = "tap_only")]
    pub no_decode: Vec<String>,

    /// BPF filter applied to the capture, for example "udp port 40100".
    #[arg(long, value_name = "EXPR")]
    pub filter: Option<String>,

    /// UDP destination port that carries VXLAN-wrapped mirrored traffic
    /// (commonly 4789). May be given more than once. GRE and ERSPAN mirrors
    /// need no option.
    #[arg(long, value_name = "PORT")]
    pub vxlan_port: Vec<u16>,

    /// UDP destination port that carries Geneve-wrapped mirrored traffic
    /// (commonly 6081). May be given more than once.
    #[arg(long, value_name = "PORT")]
    pub geneve_port: Vec<u16>,

    /// Do not unwrap GRE or ERSPAN; publish only packets that are UDP or TCP
    /// as captured.
    #[arg(long)]
    pub no_gre_decap: bool,

    /// Capture only frames addressed to this host. The interface any is
    /// always captured so.
    #[arg(long)]
    pub no_promiscuous: bool,

    /// Keep only the first bytes of each frame, for example 128 for the
    /// headers. A packet that is cut is not decoded, and is counted as
    /// malformed. Without this it is 65535.
    #[arg(short, long, value_name = "BYTES", value_parser = clap::value_parser!(u32).range(1..=262_144), conflicts_with_all = ["pcap_file", "mock"])]
    pub snaplen: Option<u32>,

    /// Capture with this link type, one that --list-link-types gives, such as
    /// EN10MB.
    #[arg(short = 'y', long, value_name = "TYPE", value_parser = parse_datalink, conflicts_with_all = ["pcap_file", "mock"])]
    pub link_type: Option<pcap::Linktype>,

    /// List the interfaces and exit.
    #[arg(short = 'D', long)]
    pub list_interfaces: bool,

    /// List the link types the named interfaces can capture with, and exit.
    #[arg(
        short = 'L',
        long,
        requires = "device_name",
        conflicts_with = "list_interfaces"
    )]
    pub list_link_types: bool,

    /// Print the program --filter compiles to, and exit. It is compiled for
    /// the link type of --pcap-file, of --link-type or of the interface
    /// named, or else for Ethernet. Its last number but 0 is libpcap's
    /// default length, not --snaplen.
    #[arg(short = 'd', long, requires = "filter", conflicts_with_all = ["list_interfaces", "list_link_types"])]
    pub print_filter: bool,

    /// Kernel capture buffer per interface, in MiB. Raise it if the log
    /// reports frames dropped by the kernel.
    #[arg(long, value_name = "MIB", default_value_t = 32)]
    pub buffer_mb: u32,

    /// With several interfaces, the frames that may wait to be decoded. More
    /// are dropped and counted as lost in the queue. The queue takes its
    /// memory at the start, about 1 GiB at the largest value.
    #[arg(long, value_name = "N", default_value_t = 65_536, value_parser = clap::value_parser!(u32).range(1..=16_777_216))]
    pub queue_frames: u32,

    /// The same limit in MiB of frame data.
    #[arg(long, value_name = "MIB", default_value_t = 256, value_parser = clap::value_parser!(u32).range(1..=1_048_576))]
    pub queue_mb: u32,

    /// Seconds between the log lines that give each interface's frame rate
    /// and losses; 0 turns them off.
    #[arg(long, value_name = "SECONDS", default_value_t = 60)]
    pub stats_interval: u64,

    /// File of KEY=VALUE lines loaded into the environment before anything
    /// else is read from it. The name must end in `.env`.
    #[arg(long, value_name = "FILE")]
    pub env_file: Option<String>,

    /// Also write every record, pretty-printed, to completelog_<time>.log in
    /// the working directory.
    #[arg(long)]
    pub output: bool,

    /// Start the subscriber/publisher pairs from the subpub configuration.
    #[arg(long)]
    pub activate_subpubs: bool,

    /// Also write every captured frame (after --filter) to rotating capture
    /// files in this directory: `<prefix>-<UTC time>-<n>.pcap`. A file being
    /// written ends in `.part`.
    #[arg(long, value_name = "DIR")]
    pub pcap_dir: Option<PathBuf>,

    /// Stop after this many frames, counted after --filter.
    #[arg(short = 'c', long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..))]
    pub stop_packets: Option<u64>,

    /// Stop after capturing for this many seconds.
    #[arg(long, value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..), conflicts_with = "pcap_file")]
    pub stop_seconds: Option<u64>,

    /// Stop after this many finished pcap slices.
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..), requires = "pcap_dir")]
    pub stop_slices: Option<u64>,

    /// Close a pcap slice once it covers this many seconds.
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = 60,
        requires = "pcap_dir"
    )]
    pub pcap_slice_seconds: u64,

    /// Cut slices where the UTC clock passes a multiple of
    /// --pcap-slice-seconds: with 3600, on the hour.
    #[arg(long, requires = "pcap_dir")]
    pub pcap_slice_aligned: bool,

    /// Also close a pcap slice once it holds this many frames.
    #[arg(long, value_name = "N", requires = "pcap_dir", value_parser = clap::value_parser!(u64).range(1..))]
    pub pcap_slice_packets: Option<u64>,

    /// Also close a pcap slice before it would pass this many MiB, counted
    /// before compression.
    #[arg(long, value_name = "MIB", requires = "pcap_dir")]
    pub pcap_slice_mb: Option<u64>,

    /// Finished pcap slices kept on disk; the oldest beyond this are deleted.
    #[arg(long, value_name = "N", default_value_t = 60, requires = "pcap_dir")]
    pub pcap_keep: usize,

    /// The slices' format. pcapng names the interface of each frame, and its
    /// files end in .pcapng.
    #[arg(long, value_name = "FORMAT", value_enum, default_value_t = CaptureFormat::Pcap, requires = "pcap_dir")]
    pub pcap_format: CaptureFormat,

    /// Put this comment in each slice. May be given more than once. Needs
    /// --pcap-format pcapng.
    #[arg(long, value_name = "TEXT", requires = "pcap_dir", value_parser = parse_note)]
    pub pcap_comment: Vec<String>,

    /// Describe an interface in each slice, for example "eth0=north link".
    /// May be given more than once. Needs --pcap-format pcapng.
    #[arg(long, value_name = "IFACE=TEXT", requires = "pcap_dir", value_parser = parse_description)]
    pub pcap_describe: Vec<(String, String)>,

    /// Compress the slices, which then also end in .gz, .zst or .lz4. The
    /// thread that reads the frames does the compressing.
    #[arg(long, value_name = "KIND", value_enum, default_value_t = CompressKind::None, requires = "pcap_dir")]
    pub pcap_compress: CompressKind,

    /// File name prefix of the pcap slices.
    #[arg(
        long,
        value_name = "NAME",
        default_value = "capture",
        requires = "pcap_dir"
    )]
    pub pcap_prefix: String,

    /// Publish each finished pcap slice with an HTTP PUT to the REST port of
    /// a Zenoh router, for example the local island: http://127.0.0.1:8000.
    #[arg(long, value_name = "URL", requires_all = ["pcap_dir", "pcap_key"])]
    pub pcap_publish: Option<String>,

    /// Zenoh key a published slice is put on. `{host}` is replaced by the
    /// host name, for example sensor/pcap/{host}.
    #[arg(long, value_name = "KEY", requires = "pcap_publish")]
    pub pcap_key: Option<String>,

    /// Retries of a failed pcap PUT, 2 s apart and doubling.
    #[arg(long, value_name = "N", default_value_t = 5, requires = "pcap_publish")]
    pub pcap_publish_retries: u32,

    /// Only write (and publish) pcap slices: decode nothing, publish no
    /// records, bind no record socket.
    #[arg(long, requires = "pcap_dir")]
    pub tap_only: bool,

    /// Seconds the sinks are given, once input has ended or the process is
    /// told to stop, to deliver the records already published. What is not
    /// delivered by then is counted as abandoned and the exit status is 3.
    #[arg(long, value_name = "SECONDS", default_value_t = 30)]
    pub drain_seconds: u64,
}

/// Text for a pcapng option, which holds 65,535 bytes.
fn parse_note(text: &str) -> Result<String, String> {
    if text.len() > usize::from(u16::MAX) {
        return Err(format!("it has {} bytes, more than 65535", text.len()));
    }
    Ok(text.to_string())
}

fn parse_description(text: &str) -> Result<(String, String), String> {
    let (interface, about) = text
        .split_once('=')
        .filter(|(interface, _)| !interface.is_empty())
        .ok_or_else(|| format!("{text:?} is not an interface, = and a text"))?;
    Ok((interface.to_string(), parse_note(about)?))
}

/// A link type by its libpcap name, with or without DLT_.
fn parse_datalink(name: &str) -> Result<pcap::Linktype, String> {
    pcap::Linktype::from_name(name)
        .map_err(|_| format!("{name:?} is not a link type libpcap knows, such as EN10MB or RAW"))
}

/// What `mind` does instead of capturing.
#[derive(Subcommand, Debug)]
pub enum Command {
    /// Report or check transport security, without capturing or connecting.
    Security(SecurityOpt),
    /// Survey an unknown sensor's traffic from a capture file or, for a set
    /// time, an interface: talkers, ARP, flows, payload shapes. Sends nothing.
    Discover(DiscoverOpt),
    /// Work with capture files: pcap and pcapng, compressed with gzip,
    /// Zstandard or LZ4 or not.
    Cap(CapOpt),
}

#[derive(Args, Debug)]
pub struct CapOpt {
    #[command(subcommand)]
    pub action: CapAction,
}

#[derive(Subcommand, Debug)]
pub enum CapAction {
    /// Report what each capture file holds: its type and compression,
    /// encapsulation, packets, sizes, times and rates, interfaces, comments,
    /// name resolution records and SHA-256.
    Info(CapInfoOpt),
    /// Copy a capture file, changing it on the way: drop or keep packets by
    /// number or time, cut packets to a snaplen, shift their times, set
    /// packet comments, split the output, compress it. The output has the
    /// input's format, pcap or pcapng, unless --format names another; packets
    /// keep their bytes and options unless an option here changes them.
    Edit(Box<CapEditOpt>),
    /// Merge capture files into one, their packets in time order. Each file
    /// is taken to be in time order itself; `mind cap reorder` puts one in
    /// order. The files may be pcap or pcapng, compressed or not, but of one
    /// byte order. The output is one section; the files' own section headers,
    /// with their comments, are not copied.
    Merge(CapMergeOpt),
    /// Copy a capture file with its packets in time order, in the same
    /// format. The whole file is held in memory. A pcapng file out of order
    /// becomes one section, with the first section's header.
    Reorder(CapReorderOpt),
    /// Write a capture file from a hex dump, such as od -Ax -tx1 -v gives.
    /// Each line is an offset and bytes, and offset zero starts a packet.
    /// Text before the offset and after the bytes is ignored, and so are
    /// lines that start with #. A packet with a wrong offset, and bytes before
    /// the first offset zero, are reported and left out, and the exit status
    /// is then 1.
    Import(CapImportOpt),
    /// List the files of a ring capture in order, with the time each covers:
    /// the slices of --pcap-dir, or the files dumpcap writes to a ring. Every
    /// file is read to its end. One that cannot be read is reported, the
    /// others are listed, and the exit status is 1: so it often is for the
    /// file dumpcap is still writing.
    Files(CapFilesOpt),
    /// Print packets as a hex dump with their text, UTF-8 included. `mind cap
    /// import -t ISO` reads the dump back with its bytes and times.
    Dump(CapDumpOpt),
}

#[derive(Args, Debug)]
pub struct CapDumpOpt {
    /// The capture file to read: pcap or pcapng, compressed or not.
    #[arg(value_name = "INFILE")]
    pub input: PathBuf,

    /// Print only these packets: numbers, counted from 1, and ranges such as
    /// 4-9.
    #[arg(value_name = "PACKETS", value_parser = crate::cap::time::parse_range)]
    pub packets: Vec<(u64, u64)>,

    /// Print only what UDP or TCP carries, with its addresses and ports. GRE
    /// and ERSPAN are unwrapped. Other packets are left out and counted.
    #[arg(short, long)]
    pub payload: bool,

    /// Unwrap VXLAN on this UDP destination port (commonly 4789). May be
    /// given more than once.
    #[arg(long, value_name = "PORT", requires = "payload")]
    pub vxlan_port: Vec<u16>,

    /// Unwrap Geneve on this UDP destination port (commonly 6081). May be
    /// given more than once.
    #[arg(long, value_name = "PORT", requires = "payload")]
    pub geneve_port: Vec<u16>,

    /// Show only ASCII characters in the text, and a dot for each other byte.
    #[arg(short, long)]
    pub ascii: bool,
}

#[derive(Args, Debug)]
pub struct CapImportOpt {
    /// The hex dump to read; - is standard input.
    #[arg(value_name = "INFILE")]
    pub input: PathBuf,

    /// The file to write.
    #[arg(value_name = "OUTFILE")]
    pub output: PathBuf,

    /// The radix of the offsets. With none the lines hold only bytes, and
    /// all of them are one packet.
    #[arg(short, long, value_name = "RADIX", value_enum, default_value_t = OffsetRadix::Hex)]
    pub offsets: OffsetRadix,

    /// Read the time from the text before each packet. ISO is a date and
    /// time with Z or an offset from UTC; otherwise a format of %Y %m %b %d
    /// %F %H %M %S %T %R, %f for a fraction, %s for seconds since 1970 and
    /// %z for an offset from UTC. Times without one are UTC, and a date not
    /// given is today's. A packet without a time is one microsecond after
    /// the packet before it; the first one takes the current time.
    #[arg(short, long, value_name = "FORMAT")]
    pub time_format: Option<String>,

    /// Read the packet's direction, I or O, from the text before it, ahead
    /// of the time. pcap does not keep it.
    #[arg(short = 'D', long)]
    pub direction: bool,

    /// The dump shows its bytes as ASCII text too: leave that text out even
    /// where it looks like hex.
    #[arg(short, long)]
    pub ascii: bool,

    /// Groups of two or more bytes are in little-endian order.
    #[arg(long)]
    pub little_endian: bool,

    /// Read no hex dump, but any text in which each match of this regular
    /// expression is one packet. The group (?<data>...) is its bytes. The
    /// groups time, read with --time-format, dir, which starts with one of
    /// iI< for inbound or oO> for outbound, and seqno, a number kept in a
    /// pcapng file, are optional. ^ and $ match at each line. The syntax is
    /// that of the Rust regex crate, without look-around or back-references.
    #[arg(short, long, value_name = "REGEX", conflicts_with_all = ["offsets", "direction", "ascii", "little_endian"])]
    pub regex: Option<String>,

    /// How the group data holds the bytes: 2 (binary), 8 (octal), 16 (hex) or
    /// 64 (base64). White space in it is ignored.
    #[arg(short = 'b', long, value_name = "BASE", value_enum, default_value_t = DataBase::Hex, requires = "regex")]
    pub data_base: DataBase,

    /// The link type of the packets: a LINKTYPE number, or a name such as
    /// ETHERNET or RAW.
    #[arg(short, long, value_name = "TYPE", default_value = "1", value_parser = crate::cap::time::parse_link_type)]
    pub link_type: u32,

    /// Cut a longer packet into packets of this many bytes, dummy headers
    /// not counted.
    #[arg(short, long, value_name = "BYTES", default_value_t = 262_144, value_parser = clap::value_parser!(u32).range(1..=16_000_000))]
    pub max_packet: u32,

    /// Name the interface in a pcapng file.
    #[arg(short = 'N', long, value_name = "NAME")]
    pub interface_name: Option<String>,

    /// The output's format.
    #[arg(long, value_name = "FORMAT", value_enum, default_value_t = CaptureFormat::Pcapng)]
    pub format: CaptureFormat,

    /// Compress the output.
    #[arg(long, value_name = "KIND", value_enum, default_value_t = CompressKind::None)]
    pub compress: CompressKind,

    #[command(flatten)]
    pub headers: HeaderOpt,
}

// A doc comment here would replace the help text of the command that
// flattens these options.
#[derive(Args, Debug, Default)]
#[command(next_help_heading = "Dummy headers")]
pub struct HeaderOpt {
    /// Put an Ethernet header with this EtherType, in hex, before each packet.
    #[arg(short, long, value_name = "HEX", group = "header", value_parser = crate::cap::headers::parse_ethertype)]
    pub ethertype: Option<u16>,

    /// Put an IP header with this protocol number before each packet. IP
    /// headers need the link type ETHERNET, which gets an Ethernet header
    /// too, RAW, IPV4 or IPV6. An inbound packet has source and destination
    /// exchanged.
    #[arg(short, long, value_name = "NUMBER", groups = ["header", "in-ip"])]
    pub ip_protocol: Option<u8>,

    /// Put UDP and IP headers before each packet.
    #[arg(short, long, value_name = "SRCPORT,DSTPORT", groups = ["header", "in-ip"], value_parser = crate::cap::headers::parse_pair::<u16>)]
    pub udp: Option<(u16, u16)>,

    /// Put TCP and IP headers before each packet. Each direction's sequence
    /// numbers start at 0.
    #[arg(short = 'T', long, value_name = "SRCPORT,DSTPORT", groups = ["header", "in-ip"], value_parser = crate::cap::headers::parse_pair::<u16>)]
    pub tcp: Option<(u16, u16)>,

    /// Put SCTP and IP headers before each packet, which holds SCTP chunks.
    #[arg(short, long, value_name = "SRCPORT,DSTPORT,TAG", groups = ["header", "in-ip"], value_parser = crate::cap::headers::parse_ports_and_number)]
    pub sctp: Option<(u16, u16, u32)>,

    /// Put an SCTP DATA chunk header with this payload protocol identifier,
    /// and SCTP and IP headers, before each packet.
    #[arg(short = 'S', long, value_name = "SRCPORT,DSTPORT,PPI", groups = ["header", "in-ip"], value_parser = crate::cap::headers::parse_ports_and_number)]
    pub sctp_data: Option<(u16, u16, u32)>,

    /// The addresses of the IP headers, which are then IPv4. Without this or
    /// --ipv6 they are 192.0.2.1 and 192.0.2.2, or 2001:db8::1 and
    /// 2001:db8::2 with the link type IPV6.
    #[arg(short = '4', long, value_name = "SRC,DST", requires = "in-ip", conflicts_with = "ipv6", value_parser = crate::cap::headers::parse_pair::<Ipv4Addr>)]
    pub ipv4: Option<(Ipv4Addr, Ipv4Addr)>,

    /// The addresses of the IP headers, which are then IPv6.
    #[arg(short = '6', long, value_name = "SRC,DST", requires = "in-ip", value_parser = crate::cap::headers::parse_pair::<Ipv6Addr>)]
    pub ipv6: Option<(Ipv6Addr, Ipv6Addr)>,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataBase {
    #[value(name = "2")]
    Binary,
    #[value(name = "8")]
    Octal,
    #[value(name = "16")]
    Hex,
    #[value(name = "64")]
    Base64,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum OffsetRadix {
    Hex,
    Oct,
    Dec,
    None,
}

#[derive(Args, Debug)]
pub struct CapMergeOpt {
    /// The file to write.
    #[arg(short, long, value_name = "OUTFILE")]
    pub write: PathBuf,

    /// The capture files to merge. Packets with the same time are written in
    /// the order the files are given.
    #[arg(value_name = "INFILE", required = true)]
    pub inputs: Vec<PathBuf>,

    /// Write all packets of the first file, then all of the second, and so
    /// on, whatever their times.
    #[arg(short, long)]
    pub append: bool,

    /// The output's format. pcap holds packets of one link type, and no
    /// comments, names or interfaces.
    #[arg(long, value_name = "FORMAT", value_enum, default_value_t = CaptureFormat::Pcapng)]
    pub format: CaptureFormat,

    /// Which interface descriptions become one. Two match when their link
    /// type, snaplen and every option are equal.
    #[arg(long, value_name = "MODE", value_enum, default_value_t = InterfaceMode::All)]
    pub interfaces: InterfaceMode,

    /// Keep at most this many captured bytes of each packet.
    #[arg(long, value_name = "BYTES")]
    pub snaplen: Option<usize>,

    /// Leave out the comment "File created by merging:" and the list of
    /// files, as they were named here. It is also left out when it is longer
    /// than 65535 bytes.
    #[arg(long)]
    pub no_merging_comment: bool,

    /// Compress the output.
    #[arg(long, value_name = "KIND", value_enum, default_value_t = CompressKind::None)]
    pub compress: CompressKind,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterfaceMode {
    /// Copy every description.
    None,
    /// Merge them if every file has the same ones, in the same order, before
    /// its first packet.
    All,
    /// Merge any that match, within one file or across files.
    Any,
}

#[derive(Args, Debug)]
pub struct CapReorderOpt {
    /// The capture file to read: pcap or pcapng, compressed or not.
    #[arg(value_name = "INFILE")]
    pub input: PathBuf,

    /// The file to write.
    #[arg(value_name = "OUTFILE")]
    pub output: PathBuf,

    /// Write no file if the packets are in time order already.
    #[arg(short = 'n', long)]
    pub skip_ordered: bool,

    /// Compress the output.
    #[arg(long, value_name = "KIND", value_enum, default_value_t = CompressKind::None)]
    pub compress: CompressKind,
}

#[derive(Args, Debug)]
pub struct CapEditOpt {
    /// The capture file to read: pcap or pcapng, compressed or not.
    #[arg(value_name = "INFILE")]
    pub input: PathBuf,

    /// The file to write. With --split-packets or --split-seconds, each file
    /// takes _NNNNN_YYYYmmddHHMMSS before the extension: its number from
    /// 00000 and the UTC time of its first packet.
    #[arg(value_name = "OUTFILE")]
    pub output: PathBuf,

    /// Packet numbers, counted from 1, and ranges such as 4-9: these are
    /// dropped, or with --keep they are the only packets written.
    #[arg(value_name = "PACKETS", value_parser = crate::cap::time::parse_range)]
    pub packets: Vec<(u64, u64)>,

    /// Write only the listed packets.
    #[arg(long)]
    pub keep: bool,

    /// Keep only packets at or after this time: YYYY-MM-DDTHH:MM:SS[.n]
    /// with Z or an offset such as +01:00 (a space may stand for the T), or
    /// seconds since 1970 with an optional fraction after . or ,.
    #[arg(long, value_name = "TIME", value_parser = crate::cap::time::parse_time)]
    pub from: Option<std::time::Duration>,

    /// Keep only packets before this time, written as for --from.
    #[arg(long, value_name = "TIME", value_parser = crate::cap::time::parse_time)]
    pub before: Option<std::time::Duration>,

    /// Keep at most this many captured bytes of each packet.
    #[arg(long, value_name = "BYTES")]
    pub snaplen: Option<usize>,

    /// Lower each packet's original length by the bytes --snaplen and
    /// --chop remove.
    #[arg(long)]
    pub adjust_original: bool,

    /// Add this many seconds, with an optional fraction and sign, to the
    /// time of every packet written.
    #[arg(long, value_name = "SECONDS", allow_hyphen_values = true, value_parser = crate::cap::time::parse_shift)]
    pub time_shift: Option<crate::cap::time::Shift>,

    /// Set the comment of packet N, counted from 1 in the input. Repeat for
    /// more packets; for one packet given twice the last one counts. It
    /// replaces the packet's comments unless --keep-comments. pcapng only.
    #[arg(long, value_name = "N:TEXT", value_parser = crate::cap::time::parse_comment)]
    pub comment: Vec<(u64, String)>,

    /// Add each --comment to the packet's comments instead of replacing them.
    #[arg(long, requires = "comment")]
    pub keep_comments: bool,

    /// Drop a packet whose captured length and bytes equal one of the 4
    /// packets written before it.
    #[arg(long, conflicts_with_all = ["dedup_window", "dedup_seconds"])]
    pub dedup: bool,

    /// Drop a packet that equals one of the N-1 packets written before it.
    #[arg(long, value_name = "N", conflicts_with = "dedup_seconds", value_parser = clap::value_parser!(u64).range(0..=1_000_000))]
    pub dedup_window: Option<u64>,

    /// Drop a packet that equals a packet written no more than this many
    /// seconds before it. Assumes the packets are in time order.
    #[arg(long, value_name = "SECONDS", value_parser = crate::cap::time::parse_interval)]
    pub dedup_seconds: Option<std::time::Duration>,

    /// Leave this many leading bytes out of the duplicate comparison, unless
    /// the packet is no longer than that.
    #[arg(long, value_name = "BYTES", default_value_t = 0)]
    pub dedup_ignore: usize,

    /// Remove bytes from each packet: [OFFSET:]LEN. A positive LEN removes
    /// LEN bytes from the start, OFFSET bytes in; a negative LEN removes
    /// them from the end, -OFFSET bytes before it. Give at most one of each.
    /// The chops come before --snaplen.
    #[arg(long, value_name = "[OFFSET:]LEN", allow_hyphen_values = true, value_parser = crate::cap::time::parse_chop)]
    pub chop: Vec<crate::cap::time::Chop>,

    /// Put the packets in time order as they are written. 0 or more: a
    /// packet earlier than the one before it gets that packet's time plus
    /// this many seconds. Negative: every packet gets the time of the one
    /// before it plus this many seconds, so -0 gives all the first's time.
    #[arg(long, value_name = "SECONDS", allow_hyphen_values = true, value_parser = crate::cap::time::parse_shift)]
    pub strict_order: Option<crate::cap::time::Shift>,

    /// Set the time of packet N, counted from 1 in the input, written as
    /// for --from. Repeat for more packets.
    #[arg(long, value_name = "N:TIME", value_parser = crate::cap::time::parse_set_time)]
    pub set_time: Vec<(u64, std::time::Duration)>,

    /// Write this link type in the pcap header or every interface
    /// description: a LINKTYPE number, or a name such as ETHERNET or RAW.
    /// The packets themselves are not changed.
    #[arg(long, value_name = "TYPE", value_parser = crate::cap::time::parse_link_type)]
    pub link_type: Option<u32>,

    /// Start a new output file after this many packets.
    #[arg(long, value_name = "N", conflicts_with = "split_seconds", value_parser = clap::value_parser!(u64).range(1..))]
    pub split_packets: Option<u64>,

    /// Start a new output file for each interval of this many seconds,
    /// counted from the time of the first packet that has one.
    #[arg(long, value_name = "SECONDS", value_parser = crate::cap::time::parse_interval)]
    pub split_seconds: Option<std::time::Duration>,

    /// Write this format instead of the input's. A pcap file holds one link
    /// type and no comments, names or other options: what it cannot hold is
    /// left out, and a packet without a time or of a second link type is an
    /// error.
    #[arg(long, value_name = "FORMAT", value_enum)]
    pub format: Option<CaptureFormat>,

    /// Compress the output.
    #[arg(long, value_name = "KIND", value_enum, default_value_t = CompressKind::None)]
    pub compress: CompressKind,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureFormat {
    /// pcap with times in microseconds; finer times are cut.
    Pcap,
    /// pcap with times in nanoseconds; finer times are cut.
    PcapNano,
    Pcapng,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompressKind {
    None,
    Gzip,
    Zstd,
    Lz4,
}

#[derive(Args, Debug)]
pub struct CapFilesOpt {
    /// The directory, or one file of the set to list.
    #[arg(value_name = "PATH")]
    pub path: PathBuf,

    /// List only files with packets at or after this time, for example
    /// 2026-03-04T12:00:00Z.
    #[arg(long, value_name = "TIME", value_parser = crate::cap::time::parse_time)]
    pub from: Option<std::time::Duration>,

    /// List only files with packets before this time.
    #[arg(long, value_name = "TIME", value_parser = crate::cap::time::parse_time)]
    pub to: Option<std::time::Duration>,

    /// Print only the paths, one a line.
    #[arg(long, conflicts_with = "json")]
    pub paths: bool,

    /// Print the sets as one JSON array.
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct CapInfoOpt {
    /// The capture files. A file that cannot be read is reported on standard
    /// error, the others are still reported, and the exit status is 1.
    #[arg(value_name = "FILE", required = true)]
    pub files: Vec<PathBuf>,

    /// Print the reports as one JSON array, with raw values.
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct DiscoverOpt {
    /// A pcap or pcapng file to survey.
    #[arg(
        value_name = "FILE",
        required_unless_present = "iface",
        conflicts_with = "iface"
    )]
    pub pcap: Option<PathBuf>,

    /// Capture on this interface instead (needs capture privileges).
    #[arg(long, value_name = "NAME")]
    pub iface: Option<String>,

    /// How long to capture on --iface.
    #[arg(long, value_name = "SECONDS", default_value_t = 30)]
    pub seconds: u64,

    /// BPF filter, for example "not port 22".
    #[arg(long, value_name = "EXPR")]
    pub filter: Option<String>,

    /// Also decode flows on a port a dictionary interface claims, and count
    /// their message types.
    #[arg(long, value_name = "DIR")]
    pub dictionary: Option<PathBuf>,

    /// Name the IP addresses seen by this file in the format of /etc/hosts.
    /// May be given more than once; the first name counts. No name is asked
    /// for on the network.
    #[arg(long, value_name = "FILE")]
    pub hosts: Vec<PathBuf>,

    /// Name the hardware addresses seen by this file in the format of
    /// /etc/ethers: an address and a name on each line.
    #[arg(long, value_name = "FILE")]
    pub ethers: Vec<PathBuf>,

    /// Give the vendor of each hardware address by this registry of the IEEE
    /// in CSV: oui.csv, mam.csv, oui36.csv or iab.csv. May be given more than once.
    #[arg(long, value_name = "FILE")]
    pub oui: Vec<PathBuf>,

    /// Print the survey as JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct SecurityOpt {
    #[command(subcommand)]
    pub action: SecurityAction,
}

#[derive(Subcommand, Debug)]
pub enum SecurityAction {
    /// Print what every publisher and sink will use: transport, protocol,
    /// minimum TLS version, key-exchange groups, client authentication, the
    /// crypto provider and whether the FIPS module is active.
    Show(SecurityShow),
    /// Exit non-zero, with the messages a capture run would stop with, if
    /// any path does not meet the security block.
    Check(SecurityCommon),
}

#[derive(Args, Debug)]
pub struct SecurityCommon {
    /// The capture run's env file, so the same configuration is read.
    #[arg(long, value_name = "FILE")]
    pub env_file: Option<String>,

    /// Include the publishers of the subpub configuration, as a capture run
    /// with --activate-subpubs would bind them.
    #[arg(long)]
    pub activate_subpubs: bool,
}

#[derive(Args, Debug)]
pub struct SecurityShow {
    #[command(flatten)]
    pub common: SecurityCommon,

    /// Print the report as JSON.
    #[arg(long)]
    pub json: bool,

    /// Perform one TLS handshake with this subscriber's endpoint and report
    /// the negotiated version, cipher suite and key-exchange group. No
    /// record is sent.
    #[arg(long, value_name = "SUBSCRIBER")]
    pub probe: Option<String>,
}
