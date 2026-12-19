# first-bite

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./icon/first-bite-wordmark-dark.svg">
  <img alt="first-bite: the first bite of every byte, before it reaches its addressee" src="./icon/first-bite-wordmark-light.svg" width="520">
</picture>

[![CI](https://github.com/USAREUR-AF/first-bite/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/USAREUR-AF/first-bite/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/USAREUR-AF/first-bite/badge)](https://scorecard.dev/viewer/?uri=github.com/USAREUR-AF/first-bite)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16721/badge)](https://www.bestpractices.dev/projects/16721)
[![fuzzing](https://github.com/USAREUR-AF/first-bite/actions/workflows/cflite_batch.yml/badge.svg?branch=main)](https://github.com/USAREUR-AF/first-bite/actions/workflows/cflite_batch.yml)
[![cargo-audit](https://github.com/USAREUR-AF/first-bite/actions/workflows/rust-audit.yml/badge.svg?branch=main)](https://github.com/USAREUR-AF/first-bite/actions/workflows/rust-audit.yml)
[![cargo-deny](https://github.com/USAREUR-AF/first-bite/actions/workflows/cargo-deny.yml/badge.svg?branch=main)](https://github.com/USAREUR-AF/first-bite/actions/workflows/cargo-deny.yml)
[![licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue.svg)](LICENSE)
[![docs](https://img.shields.io/badge/docs-usareur--af.github.io-blue.svg)](https://usareur-af.github.io/first-bite/)
<!-- To add when the first release exists (docs/security/scorecard.md):
[![release](https://img.shields.io/github/v/release/USAREUR-AF/first-bite?sort=semver)](https://github.com/USAREUR-AF/first-bite/releases/latest)
-->

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/how-it-works-dark.svg">
  <img src="docs/img/how-it-works.svg" width="100%" alt="Two native systems exchange binary messages on a link. A tap or a switch mirror port sends a copy of every frame one way to first-bite, which captures it, decodes it against a dictionary of JSON files and publishes one record of typed values per message, as JSON or CBOR, on a ZeroMQ PUB socket. Object storage, an HTTP endpoint, a Zenoh data fabric, a Cursor-on-Target transform and a subscriber of the owner's own read the records. Nothing is sent back to the link, so the native systems are not delayed, blocked or altered.">
</picture>

**first-bite takes binary messages off the wire and hands them, decoded, to
the software their owner authorises.** It listens on a network tap or a
switch mirror port, local or tunnelled (ERSPAN, GRE, VXLAN or Geneve), decodes each
fixed-layout message against a dictionary, and publishes one record per
message on a ZeroMQ PUB socket: typed values, as JSON by default or CBOR. Sinks forward the records to S3-compatible
storage, Azure Blob, an HTTP endpoint, a Zenoh data fabric or a file, and
deliver Cursor-on-Target events to a TAK server or to TAK clients. Records stay on the machine until its owner
configures a destination: the record socket binds loopback by default and no
sink runs unless one is configured. The record socket is plaintext and
unauthenticated and stays on the host; other hosts are served by the Zenoh
sink or an HTTPS sink, and a `security` block in the configuration states the
level every path is held to (TLS or mutual TLS, minimum TLS version, hybrid
post-quantum key exchange, the FIPS module). `mind` refuses to start when a
path cannot meet it. [docs/security/transport.md](docs/security/transport.md)
is the guide.

The name says what it does: it takes the first bite of every byte while it is
still on the wire, before the addressee does, and takes nothing from it. It
never transmits on the capture interface. On a passive tap there is no path
from the monitor ports back to the link, so the systems exchanging the messages
are not delayed, blocked or altered, and the link is unaffected if first-bite
stops. A mirror port leaves forwarding as it was, but the switch does the
copying and drops mirrored frames first when it is busy; a remote mirror also
puts the mirrored traffic on the network that carries its tunnel. One core
handles 450,000 packets per second, so a link carrying 1,000 messages per
second uses about 0.2% of it.

[Interactive decoder](https://usareur-af.github.io/first-bite/decoder/) ·
[Documentation](https://usareur-af.github.io/first-bite/) ·
[Technical brief (PDF)](docs/brief/first-bite-brief.pdf) ·
[Roadmap](ROADMAP.md) ·
[Project board](https://github.com/orgs/USAREUR-AF/projects/12)

## Opening up systems you cannot change

A great deal of fielded equipment exchanges data in a one-off binary wire
format, defined once in an interface document and compiled into both ends:
radar and surveillance feeds, vehicle and avionics data buses, industrial and
utility control systems. Those systems work, and they are expensive to change.
Altering certified, safety-critical software means repeating years of testing
and qualification, so the data stays sealed between the two machines built to
exchange it, and every new consumer needs its own point-to-point integration.

first-bite does not change them. It reads a copy of what is already on the
wire, decodes it from a description of the format kept as data, and publishes
it. Monitoring, analytics, migration testing and new consumers can be added
around a certified system, and because nothing on that system changes, there
is nothing about it to qualify again. first-bite observes and commands
nothing. It decodes fixed-layout messages today; variable-length and repeated
structures are on the [roadmap](ROADMAP.md).

## The numbers

Measured on one core of an AMD Ryzen 7 8845HS with a release build of the
1.1.0 code, publishing version 2 JSON records, on 2026-11-15 with the machine
also running other work; [docs/performance.md](docs/performance.md) has the
command behind each figure.

| | Measured |
|---|---|
| Decode one message: identify it, extract every field, render the values | **0.47 µs**: 2.1 million messages, 13.6 million fields per second |
| Whole pipeline: read a frame, parse Ethernet/IP/UDP, decode, build the record, publish | **2.2 µs**: 450,000 packets per second |
| A link carrying 1,000 messages per second | about **0.2%** of one core |
| Memory while replaying a 145 MB capture | **10.9 MB** resident |
| Live capture on two interfaces at once | **500 of 500** packets decoded, none dropped |
| `mind`, portable build | **14.67 MB**, one file, needs only glibc |
| This project's first decoder against its rewrite, same recorded messages | 194 against **1,700,000** messages per second |

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/performance-dark.svg">
  <img src="docs/img/performance.svg" width="100%" alt="Three measurements on one core. Decoder throughput on a logarithmic scale: the project's first decoder managed 194 messages per second and the rewritten one 1,700,000 on the same recorded messages. Time per packet on a linear scale: 2.2 microseconds for the whole pipeline, of which decoding is 0.47. Share of one core by message rate, computed from 2.2 microseconds per packet: 0.2 percent at 1,000 messages per second, 2.2 percent at 10,000 and 22 percent at 100,000.">
</picture>

## How it works

The message set is data, not code. A dictionary is a directory of JSON files
that gives the bit range, type and value labels of every field, so the same
binary decodes a weather station's UDP reports, the frames on a vehicle CAN bus
or a message set of your own. Decoding a message is two hash lookups (the
interface by port, the message by its type) and one bit extraction per field.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/frame-to-record-dark.svg">
  <img src="docs/img/frame-to-record.svg" width="100%" alt="The 23 bytes of a weather-station Observation message, 0200174b583700fb2e18bcda9b4236000004030201beef, with the bit range of each of its nine fields marked. A table gives the dictionary entry for each field (start bit, stop bit, type, options) and the value it decodes to: message_type Observation, message_length 23, station_id KX7, temperature -12.34, pressure 101325, wind_direction 271.5, humidity 45.5, sample_serial 16909060, checksum beef.">
</picture>

One decode serves every consumer the owner allows. A consumer subscribes to the record socket,
or reads what a sink wrote; it does not implement the binary interface and
holds no connection to the systems on the link.

A record carries each decoded value with its type: a number, a boolean, a
label. The socket and each sink write it as JSON, or as CBOR where a smaller
record matters. [docs/record.md](docs/record.md) lists every field.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/one-decode-many-consumers-dark.svg">
  <img src="docs/img/one-decode-many-consumers.svg" width="100%" alt="Left, point to point: each of four consumers implements the binary interface and holds its own connection to native system A, so there are four parsers and four connections for A to serve. Right, with a tap: first-bite decodes once and publishes, the four consumers subscribe and read records, and there is one decoder and no connection to A or B.">
</picture>

## Try it

Needs a Rust toolchain, a C/C++ compiler, CMake and the libpcap headers
(`libpcap-dev` on Debian and Ubuntu; included on macOS).

```bash
make build

# Validate a dictionary and run its test vectors.
cargo run -p bite -- check dictionaries/weather-station

# Decode one payload by hand.
cargo run -p bite -- decode dictionaries/weather-station --port 40100 \
    0200174b583700fb2e18bcda9b4236000004030201beef

# Replay a capture file through the whole pipeline; records go to
# completelog_<time>.log and to ZeroMQ on tcp://127.0.0.1:12000.
cargo run -p mind -- --pcap-file examples/weather-station.pcap \
    --dictionary dictionaries/weather-station --output
```

The decode command prints:

```json
{
  "fields": {
    "checksum": "beef",
    "humidity": 45.5,
    "message_length": 23,
    "message_type": "Observation",
    "pressure": 101325,
    "sample_serial": 16909060,
    "station_id": "KX7",
    "temperature": -12.34,
    "wind_direction": 271.5
  },
  "interface": "WX",
  "message_type": "Observation"
}
```

To decode traffic your own network already carries, capture the Network Time
Protocol with [`dictionaries/ntp`](dictionaries/ntp/README.md#try-it-on-your-own-network):

```bash
sudo ./target/debug/mind eth0 --dictionary dictionaries/ntp --filter "udp port 123"
```

Each time a machine on the link sets its clock, `mind` logs two records: the
request (`"message_type":"client"`) and the server's reply, with its stratum,
its timestamps and its distance from a reference clock. `sntp pool.ntp.org`,
`ntpdate -q pool.ntp.org` or `sudo chronyc burst 1/1` provokes one.

## Install a release

Download the archive for the machine from the releases page; none needs a
package installed first. [docs/deployment.md](docs/deployment.md) has the
installer, the layout of each archive and how they are built.

| Platform | Archive | Status |
|---|---|---|
| Ubuntu 20.04 to 26.04, or any Linux with glibc 2.31 or later | `x86_64-linux-gnu`, `aarch64-linux-gnu` | x86-64 built and run on the build host; Arm built in CI, not run locally |
| Linux with no glibc or an older one (Alpine, busybox, a cut-down system) | `x86_64-linux-musl`, `aarch64-linux-musl`: fully static, published with each `X.Y.0` release | x86-64 built and run on the build host; Arm built in CI, not run locally |
| macOS | `aarch64-apple-darwin`, `x86_64-apple-darwin` | built in CI; not run locally |
| Windows | `x86_64-pc-windows-msvc`: `bite.exe` only | built in CI; not run locally |
| iOS, iPadOS, Android, a browser | none: the `bite` library compiles for them | compile-checked; no application built |
| a container host, x86-64 or 64-bit Arm | the image `ghcr.io/usareur-af/first-bite:<version>` | x86-64 built and run on the build host; Arm, and publishing, built in CI, not run |

```bash
docker pull ghcr.io/usareur-af/first-bite:<version>
gh attestation verify oci://ghcr.io/usareur-af/first-bite:<version> --repo USAREUR-AF/first-bite
```

The second command checks the image's signed build provenance.
[docs/deployment.md](docs/deployment.md#container) has the image's tags and
how to run it.

iOS, iPadOS and Android do not allow an app to capture from a network
interface without root or a VPN entitlement, so on those platforms the decoder
library is what runs, not `mind`.

## Run it on a network

```bash
make release
sudo BITE_DICT_PATH=/path/to/dictionary ./target/release/mind eth0
```

| Option | Meaning |
|---|---|
| `<interface>` | capture on a network interface (needs capture privileges) |
| `--pcap-file <file>` | read a pcap or pcapng file, or with `-` standard input, then exit |
| `--mock` | read Ethernet frames from a UDP socket (`--mock-address`, default `127.0.0.1:12345`) |
| `--dictionary <dir>` | dictionary directory; overrides `BITE_DICT_PATH` |
| `--decode <interface>`, `--no-decode <interface>` | decode only these interfaces of the dictionary, or all but these; packets of the others are published undecoded |
| `--filter <bpf>` | capture filter, for example `"udp port 40100"` |
| `--no-promiscuous` | capture only frames addressed to this host |
| `--stats-interval <n>` | log each interface's frame rate and losses every n seconds; default 60, 0 for never. [docs/tap.md](docs/tap.md#knowing-whether-frames-were-lost) |
| `--queue-frames <n>`, `--queue-mb <n>` | with several interfaces, how much may wait to be decoded before frames are dropped; default 65536 and 256 |
| `--stop-packets <n>`, `-c`; `--stop-seconds <n>`; `--stop-slices <n>` | stop after that many frames, seconds of capture, or finished pcap slices, whichever comes first |
| `--snaplen <bytes>`, `-s` | keep only the first bytes of each frame, for example the headers; a packet that is cut is not decoded, and is counted as malformed |
| `--link-type <type>`, `-y` | capture with this link type, one of those `--list-link-types` gives |
| `--list-interfaces`, `-D`; `<interface> --list-link-types`, `-L` | print the interfaces, or an interface's link types, and exit |
| `--print-filter`, `-d` | print the program `--filter` compiles to, and exit |
| `--env-file <file>` | load `KEY=VALUE` lines into the environment first |
| `--output` | also write every record to `completelog_<time>.log` |
| `--activate-subpubs` | run the transforms in the subpub configuration |
| `--pcap-dir <dir>` | also write every captured frame to rotating pcap slices (`--pcap-slice-seconds`, default 60, or on the clock with `--pcap-slice-aligned`; `--pcap-slice-packets`; `--pcap-slice-mb`; `--pcap-keep`, default 60; `--pcap-prefix`; `--pcap-format`, default `pcap`; `--pcap-compress`, default `none`; for pcapng, `--pcap-comment <text>` and `--pcap-describe <interface>=<text>`) |
| `--pcap-publish <url> --pcap-key <key>` | `PUT` each finished slice to a Zenoh REST port, content type `application/vnd.tcpdump.pcap` for a pcap file, retried (`--pcap-publish-retries`, default 5); `{host}` in the key is the host name |
| `--tap-only` | only write and publish pcap slices: no decoding, no records. [deployment/tap](deployment/tap/README.md) |
| `--drain-seconds <n>` | when input ends or the process is told to stop, give the sinks this long to deliver what was already published; default 30. [docs/deployment.md](docs/deployment.md#when-a-run-ends) |

Configuration read from the environment:

| Variable | Meaning |
|---|---|
| `BITE_DICT_PATH` | dictionary directory |
| `FIRST_BITE_RECORD_VERSION` | `2` (default): typed values in the record. `1`: every value as text. [docs/record.md](docs/record.md) |
| `PUBLISHER_CONFIG_PATH` | ZeroMQ publishers; default is one PUB socket on `tcp://127.0.0.1:12000` |
| `SUBSCRIBER_CONFIG_PATH` | sinks; none when unset |
| `SECURITY_CONFIG_PATH` | the `security` block, when it is not written in the subscriber file; `mind security show` prints the effective level of every path |
| `SUBPUB_CONFIG_PATH` | transforms, used with `--activate-subpubs` |
| `DATA_SOURCE_NETWORK_NAME`, `DATA_SOURCE_GEO_LOCATION`, `DATA_SOURCE_SYSTEM_TYPE`, `DATA_SOURCE_OWNER`, `DATA_PACKET_CLASSIFICATION`, `DATA_PACKET_ACCM` | copied into every record |
| `RUST_LOG` | log level, for example `warn,mind=info` |

Example configuration files are in [`flow/config/`](flow/config); a systemd
unit and install script are in [`deployment/`](deployment).

On a breakout tap, name both capture interfaces (`mind enp3s0 enp4s0`); `mind` logs what
the kernel, the interface and its own queue dropped, per interface.
[docs/tap.md](docs/tap.md) covers taps, mirror ports and tunnelled mirrors, interface preparation and the
loss counters; [docs/deployment.md](docs/deployment.md) covers the release
archives, the systemd service, the container and building without internet
access.

## Discovering an unknown sensor

Before there is a dictionary, `mind discover` shows what a sensor sends. It
reads a capture file, or listens on an interface for a set time, and sends
nothing.

```bash
mind discover capture.pcap                       # a file: pcap or pcapng
sudo mind discover --iface eth0 --seconds 60     # live, then report
mind discover capture.pcap --filter "not port 22" --json
mind discover capture.pcap --dictionary dictionaries/weather-station
mind discover capture.pcap --hosts /etc/hosts --oui /usr/share/ieee-data/oui.csv
```

| It reports | Detail |
|---|---|
| talkers | each IPv4 source with its MAC addresses, packets and bytes |
| ARP | who asks for whom, with the asker's MAC: addresses a sensor expects to find |
| flows | every UDP and TCP flow: packets, packets per second, payload size range, multicast or broadcast destination, the first payload's leading bytes |
| payload shape, per flow | ASTERIX (category, and blocks per datagram), Cursor-on-Target XML or protobuf (TAK protocol), NVG and other XML, JSON, NMEA 0183, MAVLink 2, DDS/RTPS, NATS with the shape of the message it carries, text, or the leading bytes of binary |
| a goat-transformers pack | named when a shape matches one: `asterix-cat062`, `cot-xml`, `cot-protobuf`, `nvg`, `mavlink2` |
| other traffic | EtherTypes that are not IPv4 or ARP (LLDP, IPv6, ...) and IP protocols that are not UDP or TCP |
| with `--dictionary` | flows on a port an interface claims, decoded, with their message types counted |

The usual next step is a dictionary for the flow that carries the sensor's
messages ([Write a dictionary](#write-a-dictionary)), or the pack it names. To keep recording while you work, run a tap
([`deployment/tap`](deployment/tap/README.md)).

## What a capture file holds

`mind cap info` reports the facts of capture files, as the capinfos manual
page describes them. It reads pcap and pcapng, compressed with gzip,
Zstandard or LZ4 or not, recognised by their first bytes.

```bash
mind cap info capture.pcapng                     # a report for a person
mind cap info *.pcap.gz --json                   # one JSON array, raw values
```

| It reports | Detail |
|---|---|
| file | type, compression, size, SHA-256 |
| packets | count, original and captured bytes, packets cut short of their original length, snaplen |
| time | earliest and latest packet, duration, byte, bit and packet rates, average packet size, whether every packet is no earlier than the one before |
| interfaces | per section: link type, snaplen, name, description, packets |
| comments | capture comments and each packet comment with its packet number |
| names | IPv4 and IPv6 name resolution records |

A file that cannot be read is reported on standard error; the others are
still reported, and the exit status is 1.

`mind cap edit` copies a capture file with changes, as the editcap manual
page describes them. Packets keep their bytes and options unless an option
changes them, and the output has the input's format unless `--format` names
another. An option that can change how long a pcapng section is writes the
section length as "not given" (-1). The output may not be the input file.

```bash
mind cap edit in.pcapng out.pcapng 4 10-20              # drop packets 4 and 10 to 20
mind cap edit in.pcapng out.pcapng --keep 10-20         # keep only those
mind cap edit in.pcapng out.pcapng --from 2026-03-04T12:00:00Z --before 2026-03-04T13:00:00Z
mind cap edit in.pcapng out.pcapng --snaplen 96 --compress zstd
mind cap edit in.pcapng out.pcapng --comment "7:first retransmission"
mind cap edit in.pcapng out.pcap --format pcap          # for a tool that reads only pcap
mind cap edit in.pcapng out.pcapng --split-seconds 3600 # out_00000_<UTC time>.pcapng, ...
```

| Option | Does |
|---|---|
| `PACKETS`, `--keep` | drop the listed packets (`7`, `4-9`), or write only them |
| `--from`, `--before` | keep packets at or after, and before, a time: `YYYY-MM-DDTHH:MM:SS[.n]` with `Z` or an offset, or seconds since 1970 |
| `--snaplen`, `--adjust-original` | keep at most that many captured bytes; lower the original length by what is cut |
| `--time-shift` | add a signed number of seconds to every packet's time |
| `--comment N:TEXT`, `--keep-comments` | set packet N's comment, or add it to the packet's comments (pcapng) |
| `--dedup`, `--dedup-window`, `--dedup-seconds`, `--dedup-ignore` | drop a packet equal (captured length and bytes) to one of the 4 packets written before it, the N-1 before it, or those written within a number of seconds; leave leading bytes out of the comparison |
| `--chop [OFFSET:]LEN` | remove bytes from the start (positive) or the end (negative), one of each at most, before `--snaplen` |
| `--strict-order` | put packets in time order: an early packet gets the previous time plus the value; a negative value spaces every packet that far apart |
| `--set-time N:TIME` | set packet N's time |
| `--link-type` | write a LINKTYPE number or name in the headers; the packets are not changed |
| `--format` | write `pcap` (times in microseconds), `pcap-nano` (nanoseconds) or `pcapng`. pcap holds packets of one link type and nothing else: comments, names and other options are left out, and a packet without a time or of a second link type is an error |
| `--split-packets`, `--split-seconds` | a new file every N packets, or every interval from the first packet |
| `--compress` | `gzip`, `zstd` or `lz4` |

`mind cap merge` merges capture files into one by time, as the mergecap manual
page describes it, and `mind cap reorder` puts one file's packets in time
order, as reordercap does.

```bash
mind cap merge -w all.pcapng a.pcap b.pcapng.gz         # by time, into pcapng
mind cap merge -a -w all.pcap a.pcap b.pcap --format pcap # a, then b
mind cap reorder in.pcapng out.pcapng                   # -n: no output if in order
```

| Option of `merge` | Does |
|---|---|
| `-a`, `--append` | write the files one after another, whatever their times |
| `--interfaces` | `all` (default): the files' interfaces become one set if every file describes the same ones before its first packet; `any`: any that match; `none`: copy all |
| `--snaplen` | keep at most that many captured bytes of each packet |
| `--no-merging-comment` | leave out the comment that lists the files |
| `--format`, `--compress` | as for `mind cap edit`; the format is pcapng unless named |

The output of `merge` is one pcapng section, so the files must have one byte
order, and their own section comments are not copied. `merge` takes each file
to be in time order. `reorder` holds the file in memory.

`mind cap files` lists the files of a ring capture in order: the slices of
`--pcap-dir`, or the files dumpcap writes to a ring. Each line has the times of
the first and last packet, the packets, the bytes and the name.

```bash
mind cap files /var/lib/tap                              # every set in the directory
mind cap files /var/lib/tap --from 2026-03-04T12:00:00Z --to 2026-03-04T12:10:00Z
mind cap merge -w ten-minutes.pcapng $(mind cap files /var/lib/tap --paths \
    --from 2026-03-04T12:00:00Z --to 2026-03-04T12:10:00Z)
```

The files are merged whole, so this also holds packets from shortly before and
after the ten minutes; `mind cap edit` can cut them off by time. `--json` prints the same facts as JSON.

`mind cap import` writes a capture file from a hex dump, as the text2pcap
manual page describes it. Each line is an offset and bytes, and offset zero
starts a packet.

```bash
od -Ax -tx1 -v frame.bin | mind cap import - out.pcapng
xxd frame.bin | mind cap import - out.pcapng -a         # xxd adds an ASCII column
mind cap import dump.txt out.pcapng -D -t ISO           # "I 2026-03-04T12:00:00Z" before a packet
mind cap import dump.txt out.pcap --format pcap -l RAW -a
```

| Option of `import` | Does |
|---|---|
| `-o`, `--offsets` | the offsets' radix: `hex` (default), `oct`, `dec`, or `none` for bytes alone |
| `-t`, `--time-format` | read a time from the text before each packet: `ISO` or a format such as `%H:%M:%S.%f` |
| `-D`, `--direction` | read `I` or `O`, inbound or outbound, from the text before each packet |
| `-a`, `--ascii` | leave out the line's ASCII text even where it looks like hex |
| `--little-endian` | byte groups such as `2143` are little-endian |
| `-l`, `-m`, `-N` | the link type, the longest packet, and the interface's name |
| `-e`, `--ethertype` | put an Ethernet header with this EtherType before each packet |
| `-i`, `--ip-protocol` | put an IP header with this protocol number before each packet |
| `-u`, `--udp`; `-T`, `--tcp` | put UDP or TCP, and IP, headers with these two ports before each packet |
| `-s`, `--sctp`; `-S`, `--sctp-data` | put SCTP and IP headers before each packet, with two ports and a verification tag, or with two ports, a payload protocol identifier and a DATA chunk header |
| `-4`, `--ipv4`; `-6`, `--ipv6` | the addresses of those IP headers |
| `--format`, `--compress` | as for `mind cap merge` |

A packet with a wrong offset, and bytes before the first offset zero, are
reported and left out, and the exit status is then 1.

Dummy headers let a decoder that expects whole frames read a dump of one
protocol:

```bash
mind cap import payload.txt out.pcapng -u 1000,69       # Ethernet, IPv4 and UDP
mind cap import payload.txt out.pcapng -T 1000,80 -D -6 2001:db8::1,2001:db8::2
```

The IP headers need the link type ETHERNET, which gets an Ethernet header too,
RAW, IPV4 or IPV6. An inbound packet has source and destination exchanged.
Checksums are calculated, and TCP sequence numbers count each direction's bytes
from 0. A packet too long for its headers is reported and left out; `-m` cuts
long packets.

With `--regex` the input can be any text in which each match of a regular
expression is one packet:

```bash
# > 12:00:00.25 a1216c8b
mind cap import log.txt out.pcapng -t %H:%M:%S.%f \
    -r '^(?<dir>[<>]) (?<time>\S+) (?<data>[0-9a-f]+)$'
```

| Group | Holds |
|---|---|
| `data` | the packet's bytes, in the base `-b` names: `2`, `8`, `16` (default) or `64` |
| `time` | its time, in the format of `-t` |
| `dir` | its direction, by the first character: `i`, `I` or `<` inbound, `o`, `O` or `>` outbound |
| `seqno` | its number, kept in pcapng as the packet's id |

Only `data` is required. `^` and `$` match at each line. The syntax is that of
the Rust [`regex`](https://docs.rs/regex/latest/regex/#syntax) crate, which has
no look-around and no back-references. Lines without a match are counted on
standard error; a match whose data cannot be read is reported and left out, and
the exit status is then 1. The whole input is held in memory.

`mind cap dump` prints packets as a hex dump with their text, UTF-8 included:

```bash
mind cap dump capture.pcapng 3 10-12                    # these packets, whole
mind cap dump capture.pcapng --payload                  # what UDP and TCP carry
mind cap dump capture.pcapng | mind cap import - copy.pcapng -t ISO
```

```text
# packet 1: 192.0.2.10:4001 > 192.0.2.20:10110, 22 bytes of payload
2026-03-04T12:00:00.000000000Z
00000000  24 47 50 54 58 54 2c 48  c3 b6 68 65 20 31 32 20  |$GPTXT,Höhe 12 |
00000010  c2 b5 6d 0d 0a 00                                 |µm...|
```

| Option of `dump` | Does |
|---|---|
| `PACKETS` | print only the listed packets (`7`, `4-9`) |
| `-p`, `--payload` | print what UDP or TCP carries, with GRE and ERSPAN unwrapped; other packets are left out and counted on standard error |
| `--vxlan-port`, `--geneve-port` | with `--payload`, unwrap these tunnels too |
| `-a`, `--ascii` | show only ASCII characters in the text |

A character is on the line where its first byte is. A control character, a byte
that is not UTF-8 and a character that does not print by itself are dots.
`import` reads the dump back with its captured bytes and times, but for packets
without bytes; it takes the link type from `-l`, and puts headers on a payload
with `-u` or `-T`.

## Write a dictionary

Start from [`dictionaries/weather-station`](dictionaries/weather-station) and
[docs/dictionary-format.md](docs/dictionary-format.md). One interface is one
directory with a `metadata.json` and a `messages/` directory; one message is
one file:

```json
{
    "description": "Sent every ten seconds while the station is powered.",
    "fields": {
        "uptime":       {"start": 56, "stop": 88, "unit": "s"},
        "battery_low":  {"start": 88, "stop": 89, "type": "bool"},
        "mode":         {"start": 90, "stop": 92,
                         "values": {"0": "Idle", "1": "Sampling", "2": "Calibrating"}}
    }
}
```

A dictionary turns an interface control document, hundreds of pages of tables
in a PDF, into versioned, reviewable, testable data that developers read and
maintain like code; the decoder, the JSON Schema (`bite schema`) and the
in-browser bit view all run from it. [From an ICD to a
dictionary](docs/icd-to-dictionary/README.md) is the method: how to read the
document, the conventions that make two transcribers produce the same files,
and the `bite` commands for the error-prone steps (`range` converts "word 3,
bits 12-5" to a bit range, `import-csv` and `export-csv` round-trip a
spreadsheet, `fmt` makes the bytes canonical, `coverage` and `lint` find gaps,
overlaps and missing sources, `diff` compares two revisions). It ends with a
worked example that re-derives its dictionary from a synthetic interface
document, byte for byte.

Put payloads and what they must decode to in `vectors/`, and `bite check` runs
them. A dictionary does not have to live in this repository: point
`BITE_DICT_PATH` at any directory. Keep a dictionary for a message set you may
not publish in a repository of your own.

## With goat

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/on-a-goat-fabric-dark.svg">
  <img src="docs/img/on-a-goat-fabric.svg" width="100%" alt="With the optional goat feature, first-bite reads a copy of a link from a tap or mirror port, decodes it from a dictionary and publishes records as a Zenoh client holding a certificate the goatnet issued. The goat data fabric owns identity, access rules, routing and delivery, and consumers read from the fabric, not from first-bite. Records land on &lt;prefix&gt;/telemetry/&lt;format&gt;/&lt;site&gt;/&lt;interface&gt;/&lt;message&gt;, with a schema declared at attest/schema/&lt;record key&gt; and an announcement under &lt;prefix&gt;/services/shims. Without goat, which is the default build, the same decoder publishes on a ZeroMQ socket to object storage, HTTP, a file or any Zenoh router.">
</picture>

goat is a data fabric: a network, its certificate authority, Zenoh routers and
their access rules. first-bite is not another fabric and not another way to
manage data. It is one of the ways data gets onto a goat fabric: it turns what
is on a wire into records and publishes them under a certificate the goatnet
issued and the key prefix that certificate is granted. Consumers read from the
fabric, not from first-bite.

goat is optional and off by default. Without it first-bite runs as described
above, and nothing in the default build depends on goat. Built with the cargo
feature `goat`, `mind` joins a goatnet ([docs/goat/joining.md](docs/goat/joining.md));
[docs/goat/contract.md](docs/goat/contract.md) lists what goat requires and
[docs/related-projects.md](docs/related-projects.md) shows the other ways onto
the same fabric.

## Beyond IP

The decoder takes a payload and, optionally, a frame identifier, and does not
care where they came from. Decoding CAN-style frames (identifier as the
discriminator, little-endian `lsb0` signals) is built and measured at 1.8
million frames per second with [`dictionaries/vehicle-can`](dictionaries/vehicle-can).
A SocketCAN capture source is designed, not built; sources for other buses are
not built. [docs/architecture.md](docs/architecture.md#beyond-ip) has the table.

## Layout

| Path | What |
|---|---|
| [`bite/`](bite) | the decoder library and the `bite` command |
| [`mind/`](mind) | the `mind` binary: sources, pipeline, capture loop |
| [`flow/`](flow) | ZeroMQ publishers, sinks and transforms |
| [`cotify/`](cotify) | Cursor-on-Target output |
| [`dictionaries/`](dictionaries) | example dictionaries with vectors: [`ntp`](dictionaries/ntp) (real traffic you already have), [`weather-station`](dictionaries/weather-station) (every field type), [`vehicle-can`](dictionaries/vehicle-can) (frame identifier as discriminator, little-endian), [`glasshouse`](dictionaries/glasshouse) (transcribed from a document; the worked example) |
| [`docs/`](docs) | [architecture](docs/architecture.md), [the record](docs/record.md), [dictionary format](docs/dictionary-format.md), [from an ICD to a dictionary](docs/icd-to-dictionary/README.md), [performance](docs/performance.md), [tap](docs/tap.md), [deployment](docs/deployment.md), [related projects](docs/related-projects.md), [capabilities against Wireshark 5.0](docs/wireshark-parity.md), [illustrations](docs/img), [brief](docs/brief) |
| [`site/`](site) | the documentation site; `make site` builds it |
| [`deployment/`](deployment) | systemd unit, install script, log shipping |
| [`mocks/`](mocks) | local stand-ins for the sinks |

## Related repositories

| Repository | What it holds |
|---|---|
| [hello-galaxy-first-bite](https://github.com/USAREUR-AF/hello-galaxy-first-bite) | five runnable steps: decode a capture, tap a link, write a dictionary from an interface document, publish onto a goat fabric, make Cursor-on-Target |
| [hello-galaxy-record-consumers](https://github.com/USAREUR-AF/hello-galaxy-record-consumers) | consumers of first-bite's records on Kubernetes: a receiver that makes its tables from a dictionary, a latest-status board, who may post and who may read |
| [first-bite-env](https://github.com/USAREUR-AF/first-bite-env) | a template for the private overlay a deployment keeps its dictionaries and configuration in |
| [vendor-bridges](https://github.com/USAREUR-AF/vendor-bridges) | bridges between the goat fabric and vendor systems, one package per vendor; for SAPIENT and ASTERIX see [docs/cot-to-tak.md](docs/cot-to-tak.md#other-interfaces-sapient-asterix-and-vendor-systems) |

Every public goat repository is listed in the [goat documentation](https://usareur-af.github.io/goatdocs/reference/repositories/).

## Acknowledgements

Scarlett Swerdlow transcribed the first dictionaries this decoder read, field
by field from their interface documents, and built the first services that
consumed its records: one that delivered Cursor-on-Target to TAK servers and
one that kept the latest status of every source on a board. The dictionary
format, the Cursor-on-Target output and the
[hello-galaxy-record-consumers](https://github.com/USAREUR-AF/hello-galaxy-record-consumers)
example all descend from that work.

Others built the pieces around it. Nel Abdiel wrote an early decoder and the
first HTTP service around the dictionary. Ben built the first gateway from
decoded tracks to another system and fixed a test that differed between
processors. Chris Gilmer wrote the collector that came before this one, with
its in-process test of multicast delivery. Jonah wrote the first script that
sent events to a TAK server, which showed what detail a TAK client reads.

## Contributing

first-bite is part of [goat](https://github.com/USAREUR-AF/goatcore) and
follows its contribution process. [CONTRIBUTING.md](CONTRIBUTING.md) is the
whole process and [GOVERNANCE.md](GOVERNANCE.md) says who decides. Report
vulnerabilities through [SECURITY.md](SECURITY.md), not an issue. Questions go
to [goat's Discussions](https://github.com/USAREUR-AF/goatcore/discussions).

## Licence

[Apache License 2.0](LICENSE); see [NOTICE](NOTICE) and [INTENT.md](INTENT.md).
