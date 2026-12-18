# mind

The `mind` binary: it reads frames from a source, decodes each UDP or TCP
payload against a dictionary with [`bite`](../bite), and publishes one
record per packet through [`flow`](../flow). The root [README](../README.md)
lists every option and environment variable.

## Run

```bash
# A capture file, read once.
cargo run -p mind -- --pcap-file examples/weather-station.pcap \
    --dictionary dictionaries/weather-station

# A network interface; capture needs root or CAP_NET_RAW and CAP_NET_ADMIN.
make run IFACE=eth0

# A UDP socket, one Ethernet frame per datagram: no capture privileges.
make mock        # mind --mock on 127.0.0.1:12345
make mockplay    # in a second terminal: sends examples/weather-station.pcap
```

`make run` and `make mock` start `mind` in this directory with
[`env/default.local.env`](env/default.local.env), which selects the
`weather-station` dictionary and the configuration files in
[`flow/config`](../flow/config). `make replay PCAP=<file> IFACE=<nic>` puts a
capture file on an interface with `tcpreplay`, for `make run` to capture.

Records leave on the ZeroMQ PUB socket `tcp://127.0.0.1:12000` under the topic
`<interface>/<message>`, as JSON unless the publisher is configured with
`encoding: cbor`. [docs/record.md](../docs/record.md) lists the record's
fields. Log lines go to stderr; at level `info` there is one
line per record, and the last line of a capture-file run is a count:

```text
[mind] --- done: 4 frames, 4 records, 4 decoded, 0 not UDP or TCP, 0 malformed
```

## Pcap slices and the tap

`--pcap-dir <dir>` also writes every captured frame, after `--filter`, to
rotating pcap files: `<prefix>-<UTC time>-<n>.pcap`, one per
`--pcap-slice-seconds` (default 60), optionally cut by `--pcap-slice-mb` or
`--pcap-slice-packets`, the
newest `--pcap-keep` (default 60) kept. A slice being written ends in `.part`.
`--pcap-format pcapng` writes pcapng, which names the interface of each frame
and keeps times in nanoseconds; `--pcap-compress gzip|zstd|lz4` compresses the
slices. [`capfile`](../capfile) writes them. A pcapng slice also holds the
`--filter` expression, the texts of `--pcap-comment`, and the description that
`--pcap-describe eth0="north link"` gives an interface. `--pcap-slice-aligned` cuts at
multiples of the seconds on the UTC clock, so 3600 gives one file per hour;
`--stop-slices <n>` ends the run with the n-th slice.
`--pcap-publish <url> --pcap-key <key>` sends each finished slice with an HTTP
`PUT` to `<url>/<key>`, the REST port of a Zenoh router such as the local
island, content type `application/vnd.tcpdump.pcap` for a pcap file, retried on failure;
`{host}` in the key is the host name. `--tap-only` does only that: no decoding,
no records, no record socket. [`deployment/tap`](../deployment/tap/README.md)
runs it as a systemd service and says where the data goes; the code is
[`src/slices.rs`](src/slices.rs).

```bash
mind eth0 --tap-only --filter "udp port 40100" --pcap-dir /var/lib/tap \
    --pcap-publish http://127.0.0.1:8000 --pcap-key sensor/pcap/{host}
```

## Discover

`mind discover <file>` or `mind discover --iface <name> --seconds <n>`
surveys traffic without sending anything: talkers, ARP, flows, payload shapes
and the goat-transformers pack a shape matches; `--json` for the report as
JSON, `--dictionary` to decode flows on a dictionary's ports. `--hosts`,
`--ethers` and `--oui` name the addresses seen, from files only. The root
[README](../README.md#discovering-an-unknown-sensor) lists what it reports;
the code is [`src/discover.rs`](src/discover.rs).

## Capture files

`mind cap info <file>...` reports what each capture file holds: its type and
compression, encapsulation, packets, sizes, earliest and latest packet times,
duration and rates, whether the packets are in time order, interfaces,
capture and packet comments, name resolution records and SHA-256; `--json`
for one JSON array. pcap and pcapng files are read, compressed with gzip,
Zstandard or LZ4 or not, through the [`capfile`](../capfile) crate. The code
is [`src/cap.rs`](src/cap.rs).

`mind cap edit <infile> <outfile> [packets]` copies a capture file with
changes: drop the listed packets or, with `--keep`, write only them; keep a
time window (`--from`, `--before`); cut packets (`--snaplen`,
`--adjust-original`); shift, set or order times (`--time-shift`, `--set-time`, `--strict-order`);
drop duplicates (`--dedup`, `--dedup-window`, `--dedup-seconds`,
`--dedup-ignore`); remove bytes (`--chop`); replace the link type
(`--link-type`); set packet comments (`--comment N:TEXT`,
`--keep-comments`); split the output (`--split-packets`,
`--split-seconds`); convert between pcap and pcapng (`--format`); compress
it (`--compress`). The code is
[`src/cap/edit.rs`](src/cap/edit.rs).

`mind cap merge -w <outfile> <infile>...` merges capture files by time, or one
after another with `--append`; `mind cap reorder <infile> <outfile>` puts one
file's packets in time order. The code is
[`src/cap/merge.rs`](src/cap/merge.rs); the merging is in
[`capfile`](../capfile). `mind cap import <infile> <outfile>` writes a capture
file from a hex dump, or from any text with a regular expression, with dummy
protocol headers if asked; the code is
[`src/cap/import.rs`](src/cap/import.rs).

## Frame sources

| Source | Selected by | Reads |
|---|---|---|
| `LiveCapture` | `<interface>` | libpcap on a network interface, promiscuous unless `--no-promiscuous`, optional `--filter`, `--snaplen` and `--link-type`; times in nanoseconds on Linux |
| `FileCapture` | `--pcap-file <file>` | a pcap or pcapng file, or with `-` standard input, then exits |
| `UdpFrames` | `--mock` | one Ethernet frame per datagram on `--mock-address` |

## Code

| File | What |
|---|---|
| [`src/names.rs`](src/names.rs) | names and vendors of the addresses in a survey, from files |
| [`src/inspect.rs`](src/inspect.rs) | `--list-interfaces`, `--list-link-types` and `--print-filter` |
| [`src/cap.rs`](src/cap.rs) | `mind cap`: capture file reports |
| [`src/cap/edit.rs`](src/cap/edit.rs) | `mind cap edit`: copying a capture file with changes |
| [`src/cap/merge.rs`](src/cap/merge.rs) | `mind cap merge` and `mind cap reorder` |
| [`src/cap/files.rs`](src/cap/files.rs) | `mind cap files`: the files of a ring capture |
| [`src/cap/import.rs`](src/cap/import.rs), [`hexdump.rs`](src/cap/hexdump.rs), [`time_format.rs`](src/cap/time_format.rs) | `mind cap import`: a capture file from a hex dump |
| [`src/cap/pattern.rs`](src/cap/pattern.rs) | its regular expression mode |
| [`src/cap/headers.rs`](src/cap/headers.rs) | the dummy Ethernet, IP, UDP, TCP and SCTP headers of `mind cap import` |
| [`src/cap/output.rs`](src/cap/output.rs) | the file these commands write |
| [`src/cap/time.rs`](src/cap/time.rs) | times on the `mind cap` command line, and in UTC |
| [`src/cli.rs`](src/cli.rs) | command-line options |
| [`src/main.rs`](src/main.rs) | start-up: environment file, dictionary, publishers, sinks, the run loop |
| [`src/source.rs`](src/source.rs) | `FrameSource` and its three implementations |
| [`src/pipeline.rs`](src/pipeline.rs) | one frame to one record: slice headers, find the interface by port, decode |
| [`src/run.rs`](src/run.rs) | the loop from source through pipeline to publish; `--output` file |
| [`src/dictionary.rs`](src/dictionary.rs) | loads the dictionary from `--dictionary` or `BITE_DICT_PATH` |
| [`tests/replay.rs`](tests/replay.rs) | writes a capture file, replays it through the file source and the pipeline, checks the records |
| [`tests/encodings.rs`](tests/encodings.rs) | every vector of the example dictionaries as a record: typed values against the vector, `message` against `bite schema`, CBOR read back against JSON |
| [`examples/encodings.rs`](examples/encodings.rs) | prints record sizes and encode times per encoding for a dictionary's vectors |

At run time the binary needs libpcap (`libpcap0.8` on Debian and Ubuntu) and
glibc. [docs/deployment.md](../docs/deployment.md) covers running it as a
service and in a container.
