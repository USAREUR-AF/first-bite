# first-bite and Wireshark 5.0, capability by capability

This page lists the capabilities of Wireshark 5.0 and its command-line tools, says which of them first-bite
needs for sensor feeds and why, and gives the state of each in first-bite. A row marked "no" is a
capability first-bite leaves out on purpose; its reason says why.

first-bite is written clean-room: from the IETF drafts, the RFCs, the LINKTYPE registry and the Wireshark
manual pages, never from Wireshark's source, dissectors or tests. This page compares behaviour only.

State words: **built** means the code is in this repository; **partly built** names the part that is;
**designed, not built** means an architecture decision records the design; **not built** means nothing
exists yet. Each new capability gets its own architecture decision before it is built.

## Capture

| Capability | Relevant | Reason | Crate | State |
|---|---|---|---|---|
| Capture on one or more interfaces | yes | Sensor links are mirrored on several ports | mind | built |
| Capture filter (BPF / pcap-filter syntax), print compiled filter (-d) | yes | Already the way mind narrows a link; -d helps operators check a filter | mind | built |
| Kernel buffer size (-B), capture-loss reports | yes | Drops on a busy feed must be visible | mind | built |
| Snap length (-s), promiscuous on/off (-p) | yes | Header-only capture saves disk on video feeds | mind | built (`--snaplen`, `--no-promiscuous`) |
| Link type select and list (-y, -L), interface list (-D) | yes | Needed for SLL2, raw-IP and tunnel interfaces | mind | built |
| Timestamp type select, nanosecond precision | yes | Sensor latency work needs hardware timestamps | mind | built (nanoseconds); not built (timestamp type, ADR 1376) |
| Ring buffer: files, filesize, duration | yes | Long unattended captures on a capture box | mind | built (pcap slices: seconds, MiB, N kept) |
| Ring buffer: clock-aligned interval, packet count | yes | Hourly files line up with record time | mind | built |
| Autostop: duration, files, filesize, packets (-a, -c) | yes | Bounded captures for tests and surveys | mind | built (`--stop-seconds`, `--stop-slices`, `--stop-packets`; a size limit is `--stop-slices 1` with `--pcap-slice-mb`) |
| Per-interface capture thread, packet/byte memory limits (-t, -N, -C) | yes | Multi-port capture without one port starving another | mind | built (a capture thread per interface, `--queue-frames`, `--queue-mb`) |
| Per-second capture statistics (-S) | yes | Live rate check on a link | mind | built (`--stats-interval`) |
| Capture comment (--capture-comment), interface name and description | yes | Records which link and why, inside the file | capfile + mind | built |
| Process attribution (--process-info basic/full) | yes | Attributes host-local traffic (goat services on the capture box) to a process; mirrored traffic has none | mind (Linux) | designed, not built (ADR 1376) |
| Read from a pipe or stdin | yes | Chaining with other tools | mind | built |
| UDP-delivered frames (udpdump) | yes | Remote mirrors that send frames over UDP | mind --mock | built |
| Remote capture (rpcap://), sshdump, ciscodump | no | first-bite captures at the sensor and publishes slices over the fabric; ERSPAN/GRE cover switch mirrors | - | - |
| 802.11 monitor mode, channel select, wifidump | no | first-bite reads wired mirrors and tunnels | - | - |
| Android, ETW, systemd journal, Falco, DisplayPort extcaps | no | Host telemetry sources, not sensor feeds | - | - |
| Extcap bookmarks, Windows control pipe | no | Extcap plugin framework, GUI | - | - |

## File formats

| Capability | Relevant | Reason | Crate | State |
|---|---|---|---|---|
| Read pcap and pcapng | yes | Core input | mind (libpcap) | built |
| Write pcapng (section, interface, enhanced packet blocks) | yes | Slices and edited files carry the metadata below | capfile | built |
| Packet comments and capture comments | yes | Analysts annotate decoded anomalies | capfile | built |
| Name resolution block | yes | Carries host names with the capture to an offline analyst | capfile | built |
| Decryption secrets block (inject, extract, discard) | yes | Keys travel with the capture when a feed is TLS, WireGuard or ESP | capfile + keylog (new) | not built |
| Process information blocks (Darwin PIB, custom PEN block), per-packet pid/tid option | yes | Pairs with process attribution | capfile | partly built (`capfile` reads the per-packet process and thread option; nothing writes it or shows it; no process information blocks) |
| Custom blocks and options preserved on rewrite | yes | Files from other tools must survive a round trip | capfile | built (pcapng to pcapng; pcap cannot hold them) |
| Read gzip, Zstandard, LZ4 compressed captures | yes | Published slices and archived captures arrive compressed | capfile | built |
| Write gzip, Zstandard and LZ4 | yes | Smaller slices over constrained links; frames keep random access | capfile + mind | built |
| Packet tags (text and URL tags from rules) | yes | Marks decoded messages of interest for the analyst and the record | capfile + dfilter (new) | not built |
| Time shift, set timestamp, strict chronological order | yes | Fixing captures from boxes with a wrong clock | capfile | built |
| Import hex dump (text2pcap, regex mode) | yes | ICD examples and vendor logs arrive as hex | capfile + bite authoring | built |
| File sets (list files of a ring) | yes | Navigating a slice series | mind | built |
| Bachmann M-Module, Ogg stream readers | no | Industrial controller and audio container formats | - | - |
| Coloring rules file (JSONC) | no | GUI presentation; packet tags cover labelling | - | - |

## Dissection

| Capability | Relevant | Reason | Crate | State |
|---|---|---|---|---|
| Dictionary-driven decoding of fixed-layout binary messages | yes | first-bite's core job | bite | built |
| Dissection from .proto files (protobuf search paths, UDP message types) | yes | Protobuf sensor feeds | bite (new decode mode) | designed, not built (ADR 1377) |
| Dissection from IDL types (idl2wrs) and DDS/RTPS | yes | Tactical middleware is often DDS with IDL types; discover already recognises RTPS | bite authoring + bite | partly built (RTPS shape detection) |
| Decode As (port or address to a decoder) | yes | Feeds on non-standard ports | mind (dictionary claims ports) | built |
| Heuristic decoders (try decoders on unclaimed traffic) | yes | Unknown sensor surveys | mind discover | partly built (shape detection) |
| Enable/disable decoders, only-these decoders | yes | Keep a busy link to the feeds that matter | mind | built (`--decode`, `--no-decode`) |
| Encapsulations: VLAN, GRE, ERSPAN I/II/III, VXLAN | yes | Remote mirrors | mind decap | built |
| Encapsulations: MPLS, Geneve, Linux cooked SLL/SLL2, raw IP | yes | Other mirror and capture paths | mind decap | built |
| Name resolution: hosts, services, ethers/manuf (OUI vendor) | yes | Names sensors by host file and MAC vendor in records and surveys | mind | partly built (names in `mind discover`; records carry none) |
| Two-pass dissection (-2) | yes | Reassembly results reach earlier packets in file mode | mind | not built |
| TCP fingerprints (nDPI-style) | yes | Identifies a sensor's OS/stack in discover; nDPI is LGPL, so no nDPI source either | mind discover | not built |
| Bytes view with UTF-8 text | yes | Text-bearing payloads (NMEA, CoT XML) | mind (hexdump output) | built (`mind cap dump`) |
| New 5.0 protocols relevant to sensor feeds: NMEA 2000, NATS | yes | Maritime sensor bus; feeds carried over NATS | bite dictionaries / mind discover | partly built (NATS in `mind discover`) |
| New 5.0 protocols outside sensor feeds (DECT NR+, MySQLX, Perforce, TCG Storage, stage-lighting and others, about 35) | no | No tactical sensor feed uses them | - | - |
| Lua scripts, plugins, Lua debugger | no | Dictionaries are the extension point; no embedded scripting in a capture box | - | - |
| OPC UA custom types from UANodeSet, SMI MIB paths | no | Industrial and SNMP management protocols | - | - |
| Kerberos keytab, Heimdal linking | no | Enterprise authentication | - | - |
| Configuration profiles, hierarchical profiles | no | GUI configuration; mind uses files and environment | - | - |

## Reassembly

| Capability | Relevant | Reason | Crate | State |
|---|---|---|---|---|
| IPv4/IPv6 fragment reassembly | yes | Large sensor datagrams fragment | reasm (new) | not built |
| TCP stream reassembly | yes | Feeds over TCP split messages across segments | reasm | not built |
| Multi-datagram UDP message reassembly | yes | Messages larger than one datagram | reasm + bite | not built |
| Follow stream (TCP, UDP), output as text, hex, YAML | yes | Reading one sensor conversation end to end | reasm + mind | not built |
| TCP analysis: retransmission, out of order, lost segment, zero window, duplicate ACK | yes | Explains gaps in a TCP feed | reasm | not built |
| HTTP/1.1 and HTTP/2 reassembly, body decompression (gzip, deflate, brotli, zstd) | yes | Sensors that post over REST | reasm | not built |
| QUIC and HTTP/3 reassembly, decompression, request/response tracking, follow | yes | Newer sensor and media-over-QUIC transports | reasm | not built |
| SIP call follow | no | Telephony | - | - |

## Decryption

| Capability | Relevant | Reason | Crate | State |
|---|---|---|---|---|
| TLS from a key log file; export session keys | yes | Feeds over TLS from sensors whose keys we hold | keylog (new, aws-lc-rs) | not built |
| QUIC decryption from a key log | yes | Needed before HTTP/3 reassembly of an encrypted feed | keylog | not built |
| WireGuard from a key log | yes | Reading goat's own mesh traffic during fault finding | keylog | not built |
| IPsec ESP with SA keys, IKEv2 | yes | Tactical links often run ESP | keylog | not built |
| SSH, OPC UA secrets | no | Administrative and industrial sessions, not feeds | - | - |
| 802.11 WPA keys, RSA private keys | no | No wireless capture; RSA key exchange is gone from current TLS | - | - |

## Filters

| Capability | Relevant | Reason | Crate | State |
|---|---|---|---|---|
| Display filter language: comparisons (C and English forms), and/or/xor/not, precedence | yes | Select decoded records by field value | dfilter (new) | not built |
| any/all quantifiers, ===, !== | yes | Fields that repeat in one message | dfilter | not built |
| contains, matches (regex), membership sets with ranges and CIDR | yes | Track numbers, address blocks | dfilter | not built |
| Slices, layer operator (#N), raw-bytes operator (@) | yes | Tunnelled and nested messages | dfilter | not built |
| Arithmetic, bitwise and, functions (len, count, upper, lower, min, max, abs, string, hex, dec, float) | yes | Scaled sensor values and flag fields | dfilter | not built |
| IP helper functions (rfc1918, multicast, link-local, ULA), literals of every form, ISO 8601 dates | yes | Multicast feeds and time windows | dfilter | not built |
| Macros | yes | Saved filters per sensor family | dfilter | not built |
| Field references to the selected packet ($field) | no | Depends on a GUI selection | - | - |
| Same language in the browser decoder | yes | One filter syntax across CLI and site | bite-wasm | not built |

## Expert info

| Capability | Relevant | Reason | Crate | State |
|---|---|---|---|---|
| Expert layer: severity (chat, note, warn, error) and group per finding | yes | Malformed, short, out-of-order and retransmitted messages become fields of the record | datamodels + bite + reasm | not built |
| Expert summary report (-z expert) | yes | One look at the health of a capture | mind | not built |

## Statistics

| Capability | Relevant | Reason | Crate | State |
|---|---|---|---|---|
| Conversations and endpoints (Ethernet, IP, UDP, TCP) | yes | Who talks to whom on a sensor link | mind stats | partly built (discover lists talkers and flows) |
| Protocol hierarchy | yes | What a link carries, by layer | mind stats | not built |
| I/O statistics over intervals, moving averages (SMA, EWMA) | yes | Feed rate over time, as data for any plotter | mind stats | not built |
| Packet lengths | yes | Sizing links and buffers | mind stats | not built |
| Value distribution of up to four fields | yes | Counts of message types, track ids, sensor states | mind stats + dfilter | not built |
| UDP multicast streams (rate, burst, buffer) | yes | Most sensor feeds are multicast | mind stats | partly built (discover lists multicast destinations) |
| RTP stream analysis (loss, jitter, sequence), RTSP | yes | Video sensor feeds | mind stats + reasm | not built |
| TCP stream graphs (throughput, RTT, window) as data | yes | TCP feed performance | mind stats + reasm | not built |
| Flow graph as a text sequence | yes | Message order between sensor and consumer | mind stats | not built |
| HTTP request and load statistics | yes | REST feeds | mind stats | not built |
| Capture file properties (capinfos) | yes | Basic file facts | mind cap | built (`mind cap info`) |
| Telephony: VoIP, SIP, GSM, 3GPP, ISUP, MTP3, SMPP, UCP, IAX2, F1AP, NGAP, E2AP, O-RAN, H.225, WAP, IMSI list, RTP player | no | Telecom signalling and audio playback | - | - |
| Bluetooth, WLAN traffic | no | No wireless capture | - | - |
| DNS, DHCP, SMB2, ONC-RPC, 29West, ANCP, BACnet, Collectd, HART-IP, HPFEEDS, Sametime, RSerPool, F5, NetPerfMeter, EAPOL-MKA, UDX statistics | no | Enterprise, building-control and vendor protocols, not sensor feeds | - | - |

## Export

| Capability | Relevant | Reason | Crate | State |
|---|---|---|---|---|
| JSON and NDJSON of decoded packets (compact, no duplicate keys, raw) | yes | Records are JSON per message; per-packet export of files is the missing part | mind + flow encoding | partly built (records as JSON) |
| Elasticsearch bulk (EK) with field mapping | yes | Bulk load into a search index | flow | not built |
| Field extraction: fields, tabs, CSV with header, separator, quoting, formula escaping | yes | Spreadsheet hand-off of decoded fields | mind | not built |
| Text summary and full detail (-V, -O) | yes | Reading a capture in a terminal | mind | not built |
| Hex dump with chosen sources | yes | Byte-level checks against an ICD | mind | partly built (`mind cap dump`) |
| Packet bytes as Rust/C arrays | yes | Test vectors for bite | bite vectors | not built |
| Export specified packets (by filter, range, reverse) | yes | Cutting a capture down to one feed | capfile + dfilter | partly built (`--filter` on slices; `mind cap edit` by number and time) |
| Export PDUs, strip headers | yes | Decoded messages or unwrapped payloads to a new capture | capfile + mind decap | not built |
| Export objects (HTTP, HTTP/3) | yes | Files carried by REST feeds (imagery, reports) | reasm | not built |
| PDML, PSML, PostScript, print | no | XML and print outputs whose consumers JSON already serves | - | - |

## CLI tools

| Capability | Relevant | Reason | Crate | State |
|---|---|---|---|---|
| tshark: read, decode, filter, output | yes | Same job as mind --pcap-file, extended with the outputs above | mind | partly built |
| dumpcap | yes | Capture-only mode | mind --tap-only | built |
| editcap: split, select, time range, dedup (-d, -D, -w), chop, snaplen, encapsulation, comments, secrets, compress | yes | Dedup matters: SPAN of both directions duplicates frames | mind cap edit (capfile) | built but for secrets |
| editcap error-probability fuzzing (-E) | yes | Robustness tests of bite | bite / fuzz | partly built (cargo fuzz targets) |
| mergecap, reordercap, captype, capinfos | yes | Combining captures from several ports | mind cap (capfile) | built (`mind cap merge`, `mind cap reorder`, `mind cap info`) |
| text2pcap | yes | See hex import | mind cap import | built (`mind cap import`) |
| randpkt, randpktdump | yes | Synthetic test captures | bite vectors + mind --mock | partly built (example pcap tool) |
| sharkd (analysis daemon) | yes | Analysis on request, offered as a fabric queryable instead of JSON-RPC | mind | not built |
| rawshark | no | Covered by stdin input and field export | - | - |
| mmdbresolve (geolocation) | no | Internet geolocation does not apply to tactical addresses | - | - |

## GUI and platform

| Capability | Relevant | Reason | Crate | State |
|---|---|---|---|---|
| Themes, Theme Designer, welcome page, icons, zoom, fonts, keyboard shortcuts, help buttons, sparklines | no | GUI widgets; the site and bite-wasm have their own design | - | - |
| Qt, Npcap, MSI/WiX, macOS signing, PackageKit updates, Discord link | no | Installers and platform packaging of a different product | - | - |
| Dissector C API changes (unsigned tvb offsets) | no | Internal API of a different code base | - | - |
| Stratoshark (system call capture) | no | Separate product for host events | - | - |
