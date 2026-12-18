# Fuzz targets

first-bite reads four kinds of input it does not control: payloads off the
wire, dictionaries supplied by whoever runs it (in a browser, by whoever opens
the page), captured frames, and capture files. Each has a [libFuzzer](https://llvm.org/docs/LibFuzzer.html)
target here, built with [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz).

| Target | Input | What it runs |
|---|---|---|
| `decode_payload` | 8 bytes of frame identifier, then a payload | every interface of every shipped dictionary: message type, `decode`, `decode_frame`, every message's fields, rendering and JSON |
| `load_dictionary` | NUL-separated path and text pairs, then a payload | `Dictionary::from_files`, the issues, the JSON Schemas, the test vectors, then decoding the payload with the dictionary that loaded |
| `read_capture` | a capture file | `capfile::Reader` with a 64 KiB record limit over pcap and pcapng, each record's view printed, and a `capfile::Writer` copy that must equal the input up to the last record read; each packet rewritten by a `capfile::Tracker` with no change and cut to 3 bytes; each record converted to pcapng and to pcap, and the converted files read back; the file merged with itself, and put in time order, each read back with its packets counted |
| `read_compressed` | a capture file that may be compressed | `capfile::decompress` (gzip, Zstandard, LZ4, recognised by the first bytes), then `capfile::Reader` over at most 1 MiB of what it yields, each record added to a `capfile::Summary` |
| `frame_pipeline` | one byte of options, then a frame | `mind::Pipeline::process`: Ethernet, raw IP or Linux cooked, MPLS labels, GRE, ERSPAN types I to III, VXLAN and Geneve unwrapping, transport location, lookup by port, decoding, the published record |

A finding is a panic, an arithmetic overflow, a memory error reported by
AddressSanitizer, an input that takes more than ten seconds, or one that needs
more than 2 GB.

## Running a target

The targets need a nightly toolchain; the rest of the repository builds with
stable (`rust-toolchain.toml`), and `+nightly` overrides that file for one
command.

```
rustup toolchain install nightly --profile minimal
cargo install cargo-fuzz --locked
python3 fuzz/seeds.py
cd fuzz
cargo +nightly fuzz run decode_payload -- -max_total_time=300
cargo +nightly fuzz run load_dictionary -- -max_total_time=300 -max_len=16384 -dict=dicts/load_dictionary.dict
cargo +nightly fuzz run frame_pipeline -- -max_total_time=300
cargo +nightly fuzz run read_capture -- -max_total_time=300
cargo +nightly fuzz run read_compressed -- -max_total_time=300
```

`seeds.py` writes the seed corpus into `fuzz/corpus/` from the test vectors of
the shipped dictionaries, from `examples/weather-station.pcap`, and from the
pcap files in `examples/` with their frames rewritten as pcapng, and those
files compressed with gzip, Zstandard and LZ4. The corpus
is generated and not committed. An input that crashes a target is written to
`fuzz/artifacts/<target>/`; `cargo +nightly fuzz tmin <target> <file>` reduces
it, and the reduced input belongs in a regression test beside the fix
(`bite/tests/robustness.rs`, `bite/tests/hostile_dictionary.rs`).

`frame_pipeline` links `mind`, so it needs what `mind` needs to build: the
libpcap headers and CMake.

## Layout

This directory is its own Cargo workspace with its own `Cargo.lock`, and the
root workspace excludes it: `cargo build --workspace`, `cargo test --workspace`
and `cargo deny` do not see it. `build.rs` embeds the shipped dictionaries in
the targets, so a target is one file that runs anywhere.

## In CI

[ClusterFuzzLite](https://google.github.io/clusterfuzzlite/) builds the targets
with `.clusterfuzzlite/build.sh` in the image of `.clusterfuzzlite/Dockerfile`.

| Workflow | Runs | Time |
|---|---|---|
| `.github/workflows/cflite_pr.yml` | pull requests that change code, dictionaries or the fuzz set-up | 5 minutes, on the targets the change affects |
| `.github/workflows/cflite_batch.yml` | every night, and pushes to `main` that change code | 30 minutes over all targets; the corpus is kept for the next run |
