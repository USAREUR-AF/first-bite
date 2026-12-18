//! `mind cap import`: a capture file from a hex dump or other text, after the
//! text2pcap manual page.

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use capfile::pcap_file::pcap::PcapTsResolution;
use capfile::{NewCapture, NewInterface, NewPacket, Record, ToPcap};

use super::headers::Headers;
use super::hexdump::{Found, HexDump, HexPacket, Offsets, Rules};
use super::output::{close, compression, create, write_error, Out};
use super::pattern::{Encoding, Pattern};
use super::time_format::TimeFormat;
use crate::cli::{CapImportOpt, CaptureFormat, DataBase, OffsetRadix};

pub fn run(opt: &CapImportOpt) -> Result<(), String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let time = opt
        .time_format
        .as_deref()
        .map(|f| TimeFormat::new(f, now))
        .transpose()?;
    let max_packet = opt.max_packet as usize;
    let source = match &opt.regex {
        Some(regex) => {
            let encoding = match opt.data_base {
                DataBase::Binary => Encoding::Binary,
                DataBase::Octal => Encoding::Octal,
                DataBase::Hex => Encoding::Hex,
                DataBase::Base64 => Encoding::Base64,
            };
            Source::Text(Pattern::new(regex, encoding, time, max_packet)?)
        }
        None => Source::Dump(HexDump::new(Rules {
            offsets: match opt.offsets {
                OffsetRadix::Hex => Offsets::Hex,
                OffsetRadix::Oct => Offsets::Octal,
                OffsetRadix::Dec => Offsets::Decimal,
                OffsetRadix::None => Offsets::None,
            },
            ascii: opt.ascii,
            little_endian: opt.little_endian,
            max_packet,
            direction: opt.direction,
            time,
        })),
    };
    let name = opt.input.display().to_string();
    let mut input: Box<dyn BufRead> = if opt.input == Path::new("-") {
        Box::new(std::io::stdin().lock())
    } else {
        let file = File::open(&opt.input).map_err(|e| format!("{name}: {e}"))?;
        Box::new(BufReader::new(file))
    };

    let mut import = Import {
        name: &name,
        output: Output::new(opt, now)?,
        packets: 0,
        broken: 0,
    };
    match source {
        Source::Dump(dump) => import.dump(dump, &mut input)?,
        Source::Text(pattern) => import.text(&pattern, &mut input)?,
    }
    let Import {
        output,
        packets,
        broken,
        ..
    } = import;
    let untimed = output.untimed;
    output.finish()?;
    if opt.time_format.is_some() && untimed > 0 {
        eprintln!(
            "mind cap import: {name}: no time in the format given before {untimed} of the packets"
        );
    }
    if broken > 0 {
        return Err(format!("{name}: bytes were left out in {broken} places"));
    }
    if packets == 0 {
        return Err(match opt.regex {
            Some(_) => format!("{name}: the regular expression matches nothing"),
            None => format!("{name}: no packet found; a line is an offset and bytes, or bytes alone with --offsets none"),
        });
    }
    Ok(())
}

enum Source {
    Dump(HexDump),
    Text(Pattern),
}

struct Import<'a> {
    name: &'a str,
    output: Output<'a>,
    packets: u64,
    /// The places where bytes were left out.
    broken: u64,
}

impl Import<'_> {
    fn dump(&mut self, mut dump: HexDump, input: &mut dyn BufRead) -> Result<(), String> {
        let mut found = Vec::new();
        let mut line = Vec::new();
        loop {
            line.clear();
            let got = input
                .read_until(b'\n', &mut line)
                .map_err(|e| format!("{}: {e}", self.name))?;
            if got == 0 {
                dump.finish(&mut found);
            } else {
                dump.line(&String::from_utf8_lossy(&line), &mut found);
            }
            found.drain(..).try_for_each(|f| self.take(f))?;
            if got == 0 {
                return Ok(());
            }
        }
    }

    fn text(&mut self, pattern: &Pattern, input: &mut dyn BufRead) -> Result<(), String> {
        let name = self.name;
        let mut text = Vec::new();
        input
            .read_to_end(&mut text)
            .map_err(|e| format!("{name}: {e}"))?;
        let unused = pattern.packets(&text, |f| self.take(f))?;
        if unused.lines > 0 {
            eprintln!(
                "mind cap import: {name}: {} lines with text hold no match",
                unused.lines
            );
        }
        if unused.numbers > 0 {
            eprintln!(
                "mind cap import: {name}: the seqno of {} packets is not a number",
                unused.numbers
            );
        }
        Ok(())
    }

    fn take(&mut self, found: Found) -> Result<(), String> {
        let name = self.name;
        match found {
            Found::Packet(p) => {
                self.packets += 1;
                let len = p.data.len();
                if self.output.packet(p)? {
                    return Ok(());
                }
                eprintln!("mind cap import: {name}: packet {}: its {len} bytes do not fit in one packet with the headers asked for; it is left out, and -m cuts such a packet into shorter ones", self.packets);
            }
            Found::Unreadable { line, why } => {
                eprintln!("mind cap import: {name}: line {line}: the match is left out: {why}");
            }
            Found::Broken {
                line,
                offset,
                expected,
            } => {
                eprintln!("mind cap import: {name}: line {line}: the offset is {offset} and the packet has {expected} bytes so far; the packet is left out");
            }
            Found::Stray { line, offset } => {
                eprintln!("mind cap import: {name}: line {line}: bytes at offset {offset} before an offset zero; they are left out, up to the next offset zero");
            }
        }
        self.broken += 1;
        Ok(())
    }
}

struct Output<'a> {
    opt: &'a CapImportOpt,
    out: Out,
    new: NewCapture,
    headers: Option<Headers>,
    to_pcap: Option<ToPcap>,
    /// The time of the next packet that gives none.
    next_time: Duration,
    untimed: u64,
}

impl<'a> Output<'a> {
    fn new(opt: &'a CapImportOpt, now: Duration) -> Result<Self, String> {
        let failed = |e| write_error(&opt.output, e);
        let headers = Headers::new(&opt.headers, opt.link_type)?;
        let snaplen = opt.max_packet + headers.as_ref().map_or(0, Headers::longest);
        let (new, head) = NewCapture::new(&NewInterface {
            link_type: opt.link_type,
            snaplen,
            name: opt.interface_name.as_deref(),
            ..Default::default()
        })
        .map_err(failed)?;
        let inputs = std::slice::from_ref(&opt.input);
        let mut output = Output {
            opt,
            out: create(&opt.output, inputs, compression(opt.compress))?,
            new,
            headers,
            to_pcap: match opt.format {
                CaptureFormat::Pcapng => None,
                CaptureFormat::Pcap => Some(ToPcap::new(PcapTsResolution::MicroSecond)),
                CaptureFormat::PcapNano => Some(ToPcap::new(PcapTsResolution::NanoSecond)),
            },
            next_time: now,
            untimed: 0,
        };
        for r in &head {
            output.write(r)?;
        }
        Ok(output)
    }

    /// A packet without a time is one microsecond after the one before it;
    /// the first is at the current time. False if the packet is too long for
    /// the headers and was not written.
    fn packet(&mut self, mut p: HexPacket) -> Result<bool, String> {
        if let Some(headers) = &mut self.headers {
            match headers.wrap(&p.data, p.direction) {
                Some(data) => p.data = data,
                None => return Ok(false),
            }
        }
        self.untimed += u64::from(p.time.is_none());
        let time = p.time.unwrap_or(self.next_time);
        self.next_time = time + Duration::from_micros(1);
        let record = self
            .new
            .packet(&NewPacket {
                time,
                data: &p.data,
                direction: p.direction,
                id: p.id,
                ..Default::default()
            })
            .map_err(|e| write_error(&self.opt.output, e))?;
        self.write(&record)?;
        Ok(true)
    }

    fn write(&mut self, r: &Record) -> Result<(), String> {
        let failed = |e| write_error(&self.opt.output, e);
        match &mut self.to_pcap {
            None => self.out.write(r).map_err(failed),
            Some(convert) => convert
                .add(r)
                .map_err(failed)?
                .iter()
                .try_for_each(|r| self.out.write(r).map_err(failed)),
        }
    }

    fn finish(mut self) -> Result<(), String> {
        let failed = |e| write_error(&self.opt.output, e);
        // A pcap file that got no packet still needs its header.
        if let Some(convert) = &mut self.to_pcap {
            if let Some(header) = convert.header().map_err(failed)? {
                self.out.write(&header).map_err(failed)?;
            }
        }
        close(self.out, &self.opt.output)
    }
}
