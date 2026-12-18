//! `mind cap import`: a capture file from a hex dump, after the text2pcap
//! manual page.

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use capfile::pcap_file::pcap::PcapTsResolution;
use capfile::{NewCapture, Record, ToPcap};

use super::hexdump::{Found, HexDump, HexPacket, Offsets, Rules};
use super::output::{close, compression, create, write_error, Out};
use super::time_format::TimeFormat;
use crate::cli::{CapImportOpt, CaptureFormat, OffsetRadix};

pub fn run(opt: &CapImportOpt) -> Result<(), String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let rules = Rules {
        offsets: match opt.offsets {
            OffsetRadix::Hex => Offsets::Hex,
            OffsetRadix::Oct => Offsets::Octal,
            OffsetRadix::Dec => Offsets::Decimal,
            OffsetRadix::None => Offsets::None,
        },
        ascii: opt.ascii,
        little_endian: opt.little_endian,
        max_packet: opt.max_packet as usize,
        direction: opt.direction,
        time: opt
            .time_format
            .as_deref()
            .map(|f| TimeFormat::new(f, now))
            .transpose()?,
    };
    let name = opt.input.display();
    let mut input: Box<dyn BufRead> = if opt.input == Path::new("-") {
        Box::new(std::io::stdin().lock())
    } else {
        let file = File::open(&opt.input).map_err(|e| format!("{name}: {e}"))?;
        Box::new(BufReader::new(file))
    };

    let mut output = Output::new(opt, now)?;
    let mut dump = HexDump::new(rules);
    let mut found = Vec::new();
    let mut line = Vec::new();
    let mut broken = 0;
    loop {
        line.clear();
        let got = input
            .read_until(b'\n', &mut line)
            .map_err(|e| format!("{name}: {e}"))?;
        let last = got == 0;
        if last {
            dump.finish(&mut found);
        } else {
            dump.line(&String::from_utf8_lossy(&line), &mut found);
        }
        for f in found.drain(..) {
            match f {
                Found::Packet(p) => output.packet(p)?,
                Found::Broken {
                    line,
                    offset,
                    expected,
                } => {
                    eprintln!("mind cap import: {name}: line {line}: the offset is {offset} and the packet has {expected} bytes so far; the packet is left out");
                    broken += 1;
                }
                Found::Stray { line, offset } => {
                    eprintln!("mind cap import: {name}: line {line}: bytes at offset {offset} before an offset zero; they are left out, up to the next offset zero");
                    broken += 1;
                }
            }
        }
        if last {
            break;
        }
    }
    let untimed = output.untimed;
    output.finish()?;
    if opt.time_format.is_some() && untimed > 0 {
        eprintln!(
            "mind cap import: {name}: no time in the format given before {untimed} of the packets"
        );
    }
    match broken {
        0 => Ok(()),
        n => Err(format!("{name}: bytes were left out in {n} places")),
    }
}

struct Output<'a> {
    opt: &'a CapImportOpt,
    out: Out,
    new: NewCapture,
    to_pcap: Option<ToPcap>,
    /// The time of the next packet that gives none.
    next_time: Duration,
    untimed: u64,
}

impl<'a> Output<'a> {
    fn new(opt: &'a CapImportOpt, now: Duration) -> Result<Self, String> {
        let failed = |e| write_error(&opt.output, e);
        let (new, head) =
            NewCapture::new(opt.link_type, opt.max_packet, opt.interface_name.as_deref())
                .map_err(failed)?;
        let inputs = std::slice::from_ref(&opt.input);
        let mut output = Output {
            opt,
            out: create(&opt.output, inputs, compression(opt.compress))?,
            new,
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
    /// the first is at the current time.
    fn packet(&mut self, p: HexPacket) -> Result<(), String> {
        self.untimed += u64::from(p.time.is_none());
        let time = p.time.unwrap_or(self.next_time);
        self.next_time = time + Duration::from_micros(1);
        let record = self
            .new
            .packet(time, &p.data, p.direction)
            .map_err(|e| write_error(&self.opt.output, e))?;
        self.write(&record)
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
