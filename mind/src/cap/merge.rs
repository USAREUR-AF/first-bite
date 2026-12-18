//! `mind cap merge` and `mind cap reorder`, after the mergecap and
//! reordercap manual pages.

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use capfile::pcap_file::pcap::PcapTsResolution;
use capfile::{reorder, Merge, MergeInterfaces, MergeOptions, Reader, ToPcap};

use super::output::{close, compression, create, write_error};
use crate::cli::{CapMergeOpt, CapReorderOpt, CaptureFormat, InterfaceMode};

fn open(path: &Path) -> Result<Reader<Box<dyn Read>>, String> {
    let file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Reader::open(BufReader::new(file)).map_err(|e| format!("{}: {e}", path.display()))
}

pub fn run_merge(opt: &CapMergeOpt) -> Result<(), String> {
    let readers = opt
        .inputs
        .iter()
        .map(|p| open(p))
        .collect::<Result<Vec<_>, _>>()?;
    let comment = (!opt.no_merging_comment).then(|| {
        let names = opt.inputs.iter().map(|p| format!("\n{}", p.display()));
        format!("File created by merging:{}", names.collect::<String>())
    });
    let options = MergeOptions {
        append: opt.append,
        interfaces: match opt.interfaces {
            InterfaceMode::None => MergeInterfaces::None,
            InterfaceMode::All => MergeInterfaces::All,
            InterfaceMode::Any => MergeInterfaces::Any,
        },
        snaplen: opt.snaplen,
        comment,
    };
    let of_input =
        |e: capfile::MergeError| format!("{}: {}", opt.inputs[e.input].display(), e.source);
    let merged = Merge::new(readers, &options).map_err(of_input)?;

    let mut to_pcap = match opt.format {
        CaptureFormat::Pcapng => None,
        CaptureFormat::Pcap => Some(ToPcap::new(PcapTsResolution::MicroSecond)),
        CaptureFormat::PcapNano => Some(ToPcap::new(PcapTsResolution::NanoSecond)),
    };
    let failed = |e| write_error(&opt.write, e);
    let mut out = create(&opt.write, &opt.inputs, compression(opt.compress))?;
    for record in merged {
        let record = record.map_err(of_input)?;
        match &mut to_pcap {
            Some(convert) => {
                for r in convert.add(&record).map_err(failed)? {
                    out.write(&r).map_err(failed)?;
                }
            }
            None => out.write(&record).map_err(failed)?,
        }
    }
    // A pcap file that got no packet still needs its header.
    if let Some(convert) = &mut to_pcap {
        if let Some(header) = convert.header().map_err(failed)? {
            out.write(&header).map_err(failed)?;
        }
    }
    close(out, &opt.write)
}

pub fn run_reorder(opt: &CapReorderOpt) -> Result<(), String> {
    let of_input = |e| format!("{}: {e}", opt.input.display());
    let records = open(&opt.input)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(of_input)?;
    let reordered = reorder(records).map_err(of_input)?;
    if reordered.was_in_order && opt.skip_ordered {
        println!(
            "{}: already in time order; {} not written",
            opt.input.display(),
            opt.output.display()
        );
        return Ok(());
    }
    let inputs = std::slice::from_ref(&opt.input);
    let mut out = create(&opt.output, inputs, compression(opt.compress))?;
    for r in &reordered.records {
        out.write(r).map_err(|e| write_error(&opt.output, e))?;
    }
    close(out, &opt.output)
}
