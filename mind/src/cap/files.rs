//! `mind cap files`: the files of a ring capture, in order, with the time
//! each covers.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufReader, ErrorKind};
use std::path::{Path, PathBuf};
use std::time::Duration;

use capfile::{Reader, Summary};
use serde_json::{json, Value};

use super::printable;
use super::time::utc;
use crate::cli::CapFilesOpt;
use crate::slices::{is_slice, ENDINGS};

/// What a file's name says of its place in a set.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Place {
    set: String,
    /// When the file was begun, as digits.
    begun: String,
    number: u64,
}

struct Listed {
    path: PathBuf,
    size: u64,
    summary: Summary,
}

pub fn run(opt: &CapFilesOpt) -> Result<(), String> {
    let sets = find(&opt.path)?;
    let mut unread = 0;
    let mut reports = Vec::new();
    let mut listed_any = false;
    for (set, paths) in sets {
        let mut listed = Vec::new();
        for path in paths {
            match read(&path) {
                Ok(Some(file)) if covers(&file.summary, opt.from, opt.to) => listed.push(file),
                Ok(_) => {}
                Err(e) => {
                    eprintln!("mind cap files: {}: {e}", path.display());
                    unread += 1;
                }
            }
        }
        if opt.paths {
            for file in &listed {
                println!("{}", file.path.display());
            }
        } else if opt.json {
            reports.push(json!({
                "set": set,
                "files": listed.iter().map(report).collect::<Vec<_>>(),
            }));
        } else if !listed.is_empty() {
            if listed_any {
                println!();
            }
            print!("{}", table(&set, &listed));
        }
        listed_any |= !listed.is_empty();
    }
    if opt.json {
        println!("{}", Value::Array(reports));
    }
    match unread {
        0 => Ok(()),
        n => Err(format!("{n} of the files could not be read")),
    }
}

/// The sets in a directory, or the one a file belongs to, each in order.
fn find(path: &Path) -> Result<Vec<(String, Vec<PathBuf>)>, String> {
    let failed = |e| format!("{}: {e}", path.display());
    let one = if fs::metadata(path).map_err(failed)?.is_dir() {
        None
    } else {
        let name = path.file_name().and_then(|n| n.to_str());
        let place = name.and_then(place).ok_or_else(|| {
            format!(
                "{}: the name is not that of a file of a ring, such as capture-20260304T120000Z-000001.pcap or capture_00001_20260304120000.pcap",
                path.display()
            )
        })?;
        Some(place.set)
    };
    let dir = match &one {
        None => path,
        Some(_) => match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        },
    };
    let mut sets: BTreeMap<String, Vec<(Place, PathBuf)>> = BTreeMap::new();
    for entry in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let path = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
        let name = path.file_name().and_then(|n| n.to_str());
        if let Some(place) = name.and_then(place) {
            if one.as_ref().is_none_or(|set| *set == place.set) {
                let set = sets.entry(place.set.clone()).or_default();
                set.push((place, path));
            }
        }
    }
    if sets.is_empty() {
        return Err(format!("{}: no files of a ring capture", dir.display()));
    }
    Ok(sets
        .into_iter()
        .map(|(set, mut files)| {
            files.sort();
            (set, files.into_iter().map(|(_, path)| path).collect())
        })
        .collect())
}

/// Reads `<set>-<UTC time>-<n>.pcap`, the name of a slice, or
/// `<set>_<n>_<time>.pcap`, which dumpcap writes; with any ending of a slice.
fn place(name: &str) -> Option<Place> {
    let mut parts = name.rsplitn(3, '-');
    if let (Some(last), Some(time), Some(set)) = (parts.next(), parts.next(), parts.next()) {
        if is_slice(&name[set.len() + 1..]) {
            return Some(Place {
                set: set.to_string(),
                begun: time.to_string(),
                number: last.split('.').next()?.parse().ok()?,
            });
        }
    }
    let mut parts = name.rsplitn(3, '_');
    let (last, number, set) = (parts.next()?, parts.next()?, parts.next()?);
    let (time, _) = last.split_once('.')?;
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    let named = time.len() == 14 && digits(time) && number.len() >= 5 && digits(number);
    (named && ENDINGS.contains(&&last[time.len()..])).then(|| Place {
        set: set.to_string(),
        begun: time.to_string(),
        number: number.parse().unwrap_or(u64::MAX),
    })
}

/// `None` if the file is gone: a ring in use deletes its oldest file.
fn read(path: &Path) -> Result<Option<Listed>, String> {
    let file = match File::open(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        file => file.map_err(|e| e.to_string())?,
    };
    let size = file.metadata().map_err(|e| e.to_string())?.len();
    let reader = Reader::open(BufReader::new(file)).map_err(|e| e.to_string())?;
    let summary = Summary::read(reader).map_err(|e| e.to_string())?;
    Ok(Some(Listed {
        path: path.to_path_buf(),
        size,
        summary,
    }))
}

/// Whether the file may hold a packet of the time asked for. A file whose
/// packets have no time is left out when a time is asked for.
fn covers(s: &Summary, from: Option<Duration>, to: Option<Duration>) -> bool {
    if from.is_none() && to.is_none() {
        return true;
    }
    let (Some(earliest), Some(latest)) = (s.earliest, s.latest) else {
        return false;
    };
    from.is_none_or(|from| latest >= from) && to.is_none_or(|to| earliest < to)
}

fn report(file: &Listed) -> Value {
    json!({
        "file": file.path.display().to_string(),
        "file_size": file.size,
        "packets": file.summary.packets,
        "earliest": file.summary.earliest.map(utc),
        "latest": file.summary.latest.map(utc),
    })
}

fn table(set: &str, files: &[Listed]) -> String {
    let packets: u64 = files.iter().map(|f| f.summary.packets).sum();
    let bytes: u64 = files.iter().map(|f| f.size).sum();
    let mut out = format!(
        "{}: {} files, {packets} packets, {bytes} bytes\n",
        printable(set),
        files.len()
    );
    let time = |t: Option<Duration>| t.map_or_else(|| "-".to_string(), utc);
    for f in files {
        let name = f.path.file_name().unwrap_or_default().to_string_lossy();
        out.push_str(&format!(
            "  {:<30}  {:<30}  {:>10}  {:>12}  {}\n",
            time(f.summary.earliest),
            time(f.summary.latest),
            f.summary.packets,
            f.size,
            printable(&name)
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_the_ring_has_deleted_is_passed_over() {
        assert!(read(Path::new("no/such/file.pcap")).unwrap().is_none());
    }

    #[test]
    fn a_name_gives_the_set_and_the_place_in_it() {
        let place_of = |name: &str| place(name).map(|p| (p.set, p.begun, p.number));
        for (name, set, begun, number) in [
            (
                "north-link-20260304T120000Z-000012.pcapng.zst",
                "north-link",
                "20260304T120000Z",
                12,
            ),
            (
                "ring_00003_20260304120000.pcap",
                "ring",
                "20260304120000",
                3,
            ),
            (
                "a_b_123456_20260304120000.pcapng.gz",
                "a_b",
                "20260304120000",
                123_456,
            ),
        ] {
            let expected = (set.to_string(), begun.to_string(), number);
            assert_eq!(place_of(name), Some(expected), "{name}");
        }
        for name in [
            "a.pcap",
            "a-20260304T120000Z-000001.pcap.part",
            "a_00001_2026030412000.pcap",
            "a_001_20260304120000.pcap",
            "a_00001_20260304120000.txt",
            "a_00001_20260304120000",
        ] {
            assert_eq!(place(name), None, "{name}");
        }
    }
}
