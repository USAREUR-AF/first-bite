//! Names for the addresses a survey saw, from files only: nothing is asked of
//! the network.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::Path;

use serde::Serialize;

use crate::discover::Report;

/// What the files say: a hosts file, an ethers file and the registries of
/// hardware address blocks that the IEEE publishes as CSV.
#[derive(Debug, Default)]
pub struct Names {
    hosts: HashMap<IpAddr, String>,
    ethers: HashMap<[u8; 6], String>,
    /// Vendors by the hexadecimal digits a block's addresses start with.
    vendors: HashMap<String, String>,
}

/// The name of one address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Named {
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Who the IEEE gave the hardware address block to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
}

impl Names {
    /// Reads the files. A line that says nothing usable is given to `report`
    /// with its place; a file that cannot be read is an error.
    pub fn read(
        hosts: &[impl AsRef<Path>],
        ethers: &[impl AsRef<Path>],
        registries: &[impl AsRef<Path>],
        mut report: impl FnMut(String),
    ) -> Result<Self, String> {
        let mut names = Names::default();
        for path in hosts {
            names.lines(path.as_ref(), &mut report, |names, words| {
                let address: IpAddr = words[0].parse().ok()?;
                let name = words.get(1)?.to_string();
                names.hosts.entry(address).or_insert(name);
                Some(())
            })?;
        }
        for path in ethers {
            names.lines(path.as_ref(), &mut report, |names, words| {
                let address = parse_mac(words[0])?;
                let name = words.get(1)?.to_string();
                names.ethers.entry(address).or_insert(name);
                Some(())
            })?;
        }
        for path in registries {
            let path = path.as_ref();
            let mut blocks = 0;
            for row in csv(&text(path)?) {
                let [_, block, vendor, ..] = &row[..] else {
                    continue;
                };
                let hex = block.bytes().all(|b| b.is_ascii_hexdigit());
                if hex && matches!(block.len(), 6 | 7 | 9) && !vendor.trim().is_empty() {
                    let vendor = vendor.split_whitespace().collect::<Vec<_>>().join(" ");
                    names.vendors.insert(block.to_ascii_uppercase(), vendor);
                    blocks += 1;
                }
            }
            if blocks == 0 {
                return Err(format!(
                    "{}: no address blocks; it should be a CSV file of the IEEE, such as oui.csv",
                    path.display()
                ));
            }
        }
        Ok(names)
    }

    /// Gives `take` the words of each line that has any; # starts a comment.
    fn lines(
        &mut self,
        path: &Path,
        report: &mut impl FnMut(String),
        take: impl Fn(&mut Self, &[&str]) -> Option<()>,
    ) -> Result<(), String> {
        for (n, line) in text(path)?.lines().enumerate() {
            let line = line.split('#').next().unwrap_or_default();
            let words: Vec<&str> = line.split_whitespace().collect();
            if !words.is_empty() && take(self, &words).is_none() {
                report(format!(
                    "{}: line {}: not an address and a name",
                    path.display(),
                    n + 1
                ));
            }
        }
        Ok(())
    }

    /// The addresses of a report that have a name or a vendor, IP addresses
    /// first.
    pub fn of(&self, report: &Report) -> Vec<Named> {
        let ports_off = |end: &str| {
            end.rsplit_once(':')
                .and_then(|(ip, _)| ip.parse::<IpAddr>().ok())
        };
        let mut hosts: BTreeSet<IpAddr> = BTreeSet::new();
        hosts.extend(
            report
                .talkers
                .iter()
                .filter_map(|t| t.address.parse::<IpAddr>().ok()),
        );
        for flow in &report.flows {
            hosts.extend(ports_off(&flow.source));
            hosts.extend(ports_off(&flow.destination));
        }
        let mut macs: BTreeSet<[u8; 6]> = BTreeSet::new();
        macs.extend(
            report
                .talkers
                .iter()
                .flat_map(|t| &t.macs)
                .filter_map(|m| parse_mac(m)),
        );
        for entry in &report.arp {
            hosts.extend(entry.sender.parse::<IpAddr>().ok());
            hosts.extend(entry.target.parse::<IpAddr>().ok());
            macs.extend(parse_mac(&entry.sender_mac));
        }
        let hosts = hosts.into_iter().map(|address| Named {
            address: address.to_string(),
            name: self.hosts.get(&address).cloned(),
            vendor: None,
        });
        let macs = macs.into_iter().map(|mac| Named {
            address: mac.map(|b| format!("{b:02x}")).join(":"),
            name: self.ethers.get(&mac).cloned(),
            vendor: self.vendor(mac),
        });
        hosts
            .chain(macs)
            .filter(|n| n.name.is_some() || n.vendor.is_some())
            .collect()
    }

    /// The holder of the smallest block the address is in. An address with
    /// the local bit set was chosen by its user and is in no block.
    fn vendor(&self, mac: [u8; 6]) -> Option<String> {
        if mac[0] & 0x02 != 0 {
            return None;
        }
        let digits = mac.map(|b| format!("{b:02X}")).concat();
        [9, 7, 6]
            .iter()
            .find_map(|&n| self.vendors.get(&digits[..n]))
            .cloned()
    }
}

fn text(path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // Some editors put a byte order mark first.
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
    Ok(String::from_utf8_lossy(bytes).into_owned())
}

/// Six groups of one or two hexadecimal digits, with : or - between them.
fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut mac = [0; 6];
    let mut groups = text.split([':', '-']);
    for byte in &mut mac {
        let group = groups.next()?;
        let hex = group.bytes().all(|b| b.is_ascii_hexdigit());
        if !hex || !(1..=2).contains(&group.len()) {
            return None;
        }
        *byte = u8::from_str_radix(group, 16).ok()?;
    }
    groups.next().is_none().then_some(mac)
}

/// The rows of a CSV text (RFC 4180): a field in quotes may hold commas, line
/// ends and doubled quotes.
fn csv(text: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                chars.next();
                field.push('"');
            }
            '"' => quoted = !quoted,
            ',' if !quoted => row.push(std::mem::take(&mut field)),
            '\n' if !quoted => {
                row.push(std::mem::take(&mut field));
                rows.push(std::mem::take(&mut row));
            }
            '\r' if !quoted => {}
            c => field.push(c),
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_smallest_block_names_the_vendor() {
        let mut names = Names::default();
        for (block, vendor) in [
            ("00005E", "Registry"),
            ("00005E0", "Medium"),
            ("00005E005", "Small"),
        ] {
            names.vendors.insert(block.into(), vendor.into());
        }
        let vendor = |last: [u8; 3]| names.vendor([0, 0, 0x5E, last[0], last[1], last[2]]);
        assert_eq!(vendor([0x00, 0x53, 0x01]).as_deref(), Some("Small"));
        assert_eq!(vendor([0x00, 0x60, 0x01]).as_deref(), Some("Medium"));
        assert_eq!(vendor([0x10, 0x00, 0x01]).as_deref(), Some("Registry"));
        assert_eq!(names.vendor([0, 0, 0x5F, 0, 0x53, 1]), None);
        names.vendors.insert("020000".into(), "Nobody".into());
        assert_eq!(names.vendor([2, 0, 0, 0, 0, 1]), None);
    }

    #[test]
    fn a_hardware_address_is_six_groups() {
        assert_eq!(parse_mac("0:1:2:a:B:ff"), Some([0, 1, 2, 10, 11, 255]));
        assert_eq!(parse_mac("00-01-02-0A-0B-FF"), Some([0, 1, 2, 10, 11, 255]));
        for bad in [
            "",
            "0:1:2:3:4",
            "0:1:2:3:4:5:6",
            "0:1:2:3:4:100",
            "0:1:2:3:4:+5",
            "0::2:3:4:5",
        ] {
            assert_eq!(parse_mac(bad), None, "{bad}");
        }
    }

    #[test]
    fn quoted_fields_hold_commas_quotes_and_line_ends() {
        let rows = csv("a,\"b, \"\"c\"\"\nd\",e\r\n\nlast,");
        assert_eq!(rows[0], ["a", "b, \"c\"\nd", "e"]);
        assert_eq!(rows[1], [""]);
        assert_eq!(rows[2], ["last", ""]);
        assert_eq!(rows.len(), 3);
    }
}
