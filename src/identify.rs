//! GNetScan — vendor and TTL fallbacks for hosts nmap cannot fingerprint.
//!
//! Author:  Gino Bogo
//! Date:    2026-12-08
//! Version: 0.1.0
//! License: MIT

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::process::Command;
use std::thread;

use crate::scan::Host;

/// Maximum number of concurrent TTL probes.
const MAX_TTL_WORKERS: usize = 16;
/// Per-probe ping timeout in seconds.
const PING_TIMEOUT_SECS: &str = "1";
/// ARP table maintained by the Linux kernel.
const ARP_TABLE: &str = "/proc/net/arp";
/// MAC prefix database shipped with nmap.
const MAC_PREFIXES: &str = "/usr/share/nmap/nmap-mac-prefixes";
/// ARP route table maintained by the Linux kernel.
const ROUTE_TABLE: &str = "/proc/net/route";
/// One row of `/proc/net/arp`: a known IP/MAC pair.
#[derive(Debug, Clone, PartialEq)]
pub struct ArpEntry {
    pub ip: Ipv4Addr,
    pub mac: String,
    pub device: String,
}

/// Parse `/proc/net/arp` into IP/MAC/device triples, skipping the header and
/// empty entries.
pub fn parse_arp_table(text: &str) -> Vec<ArpEntry> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let ip: Ipv4Addr = fields.next()?.parse().ok()?;
            let _hw_type = fields.next()?;
            let _flags = fields.next()?;
            let mac = fields.next()?;
            let _mask = fields.next()?;
            let device = fields.next()?;
            (mac != "00:00:00:00:00:00").then(|| ArpEntry {
                ip,
                mac: mac.to_uppercase(),
                device: device.to_string(),
            })
        })
        .collect()
}

/// Parse nmap's `nmap-mac-prefixes` file into `(PREFIX, Vendor)` pairs.
pub fn parse_mac_prefixes(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| {
            let mut parts = line.splitn(2, char::is_whitespace);
            let prefix = parts.next()?.trim();
            let vendor = parts.next()?.trim();
            (!prefix.is_empty() && !prefix.starts_with('#') && !vendor.is_empty())
                .then(|| (prefix.to_uppercase(), vendor.to_string()))
        })
        .collect()
}

/// Vendor for a MAC address, using nmap's longest-prefix order: nine-digit
/// (MA-S), then seven-digit (MA-M), then six-digit (MA-L) prefixes.
pub fn vendor_for(mac: &str, prefixes: &[(String, String)]) -> Option<String> {
    let clean: String = mac
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_uppercase();
    for len in [9usize, 7, 6] {
        if let Some(candidate) = clean.get(..len) {
            let candidate = candidate.to_string();
            if let Some((_, vendor)) = prefixes.iter().find(|(prefix, _)| prefix == &candidate) {
                return Some(vendor.clone());
            }
        }
    }
    None
}

/// Human-readable OS family for an observed TTL value.
pub fn ttl_family(ttl: u8) -> &'static str {
    match ttl {
        0..=64 => "Linux/Unix-like",
        65..=128 => "Windows",
        _ => "Network device / embedded",
    }
}

/// Extract the `ttl=` value from ping output.
pub fn parse_ttl(output: &str) -> Option<u8> {
    let lower = output.to_lowercase();
    let start = lower.find("ttl=")? + 4;
    lower[start..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .ok()
}

/// Ping `ip` once and return the observed TTL.
fn probe_ttl(ip: Ipv4Addr) -> Option<u8> {
    let output = Command::new("ping")
        .arg("-n")
        .arg("-c")
        .arg("1")
        .arg("-W")
        .arg(PING_TIMEOUT_SECS)
        .arg(ip.to_string())
        .output()
        .ok()?;

    parse_ttl(&String::from_utf8_lossy(&output.stdout))
}

/// Default IPv4 gateway from the kernel route table (destination `0.0.0.0`),
/// scoped to the selected interface.
pub fn default_gateway(interface: &str) -> Option<Ipv4Addr> {
    let text = std::fs::read_to_string(ROUTE_TABLE).ok()?;
    let routes = crate::route::parse_routes(&text);
    crate::route::best_default(&routes, Some(interface), true)
        .and_then(crate::route::gateway_to_ipv4)
}

/// Resolve the `(vendor, note)` pair for a host given its ARP entry.
///
/// `shared` is true when the MAC belongs to more than one host (AP/extender);
/// `via_gateway` is true when the MAC equals the gateway MAC but the host is not
/// the gateway.
pub fn resolve_vendor(
    mac: &str,
    prefixes: &[(String, String)],
    _host_ip: Ipv4Addr,
    gateway_ip: Option<Ipv4Addr>,
    _gateway_mac: Option<&str>,
    shared: bool,
    via_gateway: bool,
) -> (Option<String>, Option<String>) {
    let _ = (gateway_ip, _host_ip);
    if shared {
        return (None, Some(format!("shared MAC (AP/extender): {mac}")));
    }
    if via_gateway {
        return (None, Some(format!("via gateway/AP: {mac}")));
    }
    let vendor = vendor_for(mac, prefixes);
    (vendor, None)
}

/// Fill `vendor`, `vendor_note` and `os_guess` for all hosts.
///
/// TTL probes run first (only for hosts without an nmap OS) and vendor lookups
/// run next against the ARP table. ARP lookups are local and TTL probes are at
/// most one second per 16-host batch, so the added wall time stays negligible.
pub fn enrich(hosts: &mut [Host], interface: &str) {
    let unresolved: Vec<usize> = hosts
        .iter()
        .enumerate()
        .filter(|(_, host)| host.os.is_none())
        .map(|(index, _)| index)
        .collect();
    let hosts_view: &[Host] = hosts;
    let results: Vec<Option<u8>> = thread::scope(|scope| {
        let handles: Vec<_> = unresolved
            .chunks(MAX_TTL_WORKERS)
            .map(|chunk| {
                scope.spawn(move || {
                    chunk
                        .iter()
                        .map(|&index| (index, probe_ttl(hosts_view[index].ip)))
                        .collect::<Vec<_>>()
                })
            })
            .collect();

        let mut collected = vec![None; hosts_view.len()];
        for handle in handles {
            for (index, ttl) in handle.join().unwrap_or_default() {
                collected[index] = ttl;
            }
        }
        collected
    });

    let arp_text = std::fs::read_to_string(ARP_TABLE).ok().map(|text| {
        parse_arp_table(&text)
            .into_iter()
            .filter(|entry| entry.device == interface)
            .collect::<Vec<ArpEntry>>()
    });
    let arp: Vec<ArpEntry> = arp_text.unwrap_or_default();
    let prefixes = std::fs::read_to_string(MAC_PREFIXES)
        .map(|text| parse_mac_prefixes(&text))
        .unwrap_or_default();

    let gateway_ip = default_gateway(interface);
    let gateway_mac = gateway_ip.and_then(|ip| {
        arp.iter()
            .find(|entry| entry.ip == ip)
            .map(|entry| entry.mac.clone())
    });

    let mut usage: BTreeMap<String, usize> = BTreeMap::new();
    for host in hosts.iter() {
        if let Some(entry) = arp.iter().find(|entry| entry.ip == host.ip) {
            *usage.entry(entry.mac.clone()).or_default() += 1;
        }
    }

    for host in hosts.iter_mut() {
        if let Some(entry) = arp.iter().find(|entry| entry.ip == host.ip) {
            let shared = usage.get(&entry.mac).copied().unwrap_or(0) > 1;
            let via_gateway =
                gateway_ip != Some(host.ip) && gateway_mac.as_deref() == Some(entry.mac.as_str());
            let (vendor, note) = resolve_vendor(
                &entry.mac,
                &prefixes,
                host.ip,
                gateway_ip,
                gateway_mac.as_deref(),
                shared,
                via_gateway,
            );
            host.vendor = vendor;
            host.vendor_note = note;
        } else {
            host.vendor = None;
            host.vendor_note = None;
        }
    }

    for (index, host) in hosts.iter_mut().enumerate() {
        if host.os.is_none()
            && let Some(ttl) = results[index]
        {
            host.os_guess = Some(format!("{} (TTL {ttl})", ttl_family(ttl)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ARP entries parse into IP/MAC/device triples and skip the header and
    /// empty rows.
    #[test]
    fn parses_arp_table() {
        let text = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        wlan0
192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        wlan0
";
        let entries = parse_arp_table(text);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].ip, Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(entries[0].mac, "AA:BB:CC:DD:EE:FF");
        assert_eq!(entries[0].device, "wlan0");
    }

    /// The OUI file parses into uppercase prefixes and vendors, skipping comments.
    #[test]
    fn parses_mac_prefixes() {
        let text = "# comment line\n0000F0\tNetApp\n0050BA   D-Link Corporation\n";
        let prefixes = parse_mac_prefixes(text);
        assert_eq!(prefixes.len(), 2);
        assert_eq!(prefixes[1].0, "0050BA");
        assert_eq!(prefixes[1].1, "D-Link Corporation");
    }

    /// MAC lookup is case- and separator-insensitive.
    #[test]
    fn looks_up_vendor_by_prefix() {
        let prefixes = vec![("0050BA".to_string(), "D-Link Corporation".to_string())];
        assert_eq!(
            vendor_for("00:50:ba:12:34:56", &prefixes).as_deref(),
            Some("D-Link Corporation")
        );
        assert_eq!(vendor_for("aa:bb:cc:dd:ee:ff", &prefixes), None);
        assert_eq!(vendor_for("short", &prefixes), None);
    }

    /// Longer nmap prefixes win over shorter OUI blocks (MA-S > MA-M > MA-L).
    #[test]
    fn looks_up_vendor_by_longest_prefix() {
        let prefixes = parse_mac_prefixes(
            "# comment line\n0055DA  Ieee Registration Authority\n0055DA0 Shinko Technos\n0055DA1 KoolPOS\n",
        );
        assert_eq!(
            vendor_for("00:55:DA:05:12:34", &prefixes).as_deref(),
            Some("Shinko Technos")
        );
        assert_eq!(
            vendor_for("00:55:DA:15:12:34", &prefixes).as_deref(),
            Some("KoolPOS")
        );
    }

    /// A nine-digit prefix beats a seven-digit and a six-digit prefix.
    #[test]
    fn longest_prefix_beats_shorter_macs() {
        let prefixes = vec![
            ("0055DA0".to_string(), "Shinko Technos".to_string()),
            ("0055DA051".to_string(), "Shinko Deep Vendor".to_string()),
        ];
        assert_eq!(
            vendor_for("00:55:DA:05:12:34", &prefixes).as_deref(),
            Some("Shinko Deep Vendor")
        );
    }

    /// A seven-digit prefix beats the shorter six-digit OUI block.
    #[test]
    fn seven_digit_prefix_beats_six_digit_block() {
        let prefixes = vec![
            (
                "0055DA".to_string(),
                "Ieee Registration Authority".to_string(),
            ),
            ("0055DA0".to_string(), "Shinko Technos".to_string()),
        ];
        assert_eq!(
            vendor_for("00:55:DA:05:12:34", &prefixes).as_deref(),
            Some("Shinko Technos")
        );
    }

    /// A six-digit match is still used when no longer assignment applies.
    #[test]
    fn six_digit_prefix_matches_when_no_longer_entry_applies() {
        let prefixes = vec![("283B82".to_string(), "Some Vendor".to_string())];
        assert_eq!(
            vendor_for("28:3b:82:aa:bb:cc", &prefixes).as_deref(),
            Some("Some Vendor")
        );
        assert_eq!(vendor_for("44:55:66:77:88:99", &prefixes), None);
    }

    /// TTL buckets map to the expected OS families.
    #[test]
    fn classifies_ttl_families() {
        assert_eq!(ttl_family(64), "Linux/Unix-like");
        assert_eq!(ttl_family(65), "Windows");
        assert_eq!(ttl_family(128), "Windows");
        assert_eq!(ttl_family(200), "Network device / embedded");
        assert_eq!(ttl_family(255), "Network device / embedded");
    }

    /// TTL is extracted from ping output; missing values yield `None`.
    #[test]
    fn parses_ttl_from_ping() {
        let output = "64 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time=0.42 ms";
        assert_eq!(parse_ttl(output), Some(64));
        assert_eq!(parse_ttl("Request timeout for icmp_seq 0"), None);
    }

    /// Vendor resolution prefers the AP/extender note when the MAC is shared.
    #[test]
    fn resolves_vendor_and_shared_note() {
        let prefixes = parse_mac_prefixes("0050BA   D-Link Corporation\n");
        let (vendor, note) = resolve_vendor(
            "00:50:ba:12:34:56",
            &prefixes,
            Ipv4Addr::new(192, 168, 1, 50),
            None,
            None,
            false,
            false,
        );
        assert_eq!(vendor.as_deref(), Some("D-Link Corporation"));
        assert_eq!(note, None);

        let (vendor, note) = resolve_vendor(
            "00:50:ba:12:34:56",
            &prefixes,
            Ipv4Addr::new(192, 168, 1, 51),
            None,
            None,
            true,
            false,
        );
        assert_eq!(vendor, None);
        assert!(note.as_deref().unwrap_or_default().contains("shared MAC"));
    }

    /// Gateway-proxied hosts get a via-gateway note instead of a raw vendor.
    #[test]
    fn resolves_via_gateway_note() {
        let prefixes = parse_mac_prefixes("0050BA   D-Link Corporation\n");
        let (vendor, note) = resolve_vendor(
            "28:3b:82:32:e7:e5",
            &prefixes,
            Ipv4Addr::new(192, 168, 1, 20),
            Some(Ipv4Addr::new(192, 168, 1, 1)),
            Some("28:3b:82:32:e7:e5"),
            false,
            true,
        );
        assert_eq!(vendor, None);
        assert!(note.as_deref().unwrap_or_default().contains("via gateway"));
    }
}
