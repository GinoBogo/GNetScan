//! GNetScan — subnet detection and nmap-based host scanning.
//!
//! Author:  Gino Bogo
//! Date:    2026-12-08
//! Version: 0.1.0
//! License: MIT

use std::net::Ipv4Addr;
use std::os::unix::fs::MetadataExt;
use std::process::Command;

/// Ports probed by deep scans; fewer ports are faster but lower the OS hit rate.
const OS_TOP_PORTS: u16 = 200;
/// Per-host time cap for deep scans, bounding heavily filtered hosts.
const OS_HOST_TIMEOUT: &str = "30s";

/// A host discovered by nmap.
#[derive(Debug, Clone, PartialEq)]
pub struct Host {
    pub ip: Ipv4Addr,
    pub name: Option<String>,
    /// Round-trip time in seconds; 0.0 when nmap reported no latency.
    pub rtt_secs: f64,
    /// Operating system reported by deep scans (`-O`); `None` otherwise.
    pub os: Option<String>,
    /// TTL-based OS family guess, filled when nmap found no OS.
    pub os_guess: Option<String>,
    /// MAC vendor from the ARP/OUI tables, filled during deep scans.
    pub vendor: Option<String>,
    /// Attribution note when the MAC is shared or proxy-ARP'd.
    pub vendor_note: Option<String>,
}

/// Local interface and the subnet that will be scanned.
#[derive(Debug, Clone, PartialEq)]
pub struct Subnet {
    pub interface: String,
    pub address: Ipv4Addr,
    pub cidr: String,
    pub hostname: String,
}

/// Detect the primary non-loopback IPv4 interface and derive its CIDR.
pub fn detect_subnet() -> Result<Subnet, String> {
    let interfaces =
        if_addrs::get_if_addrs().map_err(|e| format!("cannot list interfaces: {e}"))?;

    let mut candidates: Vec<(String, Ipv4Addr, Ipv4Addr)> = interfaces
        .iter()
        .filter_map(|iface| match &iface.addr {
            if_addrs::IfAddr::V4(v4)
                if !v4.ip.is_loopback()
                    && !v4.ip.is_unspecified()
                    && !v4.netmask.is_unspecified() =>
            {
                Some((iface.name.clone(), v4.ip, v4.netmask))
            }
            _ => None,
        })
        .collect();

    if candidates.is_empty() {
        return Err("no IPv4 network interface found".to_string());
    }

    if let Some(default_iface) = default_route_interface() {
        if let Some(pos) = candidates
            .iter()
            .position(|(name, _, _)| *name == default_iface)
        {
            let preferred = candidates.remove(pos);
            candidates.insert(0, preferred);
        }
    }

    let (interface, ip, netmask) = candidates.remove(0);
    let prefix = prefix_len(netmask).ok_or("interface has a non-contiguous netmask")?;
    let network = Ipv4Addr::from(u32::from(ip) & u32::from(netmask));

    Ok(Subnet {
        interface,
        address: ip,
        cidr: format!("{network}/{prefix}"),
        hostname: local_hostname(),
    })
}

/// Local machine name, used as the center label. Falls back to "This PC".
fn local_hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "This PC".to_string())
}

/// Run nmap against `cidr`, optionally with OS detection when `deep` is set.
///
/// Normal scans use `-sn`. Deep scans use `-O --osscan-guess` with a faster
/// profile (`-T4`, limited top ports, per-host timeout) and are launched through
/// `pkexec` when not running as root, which prompts for authentication.
pub fn run_scan(cidr: &str, deep: bool) -> Result<String, String> {
    let escalated = deep && !is_root();
    let mut command = if escalated {
        let mut command = Command::new("pkexec");
        command.arg("nmap");
        command
    } else {
        Command::new("nmap")
    };

    if deep {
        command
            .arg("-O")
            .arg("--osscan-guess")
            .arg("--osscan-limit")
            .arg("--defeat-rst-ratelimit")
            .arg("-T4")
            .arg("--max-retries")
            .arg("2")
            .arg("--host-timeout")
            .arg(OS_HOST_TIMEOUT)
            .arg("--top-ports")
            .arg(OS_TOP_PORTS.to_string());
    } else {
        command.arg("-sn");
    }

    let output = command.arg(cidr).env("LANG", "C").output().map_err(|e| {
        if escalated {
            format!("deep scan authorization failed or was cancelled: {e}")
        } else {
            format!("could not run nmap: {e}")
        }
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if escalated
            && (matches!(output.status.code(), Some(126 | 127))
                || stderr.contains("root privileges"))
        {
            return Err("deep scan authorization failed or was cancelled".to_string());
        }
        return Err(format!(
            "nmap exited with {}: {}",
            output.status,
            stderr.trim()
        ));
    }

    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Whether the current process runs as root.
fn is_root() -> bool {
    std::fs::metadata("/proc/self")
        .map(|meta| meta.uid() == 0)
        .unwrap_or(false)
}

/// Parse normal and deep nmap output into hosts.
pub fn parse_nmap_output(output: &str) -> Vec<Host> {
    let mut hosts = Vec::new();
    let mut current: Option<Host> = None;
    let mut os_rank = u8::MAX;

    for line in output.lines() {
        let line = line.trim();

        if let Some((name, ip)) = parse_report_line(line) {
            if let Some(host) = current.take() {
                hosts.push(host);
            }
            current = Some(Host {
                ip,
                name,
                rtt_secs: 0.0,
                os: None,
                os_guess: None,
                vendor: None,
                vendor_note: None,
            });
            os_rank = u8::MAX;
        } else if line.starts_with("Host is up") {
            if let Some(host) = current.as_mut() {
                if let Some(rtt) = parse_latency(line) {
                    host.rtt_secs = rtt;
                }
            }
        } else if let Some((rank, os)) = parse_os(line) {
            if let Some(host) = current.as_mut() {
                if rank < os_rank {
                    host.os = Some(os);
                    os_rank = rank;
                }
            }
        }
    }

    if let Some(host) = current {
        hosts.push(host);
    }

    hosts
}

/// Parse an `Nmap scan report for ...` line into an optional name and IP.
fn parse_report_line(line: &str) -> Option<(Option<String>, Ipv4Addr)> {
    let rest = line.strip_prefix("Nmap scan report for ")?.trim();

    if rest.ends_with(')') {
        if let Some(open) = rest.rfind(" (") {
            let name = &rest[..open];
            let ip = &rest[open + 2..rest.len() - 1];
            if let Ok(ip) = ip.parse() {
                return Some((Some(name.to_string()), ip));
            }
        }
    }

    rest.parse().ok().map(|ip| (None, ip))
}

/// Parse the latency value from a `Host is up (... latency).` line.
fn parse_latency(line: &str) -> Option<f64> {
    let rest = &line[line.find('(')? + 1..];
    let value = rest.strip_suffix(" latency).")?.strip_suffix('s')?;
    value.trim().parse().ok()
}

/// Parse an OS line, returning a priority (lower wins) and the OS text.
///
/// `OS details` beats `Aggressive OS guesses`, which beats `Running`.
fn parse_os(line: &str) -> Option<(u8, String)> {
    if let Some(rest) = line.strip_prefix("OS details: ") {
        let os = rest.trim();
        return (!os.is_empty()).then(|| (0, os.to_string()));
    }

    if let Some(rest) = line.strip_prefix("Aggressive OS guesses: ") {
        let first = rest.split(',').next().unwrap_or(rest).trim();
        let guess = match first.rfind(" (") {
            Some(open) if first.ends_with(')') => first[..open].trim(),
            _ => first,
        };
        return (!guess.is_empty()).then(|| (1, guess.to_string()));
    }

    if let Some(rest) = line.strip_prefix("Running: ") {
        let os = rest.trim();
        return (!os.is_empty()).then(|| (2, os.to_string()));
    }

    None
}

/// Read the default-route interface from `/proc/net/route` (empty on non-Linux systems).
fn default_route_interface() -> Option<String> {
    let contents = std::fs::read_to_string("/proc/net/route").ok()?;
    contents.lines().skip(1).find_map(|line| {
        let mut fields = line.split_whitespace();
        let name = fields.next()?;
        let destination = fields.next()?;
        (destination == "00000000").then(|| name.to_string())
    })
}

/// Return the prefix length of a contiguous IPv4 netmask.
fn prefix_len(netmask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from(netmask);
    let ones = bits.leading_ones();

    if bits.checked_shl(ones).unwrap_or(0) == 0 {
        Some(ones as u8)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Contiguous netmasks map to their prefix length; non-contiguous ones yield `None`.
    #[test]
    fn prefix_len_counts_contiguous_ones() {
        assert_eq!(prefix_len(Ipv4Addr::new(255, 255, 255, 0)), Some(24));
        assert_eq!(prefix_len(Ipv4Addr::new(255, 255, 252, 0)), Some(22));
        assert_eq!(prefix_len(Ipv4Addr::new(255, 255, 0, 0)), Some(16));
        assert_eq!(prefix_len(Ipv4Addr::new(255, 255, 255, 255)), Some(32));
        assert_eq!(prefix_len(Ipv4Addr::new(255, 0, 255, 0)), None);
    }

    /// Masking an address with its netmask clears the host bits.
    #[test]
    fn network_address_is_masked() {
        let ip = Ipv4Addr::new(192, 168, 1, 114);
        let mask = Ipv4Addr::new(255, 255, 255, 0);
        assert_eq!(
            Ipv4Addr::from(u32::from(ip) & u32::from(mask)),
            Ipv4Addr::new(192, 168, 1, 0)
        );
    }

    /// Parses named and bare report lines, and defaults missing latency to 0.0.
    #[test]
    fn parses_nmap_text_with_and_without_names() {
        let output = "\
Starting Nmap 7.993 ( https://nmap.org ) at 2026-12-08 09:00 CET
Nmap scan report for router.lan (192.168.1.1)
Host is up (0.0032s latency).
Nmap scan report for 192.168.1.42
Host is up (0.018s latency).
Nmap scan report for 192.168.1.99
Host is up.
Nmap done: 256 IP addresses (3 hosts up) scanned in 6.42 seconds
";

        let hosts = parse_nmap_output(output);
        assert_eq!(hosts.len(), 3);
        assert_eq!(hosts[0].name.as_deref(), Some("router.lan"));
        assert_eq!(hosts[0].ip, Ipv4Addr::new(192, 168, 1, 1));
        assert!((hosts[0].rtt_secs - 0.0032).abs() < 1e-9);
        assert_eq!(hosts[1].name, None);
        assert_eq!(hosts[1].ip, Ipv4Addr::new(192, 168, 1, 42));
        assert!((hosts[1].rtt_secs - 0.018).abs() < 1e-9);
        assert_eq!(hosts[2].rtt_secs, 0.0);
        assert_eq!(hosts[0].os, None);
        assert_eq!(hosts[1].os, None);
        assert_eq!(hosts[2].os, None);
    }

    /// Deep output maps OS lines to hosts, preferring `OS details` over guesses
    /// and `Running`, and leaving undetected hosts with `None`.
    #[test]
    fn parses_os_details_from_deep_scan() {
        let output = "\
Nmap scan report for router.lan (192.168.1.1)
Host is up (0.0032s latency).
Not shown: 995 closed tcp ports (reset)
PORT   STATE SERVICE
22/tcp open  ssh
Running: Linux 5.X
OS CPE: cpe:/o:linux:linux_kernel:5
OS details: Linux 5.4 - 5.14
Nmap scan report for 192.168.1.42
Host is up (0.018s latency).
Aggressive OS guesses: Linux 5.4 (96%), Linux 5.0 (92%)
No exact OS matches for host
Nmap scan report for 192.168.1.99
Host is up.
Too many fingerprints match this host to give specific OS details
Nmap done: 256 IP addresses (3 hosts up) scanned in 12.34 seconds
";

        let hosts = parse_nmap_output(output);
        assert_eq!(hosts.len(), 3);
        assert_eq!(hosts[0].os.as_deref(), Some("Linux 5.4 - 5.14"));
        assert_eq!(hosts[1].os.as_deref(), Some("Linux 5.4"));
        assert_eq!(hosts[2].os, None);
    }

    /// The local hostname is non-empty, single-line and trimmed.
    #[test]
    fn local_hostname_is_non_empty_single_line() {
        let name = local_hostname();
        assert!(!name.is_empty());
        assert!(!name.contains('\n'));
        assert_eq!(name, name.trim());
    }

    /// Empty or failed nmap output produces no hosts.
    #[test]
    fn parses_empty_or_failed_output() {
        assert!(parse_nmap_output("").is_empty());
        assert!(parse_nmap_output("Nmap done: 256 IP addresses (0 hosts up)").is_empty());
    }
}
