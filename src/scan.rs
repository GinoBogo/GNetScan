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
    /// Round-trip time in seconds; `None` when nmap reported no latency.
    pub rtt_secs: Option<f64>,
    /// Operating system reported by deep scans (`-O`); `None` otherwise.
    /// May contain several comma-separated perfect matches as printed by nmap.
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

    let routes = std::fs::read_to_string(crate::route::ROUTE_TABLE)
        .map(|text| crate::route::parse_routes(&text))
        .unwrap_or_default();
    if let Some(default_route) = crate::route::best_default(&routes, None, false)
        && let Some(pos) = candidates
            .iter()
            .position(|(name, _, _)| *name == default_route.iface)
    {
        let preferred = candidates.remove(pos);
        candidates.insert(0, preferred);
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
                rtt_secs: None,
                os: None,
                os_guess: None,
                vendor: None,
                vendor_note: None,
            });
            os_rank = u8::MAX;
        } else if line.starts_with("Host is up") {
            if let Some(host) = current.as_mut()
                && let Some(rtt) = parse_latency(line)
            {
                host.rtt_secs = Some(rtt);
            }
        } else if let Some((rank, os)) = parse_os(line)
            && let Some(host) = current.as_mut()
            && rank < os_rank
        {
            host.os = Some(os);
            os_rank = rank;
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

    if rest.ends_with(')')
        && let Some(open) = rest.rfind(" (")
    {
        let name = &rest[..open];
        let ip_text = &rest[open + 2..rest.len() - 1];
        if let Ok(ip) = ip_text.parse() {
            return Some((Some(name.to_string()), ip));
        }
    }

    rest.parse().ok().map(|ip| (None, ip))
}

/// Parse the latency value from a `Host is up (... latency).` line.
fn parse_latency(line: &str) -> Option<f64> {
    let rest = &line[line.find('(')? + 1..];
    let value = rest.strip_suffix(" latency).")?.strip_suffix('s')?;
    let secs: f64 = value.trim().parse().ok()?;
    (secs.is_finite() && secs >= 0.0).then_some(secs)
}

/// Parse an OS line, returning a priority (lower wins) and the OS text.
///
/// `OS details` beats `Aggressive OS guesses`, which beats `Running`, which
/// beats `Running (JUST GUESSING)`.
fn parse_os(line: &str) -> Option<(u8, String)> {
    if let Some(rest) = line.strip_prefix("OS details: ") {
        let os = rest.trim();
        return (!os.is_empty()).then(|| (0, os.to_string()));
    }

    if let Some(rest) = line.strip_prefix("Aggressive OS guesses: ") {
        let guess = first_scored_match(rest).unwrap_or(rest).trim().to_string();
        return (!guess.is_empty()).then_some((1, guess));
    }

    if let Some(rest) = line.strip_prefix("Running (JUST GUESSING): ") {
        let os = first_scored_match(rest).unwrap_or(rest).trim().to_string();
        return (!os.is_empty()).then_some((3, os));
    }

    if let Some(rest) = line.strip_prefix("Running: ") {
        let os = rest.trim();
        return (!os.is_empty()).then(|| (2, os.to_string()));
    }

    None
}

/// Find the first byte equal to `needle` at or after `from`.
fn find_byte(bytes: &[u8], from: usize, needle: u8) -> Option<usize> {
    bytes[from..]
        .iter()
        .position(|&b| b == needle)
        .map(|p| from + p)
}

/// Extract the first complete OS match from a nmap guess line body, stripping
/// only a trailing ` (NN%)` confidence suffix. Commas inside the match name are
/// preserved because the boundary is located at the confidence suffix, not at
/// the first comma.
fn first_scored_match(rest: &str) -> Option<&str> {
    let rest = rest.trim();
    let bytes = rest.as_bytes();
    let mut from = 0usize;
    while from <= bytes.len() {
        let Some(open) = find_byte(bytes, from, b'(') else {
            break;
        };
        let Some(close) = find_byte(bytes, open + 1, b')') else {
            from = open + 1;
            continue;
        };
        let between = &rest[open + 1..close];
        let is_scored = between.ends_with('%')
            && !between.is_empty()
            && between[..between.len() - 1]
                .chars()
                .all(|c| c.is_ascii_digit());
        if is_scored {
            let after_ok = close + 1 >= bytes.len() || bytes[close + 1] == b',';
            if after_ok {
                return Some(rest[..open].trim());
            }
        }
        from = close + 1;
    }
    Some(rest)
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

    /// Parses named and bare report lines; missing latency stays `None`.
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
        assert_eq!(hosts[0].rtt_secs, Some(0.0032));
        assert_eq!(hosts[1].name, None);
        assert_eq!(hosts[1].ip, Ipv4Addr::new(192, 168, 1, 42));
        assert_eq!(hosts[1].rtt_secs, Some(0.018));
        assert_eq!(hosts[2].rtt_secs, None);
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

    /// The first aggressive guess keeps names that contain commas.
    #[test]
    fn parses_first_aggressive_guess_with_comma_in_name() {
        let (rank, os) = parse_os(
            "Aggressive OS guesses: 3Com 4210, or Huawei Quidway S3928P-EI or S5624F switch (VRP 3.10) (96%), Linux 5.0 (92%)",
        )
        .unwrap();
        assert_eq!(rank, 1);
        assert_eq!(
            os,
            "3Com 4210, or Huawei Quidway S3928P-EI or S5624F switch (VRP 3.10)"
        );
    }

    /// Plain aggressive guesses keep stripping the confidence suffix.
    #[test]
    fn parses_plain_aggressive_guess() {
        let (rank, os) =
            parse_os("Aggressive OS guesses: Linux 5.4 (96%), Linux 5.0 (92%)").unwrap();
        assert_eq!(rank, 1);
        assert_eq!(os, "Linux 5.4");
    }

    /// `Running (JUST GUESSING):` is recognised as an approximate OS source.
    #[test]
    fn parses_running_just_guessing() {
        let (rank, os) =
            parse_os("Running (JUST GUESSING): FreeBSD 5.X (87%), FreeBSD 6.X (86%)").unwrap();
        assert_eq!(rank, 3);
        assert_eq!(os, "FreeBSD 5.X");
    }

    /// Plain `Running:` still works with rank 2.
    #[test]
    fn parses_running() {
        let (rank, os) = parse_os("Running: Linux 5.X").unwrap();
        assert_eq!(rank, 2);
        assert_eq!(os, "Linux 5.X");
    }

    /// `OS details:` keeps the full comma-joined string (documented behaviour).
    #[test]
    fn parses_os_details_keeps_full_string() {
        let (rank, os) = parse_os("OS details: Linux 5.4 - 5.14, Linux 5.15").unwrap();
        assert_eq!(rank, 0);
        assert_eq!(os, "Linux 5.4 - 5.14, Linux 5.15");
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
