# GNetScan

GTK4 desktop tool that scans the local network with `nmap` and visualizes each
discovered host as a point whose distance from the center is proportional to its
round-trip time. A normal scan uses `nmap -sn`; an optional deep scan adds OS
detection.

## Screenshot

![GNetScan after a scan](docs/scan.png)

*Example output (sample data): the slowest host sits on the outer ring, faster
hosts move toward the center.*

## Features

- Automatically detects the primary IPv4 interface and its subnet (e.g. `192.168.1.0/24`).
- Scans on demand — nothing runs until you press **Scan**.
- Radial latency map: this machine at the center, hosts evenly spaced by angle,
  radius proportional to RTT (adaptive to the slowest host, so 18 ms sits far
  closer than 92 ms).
- Reference rings labelled in milliseconds.
- Excludes the scanning machine's own address from the host points.
- Status bar reports the network, host count, fastest and slowest latency
  (or "no latency reported" when nmap gives none).
- Name-only labels keep the plot readable; hover a dot for a tooltip with the
  hostname, IP, RTT and, after a deep scan, the detected OS, MAC vendor (or a
  shared-MAC / via-gateway attribution note) and TTL family fallback when nmap
  cannot fingerprint the host.
- **Deep Scan** checkbox: runs `nmap -O --osscan-guess` for OS detection with a
  faster profile (`-T4`, top 200 ports, 30 s host timeout), using `pkexec` to
  request privileges when not running as root.
- Mouse wheel zoom (0.5×–5×), left-drag pan, double-click to reset the view.
- Center labelled with the local hostname and IP.

## Requirements

- Rust ≥ 1.92 (`gtk4` 0.11 requires it)
- GTK 4 development files
  - Debian/Ubuntu: `libgtk-4-dev`
  - Fedora: `gtk4-devel`
  - Arch: `gtk4`
- `nmap` on `PATH`
- `pkexec` (polkit) for deep scans when not running as root

## Build and run

```sh
cargo build --release
./target/release/gnetscan
```

For development: `cargo run`.

## Usage

1. Press **Scan** — the app detects the subnet and runs `nmap -sn <cidr>`.
2. Each discovered host appears as a dot on its own ray; the label shows its
   hostname (or IP address when nmap found no name).
3. Hover a dot to see a tooltip with the name, IP, RTT and — after a deep scan —
   the detected OS. If nmap cannot identify the OS, a vendor name and a TTL-based
   family guess are shown instead.
4. Tick **Deep Scan** before scanning to add OS detection
   (`nmap -O --osscan-guess` with a faster, port-limited profile). Unprivileged
   runs show a polkit password prompt.
5. Mouse wheel over the plot zooms in/out.
6. Hold the left mouse button and drag to pan.
7. Double-click the plot to reset pan and zoom.
8. The status bar shows, for example:
   `192.168.1.0/24 · 5 hosts · fastest 0.5 ms · slowest 72.0 ms`

## How it works

- **Subnet detection** (`src/scan.rs`): enumerates interfaces with `if-addrs`,
  prefers the interface of the best default route (`/proc/net/route`, lowest
  metric among valid up routes), masks the address with the netmask and builds
  the CIDR.
- **Scanning**: spawns `nmap -sn <cidr>` on a worker thread and parses
  `Nmap scan report for …` plus `Host is up (Xs latency)` lines.
- **Deep scan**: a single `nmap -O --osscan-guess --osscan-limit
  --defeat-rst-ratelimit -T4 --max-retries 2 --host-timeout 30s --top-ports 200
  <cidr>` command. Host discovery still happens inside nmap; no separate
  pre-scan is used. When the process is not root, the command is launched
  through `pkexec` so polkit handles authentication. OS lines are parsed in
  priority order: `OS details`, then the first `Aggressive OS guesses` entry,
  then `Running`, then `Running (JUST GUESSING)`.
- **Fallback identification** (`src/identify.rs`): for hosts without an nmap OS,
  the MAC vendor is resolved from `/proc/net/arp` plus nmap's
  `nmap-mac-prefixes` (longest-prefix match, like nmap itself), and a one-shot
  ping supplies a TTL bucket
  (`Linux/Unix-like`, `Windows`, `Network device / embedded`). TTL probes run in
  parallel (16 workers, 1 s timeout) and are skipped for hosts nmap already
  identified, so the added wall time is about one second at most. When the ARP
  entry is shared by several hosts or points at the gateway, the raw vendor is
  not used; the tooltip reports the shared-MAC or via-gateway note instead.
- **Plot** (`src/plot.rs`): `r = r_min + (rtt / max_rtt) · (r_max − r_min)`;
  angles are spread evenly starting from the top. The main thread polls the
  result channel via `glib::timeout_add_local`, keeping the UI responsive.
- **Hover tooltips** (`src/main.rs`): an `EventControllerMotion` tracks the
  pointer; the nearest dot within 10 px is highlighted and a rounded tooltip is
  drawn next to the cursor.

## Notes and limitations

- Running unprivileged, nmap falls back to TCP-connect discovery, so hosts that
  answer neither port 80 nor 443 may be missed. Run with `sudo` for full
  ARP/ICMP-based discovery.
- Deep scans are much slower than ping scans (nmap probes ports and
  fingerprints the stack) and need authorization. Cancelling the polkit prompt
  aborts the scan with an error in the status bar.
- Only the top 200 ports are probed in deep mode. This is the main speed factor,
  but hosts with no open port in that set (or only filtered ports) show no OS.
- OS detection is best-effort: hosts with filtered ports may report
  "Too many fingerprints match this host" or no OS at all. In that case the
  tooltip shows a MAC vendor and/or a TTL-based family guess, both explicitly
  labelled as heuristics — they are not nmap OS results. If the ARP entry is
  shared by several hosts or points at the gateway/AP, the MAC is flagged as
  shared/via-gateway instead of being misattributed to the endpoint.
- APs and other embedded devices often filter every port except their management
  port; without an open+closed pair nmap can never fingerprint them. The vendor
  and TTL lines still identify such devices (e.g. D-Link, Linux/embedded).
- TTL guesses are unreliable across routers/NAT and with modified TCP/IP stacks,
  and hosts that block ICMP get no guess.
- Hosts for which nmap reports no latency are drawn on the outer ring,
  labelled "RTT: not reported", and excluded from the fastest/slowest figures.
- Interface/route/hostname detection reads Linux `/proc` files; other platforms
  get the "This PC" fallback label.
- The ring scale is relative to the slowest host in each scan.
- Zooming beyond the visible radius can move outer hosts off-canvas; zoom out or
  double-click to reset. Use the wheel and drag to explore.

## Project layout

| File              | Purpose                                                    |
| ----------------- | ---------------------------------------------------------- |
| `src/main.rs`     | GTK4 window, controls, rendering, interaction              |
| `src/scan.rs`     | Interface/subnet detection, nmap execution, parsing        |
| `src/plot.rs`     | Radius scaling, angles, zoom math                          |
| `src/identify.rs` | MAC vendor lookup and TTL fallback for unresolved hosts    |
| `src/route.rs`    | Kernel route parsing and best-default-route selection        |
| `scripts/`        | Python generator for the README screenshot                 |

## License

MIT — see [LICENSE](LICENSE).
