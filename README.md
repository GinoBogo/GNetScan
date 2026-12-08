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
- Status bar reports the network, host count, fastest and slowest latency.
- Name-only labels keep the plot readable; hover a dot for a tooltip with the
  hostname, IP, RTT and (with deep scan) the detected OS.
- **Deep Scan** checkbox: runs `nmap -O --osscan-guess` for OS detection, using
  `pkexec` to request privileges when not running as root.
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
   the detected OS.
4. Tick **Deep Scan** before scanning to add OS detection
   (`nmap -O --osscan-guess`). Unprivileged runs show a polkit password prompt.
5. Mouse wheel over the plot zooms in/out.
6. Hold the left mouse button and drag to pan.
7. Double-click the plot to reset pan and zoom.
8. The status bar shows, for example:
   `192.168.1.0/24 · 5 hosts · fastest 0.5 ms · slowest 72.0 ms`

## How it works

- **Subnet detection** (`src/scan.rs`): enumerates interfaces with `if-addrs`,
  prefers the default-route interface (`/proc/net/route`), masks the address
  with the netmask and builds the CIDR.
- **Scanning**: spawns `nmap -sn <cidr>` on a worker thread and parses
  `Nmap scan report for …` plus `Host is up (Xs latency)` lines.
- **Deep scan**: uses `nmap -O --osscan-guess` instead. When the process is not
  root, the command is launched through `pkexec` so polkit handles
  authentication. OS lines are parsed in priority order: `OS details`, then the
  first `Aggressive OS guesses` entry, then `Running`.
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
- Deep scans are much slower (nmap probes ports and fingerprints the stack) and
  need authorization. Cancelling the polkit prompt aborts the scan with an
  error in the status bar.
- OS detection is best-effort: hosts with filtered ports may report
  "Too many fingerprints match this host" or no OS at all, in which case the
  tooltip simply omits the OS line.
- Interface/route/hostname detection reads Linux `/proc` files; other platforms
  get the "This PC" fallback label.
- The ring scale is relative to the slowest host in each scan.
- Zooming beyond the visible radius can move outer hosts off-canvas; zoom out or
  double-click to reset. Use the wheel and drag to explore.

## Project layout

| File           | Purpose                                              |
| -------------- | ---------------------------------------------------- |
| `src/main.rs`  | GTK4 window, controls, rendering, interaction        |
| `src/scan.rs`  | Interface/subnet detection, nmap execution, parsing  |
| `src/plot.rs`  | Radius scaling, angles, zoom math                    |

## License

MIT — see [LICENSE](LICENSE).
