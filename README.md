# GNetScan

GTK4 desktop tool that scans the local network with `nmap -sn` and visualizes each
discovered host as a point whose distance from the center is proportional to its
round-trip time.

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
- Mouse wheel zoom (0.5×–5×), left-drag pan, double-click to reset the view.
- Center labelled with the local hostname and IP.

## Requirements

- Rust ≥ 1.92 (`gtk4` 0.11 requires it)
- GTK 4 development files
  - Debian/Ubuntu: `libgtk-4-dev`
  - Fedora: `gtk4-devel`
  - Arch: `gtk4`
- `nmap` on `PATH`

## Build and run

```sh
cargo build --release
./target/release/gnetscan
```

For development: `cargo run`.

## Usage

1. Press **Scan** — the app detects the subnet and runs `nmap -sn <cidr>`.
2. Each discovered host appears as a dot on its own ray; the label shows
   name/IP and latency.
3. Mouse wheel over the plot zooms in/out.
4. Hold the left mouse button and drag to pan.
5. Double-click the plot to reset pan and zoom.
6. The status bar shows, for example:
   `192.168.1.0/24 · 5 hosts · fastest 0.5 ms · slowest 72.0 ms`

## How it works

- **Subnet detection** (`src/scan.rs`): enumerates interfaces with `if-addrs`,
  prefers the default-route interface (`/proc/net/route`), masks the address
  with the netmask and builds the CIDR.
- **Scanning**: spawns `nmap -sn <cidr>` on a worker thread and parses
  `Nmap scan report for …` plus `Host is up (Xs latency)` lines.
- **Plot** (`src/plot.rs`): `r = r_min + (rtt / max_rtt) · (r_max − r_min)`;
  angles are spread evenly starting from the top. The main thread polls the
  result channel via `glib::timeout_add_local`, keeping the UI responsive.

## Notes and limitations

- Running unprivileged, nmap falls back to TCP-connect discovery, so hosts that
  answer neither port 80 nor 443 may be missed. Run with `sudo` for full
  ARP/ICMP-based discovery.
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
