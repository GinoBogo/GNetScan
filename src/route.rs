//! Kernel route table parsing and best-default-route selection.
//!
//! Reads rows shaped like `/proc/net/route` and picks the best valid default
//! route (lowest metric, deterministic tie-break) for a given interface.

/// One row of a kernel routing table such as `/proc/net/route`.
#[derive(Debug, Clone, PartialEq)]
pub struct Route {
    pub iface: String,
    pub destination: u32,
    pub gateway: u32,
    pub flags: u16,
    pub metric: u32,
    pub mask: u32,
}

/// `RTF_UP`: the route is up.
pub const RTF_UP: u16 = 0x1;
/// `RTF_GATEWAY`: the route goes through a gateway.
pub const RTF_GATEWAY: u16 = 0x2;
/// `RTF_REJECT`: the route should not be used.
pub const RTF_REJECT: u16 = 0x200;

/// Path of the Linux kernel routing table used by the app.
pub const ROUTE_TABLE: &str = "/proc/net/route";

/// Parse the rows of a kernel route table (e.g. the contents of `/proc/net/route`).
///
/// Header rows and malformed rows are skipped; a single bad row never aborts
/// the parse.
pub fn parse_routes(text: &str) -> Vec<Route> {
    text.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 8 || fields[0] == "Iface" {
                return None;
            }
            let destination = u32::from_str_radix(fields[1], 16).ok()?;
            let gateway = u32::from_str_radix(fields[2], 16).ok()?;
            let flags = u16::from_str_radix(fields[3], 16).ok()?;
            let metric = fields[6].parse::<u32>().ok()?;
            let mask = u32::from_str_radix(fields[7], 16).ok()?;
            Some(Route {
                iface: fields[0].to_string(),
                destination,
                gateway,
                flags,
                metric,
                mask,
            })
        })
        .collect()
}

/// Select the best valid default route.
///
/// A valid candidate has destination `0`, the up flag set, no reject flag, and
/// (when `need_gateway` is set) a gateway flag plus a non-zero gateway. When
/// `iface` is given the route must belong to that interface. The lowest metric
/// wins; equal metrics keep the first matching row (file order), which is
/// deterministic.
pub fn best_default<'a>(
    routes: &'a [Route],
    iface: Option<&str>,
    need_gateway: bool,
) -> Option<&'a Route> {
    let mut best: Option<&Route> = None;
    for route in routes {
        if route.destination != 0 || route.mask != 0 {
            continue;
        }
        if route.flags & RTF_UP == 0 {
            continue;
        }
        if route.flags & RTF_REJECT != 0 {
            continue;
        }
        if need_gateway && (route.flags & RTF_GATEWAY == 0 || route.gateway == 0) {
            continue;
        }
        if let Some(iface) = iface
            && route.iface != iface
        {
            continue;
        }
        let replace = best
            .map(|current| route.metric < current.metric)
            .unwrap_or(true);
        if replace {
            best = Some(route);
        }
    }
    best
}

/// Convert a parsed gateway value (network byte order) to an IPv4 address.
pub fn gateway_to_ipv4(route: &Route) -> Option<std::net::Ipv4Addr> {
    if route.gateway == 0 {
        return None;
    }
    let bytes: [u8; 4] = route.gateway.to_be_bytes();
    Some(std::net::Ipv4Addr::from_octets(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn route(
        iface: &str,
        destination: u32,
        gateway: u32,
        flags: u16,
        metric: u32,
        mask: u32,
    ) -> Route {
        Route {
            iface: iface.to_string(),
            destination,
            gateway,
            flags,
            metric,
            mask,
        }
    }

    /// Header rows and short rows are skipped; real-shaped rows parse.
    #[test]
    fn parses_route_rows() {
        let text = "\
Iface   Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
eth0         00000000 0101A8C0 0003 0 0 100 00000000 0 0 0
lo         00000000 00000000 0001 0 0 0 00000000 0 0 0
";
        let routes = parse_routes(text);
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].iface, "eth0");
        assert_eq!(routes[0].destination, 0);
        assert_eq!(routes[0].gateway, 0x0101A8C0);
        assert_eq!(routes[0].flags, 3);
        assert_eq!(routes[0].metric, 100);
        assert_eq!(routes[0].mask, 0);
        assert_eq!(routes[1].iface, "lo");
    }

    /// The best default route has the lowest metric, independent of row order.
    #[test]
    fn best_default_picks_lowest_metric() {
        let routes = vec![
            route("enp3s0f0", 0, 0x0101A8C0, 3, 100, 0),
            route("wlp4s0", 0, 0x0101A8C0, 3, 600, 0),
        ];
        let best = best_default(&routes, None, true).unwrap();
        assert_eq!(best.iface, "enp3s0f0");
    }

    /// Rejected, blackholed or gateway-less rows are skipped; the next valid
    /// default wins instead of shadowing later routes.
    #[test]
    fn best_default_skips_invalid_routes() {
        let routes = vec![
            route("eth0", 0, 0, 0x200, 5, 0), // rejected
            route("eth0", 0, 0, 3, 7, 0),     // valid, on-link default
        ];
        assert!(best_default(&routes, Some("eth0"), true).is_none());
        let routes = vec![
            route("eth0", 0, 0x0101A8C0, 0x200, 5, 0), // rejected with gateway
            route("eth0", 0, 0x0101A8C0, 3, 7, 0),     // valid via gateway
        ];
        let best = best_default(&routes, Some("eth0"), true).unwrap();
        assert_eq!(best.metric, 7);
    }

    /// Default routes scoped to another interface are not selected.
    #[test]
    fn best_default_respects_interface_scope() {
        let routes = vec![
            route("eth0", 0, 0x0101A8C0, 3, 100, 0),
            route("wlp4s0", 0, 0x0101A8C0, 3, 600, 0),
            route("enp3s0f0", 0, 0x0101A8C0, 3, 300, 0),
        ];
        assert_eq!(
            best_default(&routes, Some("wlp4s0"), true).unwrap().iface,
            "wlp4s0"
        );
        assert_eq!(
            best_default(&routes, Some("enp3s0f0"), true).unwrap().iface,
            "enp3s0f0"
        );
    }

    /// No valid default route yields `None`, never an unrelated interface.
    #[test]
    fn best_default_none_when_no_valid_route() {
        let routes = vec![route("eth0", 0, 0, 0, 5, 0)]; // down, no gateway
        assert!(best_default(&routes, Some("eth0"), true).is_none());
        assert!(best_default(&[], None, false).is_none());
    }

    /// Gateway values convert from the parsed kernel value to an IPv4 address.
    #[test]
    fn gateway_to_ipv4_converts_parsed_gateway() {
        let default = route("eth0", 0, 0xC0A80101, 3, 100, 0);
        assert_eq!(
            gateway_to_ipv4(&default),
            Some(Ipv4Addr::new(192, 168, 1, 1))
        );
        assert_eq!(gateway_to_ipv4(&route("eth0", 0, 0, 3, 100, 0)), None);
    }
}
