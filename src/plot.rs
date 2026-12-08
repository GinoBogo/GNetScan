//! GNetScan — geometry, zoom and scaling helpers for the radial latency plot.
//!
//! Author:  Gino Bogo
//! Date:    2026-12-08
//! Version: 0.1.0
//! License: MIT

use std::f64::consts::{FRAC_PI_2, TAU};

use crate::scan::Host;

pub const MIN_ZOOM: f64 = 0.5;
pub const MAX_ZOOM: f64 = 5.0;
const ZOOM_STEP: f64 = 1.1;

/// Slowest round-trip time in the set (0.0 when empty).
pub fn max_rtt(hosts: &[Host]) -> f64 {
    hosts.iter().map(|host| host.rtt_secs).fold(0.0, f64::max)
}

/// Fastest round-trip time in the set (`INFINITY` when empty).
pub fn min_rtt(hosts: &[Host]) -> f64 {
    hosts
        .iter()
        .map(|host| host.rtt_secs)
        .fold(f64::INFINITY, f64::min)
}

/// Apply one wheel notch of zoom. A negative delta (wheel up) magnifies.
pub fn zoom_by(current: f64, scroll_delta: f64) -> f64 {
    if scroll_delta == 0.0 {
        return current;
    }
    (current * ZOOM_STEP.powf(-scroll_delta)).clamp(MIN_ZOOM, MAX_ZOOM)
}

/// Linear mapping of latency to radius: faster hosts sit closer to the center.
pub fn radius_for(rtt_secs: f64, max_rtt_secs: f64, r_min: f64, r_max: f64) -> f64 {
    if max_rtt_secs <= f64::EPSILON {
        return r_min;
    }

    let t = (rtt_secs / max_rtt_secs).clamp(0.0, 1.0);
    r_min + t * (r_max - r_min)
}

/// Evenly spaced angles starting at the top of the canvas.
pub fn angle_for(index: usize, count: usize) -> f64 {
    if count == 0 {
        return 0.0;
    }
    -FRAC_PI_2 + TAU * index as f64 / count as f64
}

/// Index of the point closest to `cursor`, provided it lies within `max_distance`.
pub fn hit_test(points: &[(f64, f64)], cursor: (f64, f64), max_distance: f64) -> Option<usize> {
    points
        .iter()
        .enumerate()
        .map(|(index, (x, y))| {
            let distance = ((x - cursor.0).powi(2) + (y - cursor.1).powi(2)).sqrt();
            (index, distance)
        })
        .filter(|(_, distance)| *distance <= max_distance)
        .min_by(|a, b| a.1.total_cmp(&b.1))
        .map(|(index, _)| index)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// Test helper: a host at `127.0.0.1` with the given RTT.
    fn host(rtt_secs: f64) -> Host {
        Host {
            ip: Ipv4Addr::LOCALHOST,
            name: None,
            rtt_secs,
            os: None,
            os_guess: None,
            vendor: None,
            vendor_note: None,
        }
    }

    /// A slower host maps to a larger radius, reaching `r_max` at the slowest RTT.
    #[test]
    fn radius_grows_with_latency() {
        let r_min = 20.0;
        let r_max = 300.0;
        let max_rtt = 0.092;

        let fast = radius_for(0.018, max_rtt, r_min, r_max);
        let slow = radius_for(0.092, max_rtt, r_min, r_max);

        assert!(fast < slow);
        assert!((slow - r_max).abs() < 1e-9);
        // 0.018 / 0.092 ≈ 0.196 of the range above r_min.
        let expected = r_min + (0.018 / 0.092) * (r_max - r_min);
        assert!((fast - expected).abs() < 1e-9);
        assert!(slow / fast > 2.0);
    }

    /// Zero, negative or oversized RTTs clamp to the radius bounds; empty sets are safe.
    #[test]
    fn edge_cases_are_stable() {
        assert_eq!(radius_for(0.05, 0.0, 20.0, 300.0), 20.0);
        assert_eq!(radius_for(-1.0, 0.092, 20.0, 300.0), 20.0);
        assert_eq!(radius_for(1.0, 0.092, 20.0, 300.0), 300.0);
        assert_eq!(max_rtt(&[]), 0.0);
        assert_eq!(max_rtt(&[host(0.01), host(0.09), host(0.05)]), 0.09);
        assert!(min_rtt(&[]).is_infinite());
        assert_eq!(min_rtt(&[host(0.01), host(0.09), host(0.05)]), 0.01);
    }

    /// Angles start at the top and are evenly spaced; an empty set yields 0.0.
    #[test]
    fn angles_are_evenly_spaced_from_the_top() {
        assert!((angle_for(0, 4) + FRAC_PI_2).abs() < 1e-9);
        assert!(angle_for(1, 4).abs() < 1e-9);
        assert!((angle_for(2, 4) - FRAC_PI_2).abs() < 1e-9);
        assert!((angle_for(3, 4) - std::f64::consts::PI).abs() < 1e-9);
        assert_eq!(angle_for(0, 0), 0.0);
    }

    /// Wheel direction changes zoom the right way and stays within the clamp range.
    #[test]
    fn wheel_zoom_is_directional_and_clamped() {
        assert!(zoom_by(1.0, -1.0) > 1.0);
        assert!(zoom_by(1.0, 1.0) < 1.0);
        assert_eq!(zoom_by(1.0, 0.0), 1.0);
        assert_eq!(zoom_by(1.0, -100.0), MAX_ZOOM);
        assert_eq!(zoom_by(1.0, 100.0), MIN_ZOOM);
    }

    /// The closest point within the threshold wins.
    #[test]
    fn hit_test_picks_nearest_point() {
        let points = [(10.0, 10.0), (20.0, 20.0), (30.0, 30.0)];
        assert_eq!(hit_test(&points, (21.0, 19.0), 10.0), Some(1));
        assert_eq!(hit_test(&points, (9.0, 11.0), 10.0), Some(0));
    }

    /// Points beyond the threshold are ignored.
    #[test]
    fn hit_test_respects_threshold() {
        let points = [(10.0, 10.0)];
        assert_eq!(hit_test(&points, (100.0, 100.0), 10.0), None);
        assert_eq!(hit_test(&points, (0.0, 0.0), 20.0), Some(0));
    }

    /// An empty point list never matches.
    #[test]
    fn hit_test_empty_list() {
        assert_eq!(hit_test(&[], (0.0, 0.0), 10.0), None);
    }
}
