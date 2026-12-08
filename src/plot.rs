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

/// Slowest measured round-trip time in the set, if any host reported one.
pub fn max_rtt(hosts: &[Host]) -> Option<f64> {
    hosts
        .iter()
        .filter_map(|host| host.rtt_secs)
        .max_by(|a, b| a.total_cmp(b))
}

/// Fastest measured round-trip time in the set, if any host reported one.
pub fn min_rtt(hosts: &[Host]) -> Option<f64> {
    hosts
        .iter()
        .filter_map(|host| host.rtt_secs)
        .min_by(|a, b| a.total_cmp(b))
}

/// Apply one wheel notch of zoom. A negative delta (wheel up) magnifies.
pub fn zoom_by(current: f64, scroll_delta: f64) -> f64 {
    if scroll_delta == 0.0 {
        return current;
    }
    (current * ZOOM_STEP.powf(-scroll_delta)).clamp(MIN_ZOOM, MAX_ZOOM)
}

/// Linear mapping of latency to radius: faster hosts sit closer to the center.
/// Unmeasured hosts (no maximum measured RTT) map to the outermost ring.
pub fn radius_for(rtt_secs: f64, max_rtt_secs: Option<f64>, r_min: f64, r_max: f64) -> f64 {
    let Some(max_rtt_secs) = max_rtt_secs else {
        return r_max;
    };
    if max_rtt_secs <= f64::EPSILON {
        return r_min;
    }

    let t = (rtt_secs / max_rtt_secs).clamp(0.0, 1.0);
    r_min + t * (r_max - r_min)
}

/// Vertical position for a ring label at `radius` centered at `cy`, clamped
/// into the canvas. Returns `None` when the label box cannot fit safely (for
/// example when the canvas height is too small), so callers never perform an
/// inverted clamp.
pub fn ring_label_y(cy: f64, radius: f64, h: f64) -> Option<f64> {
    let lo: f64 = 12.0;
    let hi: f64 = h - 4.0;
    if lo.is_nan() || hi.is_nan() || lo > hi {
        return None;
    }
    Some((cy - radius + 4.0).clamp(lo, hi))
}

/// Clamp a tooltip axis position into the canvas, keeping the bounds ordered
/// even when the box is larger than the canvas (then clipping is unavoidable).
pub fn fit_axis(pos: f64, size: f64, canvas: f64, margin: f64) -> f64 {
    let max = (canvas - size - margin).max(margin);
    pos.clamp(margin, max)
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

    /// Test helper: a host with the given measured RTT (or no measurement).
    fn host(rtt_secs: Option<f64>) -> Host {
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

        let fast = radius_for(0.018, Some(max_rtt), r_min, r_max);
        let slow = radius_for(0.092, Some(max_rtt), r_min, r_max);

        assert!(fast < slow);
        assert!((slow - r_max).abs() < 1e-9);
        // 0.018 / 0.092 ≈ 0.196 of the range above r_min.
        let expected = r_min + (0.018 / 0.092) * (r_max - r_min);
        assert!((fast - expected).abs() < 1e-9);
        assert!(slow / fast > 2.0);
    }

    /// Zero, negative or oversized RTTs clamp to the radius bounds; unmeasured
    /// hosts map to the outermost ring; empty sets are safe.
    #[test]
    fn edge_cases_are_stable() {
        assert_eq!(radius_for(0.05, Some(0.0), 20.0, 300.0), 20.0);
        assert_eq!(radius_for(-1.0, Some(0.092), 20.0, 300.0), 20.0);
        assert_eq!(radius_for(1.0, Some(0.092), 20.0, 300.0), 300.0);
        // No measurement at all: the host sits on the outermost ring.
        assert_eq!(radius_for(0.0, None, 20.0, 300.0), 300.0);
        assert_eq!(max_rtt(&[]), None);
        assert_eq!(
            max_rtt(&[host(Some(0.01)), host(Some(0.09)), host(Some(0.05))]),
            Some(0.09)
        );
        assert_eq!(min_rtt(&[]), None);
        assert_eq!(
            min_rtt(&[host(Some(0.01)), host(Some(0.09)), host(Some(0.05))]),
            Some(0.01)
        );
    }

    /// Ring label positions stay inside the canvas or return `None` for tiny
    /// canvases instead of producing an inverted clamp.
    #[test]
    fn ring_label_y_is_safe_or_absent_for_small_canvases() {
        assert_eq!(ring_label_y(100.0, 10.0, 700.0), Some(94.0));
        // h - 4.0 < 12.0 must yield `None`, not an inverted clamp.
        assert_eq!(ring_label_y(100.0, 10.0, 0.0), None);
        assert_eq!(ring_label_y(100.0, 10.0, 15.0), None);
        assert_eq!(ring_label_y(100.0, 10.0, 15.99), None);
        // h - 4.0 == 12.0 is the smallest safe height; the label clamps to it.
        assert_eq!(ring_label_y(100.0, 10.0, 16.0), Some(12.0));
        assert_eq!(ring_label_y(100.0, 10.0, f64::NAN), None);
    }

    /// Tooltip axes are clamped into the canvas, even for boxes that do not fit.
    #[test]
    fn fit_axis_keeps_bounds_ordered() {
        // Position inside the canvas is unchanged.
        assert_eq!(fit_axis(20.0, 100.0, 700.0, 8.0), 20.0);
        // Position near the right/bottom edge is moved into range.
        assert_eq!(fit_axis(600.0, 100.0, 700.0, 8.0), 592.0);
        // Box larger than the canvas clips instead of panicking.
        assert_eq!(fit_axis(50.0, 800.0, 700.0, 8.0), 8.0);
        assert_eq!(fit_axis(50.0, 900.0, 700.0, 8.0), 8.0);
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
