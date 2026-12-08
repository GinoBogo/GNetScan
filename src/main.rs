//! GNetScan — GTK4 application entry point and UI wiring.
//!
//! Author:  Gino Bogo
//! Date:    2026-12-08
//! Version: 0.1.0
//! License: MIT

mod identify;
mod plot;
mod route;
mod scan;

use std::cell::{Cell, RefCell};
use std::f64::consts::{FRAC_PI_2, PI, TAU};
use std::rc::Rc;
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use gtk::cairo;
use gtk::glib;
use gtk::prelude::*;
use gtk::{
    Application, ApplicationWindow, Box as GtkBox, Button, CheckButton, DrawingArea,
    EventControllerMotion, EventControllerScroll, EventControllerScrollFlags, GestureClick,
    GestureDrag, HeaderBar, Label, Orientation, Spinner,
};
use gtk4 as gtk;

use scan::{Host, Subnet};

const APP_ID: &str = "com.example.GNetScan";
const ACCENT: (f64, f64, f64) = (0.30, 0.62, 1.0);

struct Report {
    subnet: Subnet,
    hosts: Vec<Host>,
}

enum Update {
    Done(Result<Report, String>),
}

struct Model {
    report: RefCell<Option<Report>>,
    error: RefCell<Option<String>>,
    zoom: Cell<f64>,
    pan: Cell<(f64, f64)>,
    cursor: Cell<Option<(f64, f64)>>,
}

impl Default for Model {
    /// Initial model: no report, no error, unit zoom and no pan.
    fn default() -> Self {
        Self {
            report: RefCell::new(None),
            error: RefCell::new(None),
            zoom: Cell::new(1.0),
            pan: Cell::new((0.0, 0.0)),
            cursor: Cell::new(None),
        }
    }
}

struct State {
    model: Rc<Model>,
    area: DrawingArea,
    status: Label,
    spinner: Spinner,
    scan_button: Button,
    deep_scan: CheckButton,
    receiver: RefCell<Option<Receiver<Update>>>,
}

impl State {
    /// Toggle the spinner and disable the scan button while a scan runs.
    fn set_busy(&self, busy: bool) {
        self.spinner.set_visible(busy);
        if busy {
            self.spinner.start();
        } else {
            self.spinner.stop();
        }
        self.scan_button.set_sensitive(!busy);
        self.deep_scan.set_sensitive(!busy);
    }
}

/// Build the GTK application and start the main loop.
fn main() -> glib::ExitCode {
    let app = Application::builder().application_id(APP_ID).build();
    app.connect_activate(build_ui);
    app.run()
}

/// Construct the window, drawing area, controls and signal handlers.
fn build_ui(app: &Application) {
    let model = Rc::new(Model::default());

    let title = Label::new(Some("GNetScan"));
    title.add_css_class("title");

    let scan_button = Button::with_label("Scan");
    scan_button.add_css_class("suggested-action");
    scan_button.set_cursor_from_name(Some("pointer"));

    let spinner = Spinner::new();
    spinner.set_visible(false);
    spinner.set_margin_end(6);

    let deep_scan = CheckButton::with_label("Deep Scan");
    deep_scan.set_margin_end(6);
    deep_scan.set_tooltip_text(Some(
        "Also detect operating systems (slower, asks for privileges)",
    ));

    let header = HeaderBar::new();
    header.set_title_widget(Some(&title));
    header.pack_start(&spinner);
    header.pack_start(&deep_scan);
    header.pack_end(&scan_button);

    let area = DrawingArea::builder().hexpand(true).vexpand(true).build();
    {
        let model = model.clone();
        area.set_draw_func(move |area, cr, width, height| {
            draw(area, cr, width, height, &model);
        });
    }

    let motion = EventControllerMotion::new();
    {
        let model = model.clone();
        let area = area.clone();
        motion.connect_motion(move |_, x, y| {
            model.cursor.set(Some((x, y)));
            area.queue_draw();
        });
    }
    {
        let model = model.clone();
        let area = area.clone();
        motion.connect_leave(move |_| {
            model.cursor.set(None);
            area.queue_draw();
        });
    }
    area.add_controller(motion);

    let scroll = EventControllerScroll::new(EventControllerScrollFlags::VERTICAL);
    {
        let model = model.clone();
        let area = area.clone();
        scroll.connect_scroll(move |_, _dx, dy| {
            let current = model.zoom.get();
            let zoom = plot::zoom_by(current, dy);
            if (zoom - current).abs() > f64::EPSILON {
                model.zoom.set(zoom);
                area.queue_draw();
            }
            glib::Propagation::Stop
        });
    }
    area.add_controller(scroll);

    let drag = GestureDrag::new();
    let drag_origin = Rc::new(Cell::new((0.0_f64, 0.0_f64)));
    {
        let model = model.clone();
        let area = area.clone();
        let origin = drag_origin.clone();
        drag.connect_drag_begin(move |_, _, _| {
            origin.set(model.pan.get());
            area.set_cursor_from_name(Some("grabbing"));
        });
    }
    {
        let model = model.clone();
        let area = area.clone();
        let origin = drag_origin.clone();
        drag.connect_drag_update(move |_, dx, dy| {
            let (start_x, start_y) = origin.get();
            model.pan.set((start_x + dx, start_y + dy));
            area.queue_draw();
        });
    }
    {
        let area = area.clone();
        drag.connect_drag_end(move |_, _, _| {
            area.set_cursor_from_name(None::<&str>);
        });
    }
    area.add_controller(drag);

    let click = GestureClick::new();
    {
        let model = model.clone();
        let area = area.clone();
        click.connect_pressed(move |_, n_press, _, _| {
            if n_press == 2 {
                model.pan.set((0.0, 0.0));
                model.zoom.set(1.0);
                area.queue_draw();
            }
        });
    }
    area.add_controller(click);

    let status = Label::new(Some("Press Scan to scan the local network"));
    status.set_xalign(0.0);
    status.set_margin_start(12);
    status.set_margin_end(12);
    status.set_margin_top(6);
    status.set_margin_bottom(8);
    status.add_css_class("dim-label");

    let content = GtkBox::new(Orientation::Vertical, 0);
    content.append(&area);
    content.append(&status);

    let window = ApplicationWindow::builder()
        .application(app)
        .title("GNetScan")
        .default_width(900)
        .default_height(700)
        .build();
    window.set_titlebar(Some(&header));
    window.set_child(Some(&content));
    window.present();

    let state = Rc::new(State {
        model,
        area,
        status,
        spinner,
        scan_button,
        deep_scan,
        receiver: RefCell::new(None),
    });

    {
        let scan_button = state.scan_button.clone();
        let state = state.clone();
        scan_button.connect_clicked(move |_| start_scan(&state));
    }
}

/// Kick off a background scan and begin polling for its result.
fn start_scan(state: &Rc<State>) {
    if state.receiver.borrow().is_some() {
        return;
    }

    state.set_busy(true);
    let deep = state.deep_scan.is_active();
    state.status.set_text(if deep {
        "Requesting privileges and scanning…"
    } else {
        "Detecting local network…"
    });

    let (sender, receiver) = channel();
    *state.receiver.borrow_mut() = Some(receiver);

    std::thread::spawn(move || {
        let result = scan::detect_subnet().and_then(|subnet| {
            scan::run_scan(&subnet.cidr, deep).map(|output| {
                let mut hosts: Vec<Host> = scan::parse_nmap_output(&output)
                    .into_iter()
                    .filter(|host| host.ip != subnet.address)
                    .collect();
                if deep {
                    identify::enrich(&mut hosts, &subnet.interface);
                }
                Report { subnet, hosts }
            })
        });
        let _ = sender.send(Update::Done(result));
    });

    poll(state.clone());
}

/// Terminal outcome of a single poll iteration.
enum PollOutcome {
    /// No update yet; the worker may still send.
    Pending,
    /// A terminal scan result arrived.
    Finished(Result<Report, String>),
    /// The worker dropped without sending (disconnected channel).
    Lost,
}

/// Poll the worker channel once, classifying the outcome without touching UI state.
fn poll_receiver(receiver: &Receiver<Update>) -> PollOutcome {
    match receiver.try_recv() {
        Ok(Update::Done(result)) => PollOutcome::Finished(result),
        Err(std::sync::mpsc::TryRecvError::Empty) => PollOutcome::Pending,
        Err(std::sync::mpsc::TryRecvError::Disconnected) => PollOutcome::Lost,
    }
}

/// Poll the worker channel every 100 ms until the scan finishes.
fn poll(state: Rc<State>) {
    glib::timeout_add_local(Duration::from_millis(100), move || {
        let outcome = {
            let receiver = state.receiver.borrow();
            receiver
                .as_ref()
                .map(poll_receiver)
                .unwrap_or(PollOutcome::Pending)
        };

        if let PollOutcome::Pending = outcome {
            return glib::ControlFlow::Continue;
        }

        if let PollOutcome::Lost = outcome {
            *state.receiver.borrow_mut() = None;
            state.set_busy(false);
            state
                .status
                .set_text("Scan failed: the scan worker stopped unexpectedly");
            *state.model.error.borrow_mut() = Some("scan worker stopped unexpectedly".to_string());
            *state.model.report.borrow_mut() = None;
            state.area.queue_draw();
            return glib::ControlFlow::Break;
        }

        let PollOutcome::Finished(result) = outcome else {
            return glib::ControlFlow::Continue;
        };

        *state.receiver.borrow_mut() = None;
        state.set_busy(false);

        match result {
            Ok(report) => {
                let count = report.hosts.len();
                let status = if count == 0 {
                    format!("{} · no hosts found", report.subnet.cidr)
                } else {
                    let (fastest, slowest) =
                        (plot::min_rtt(&report.hosts), plot::max_rtt(&report.hosts));
                    if let (Some(fastest), Some(slowest)) = (fastest, slowest) {
                        format!(
                            "{} · {} host{} · fastest {:.1} ms · slowest {:.1} ms",
                            report.subnet.cidr,
                            count,
                            if count == 1 { "" } else { "s" },
                            fastest * 1000.0,
                            slowest * 1000.0
                        )
                    } else {
                        format!(
                            "{} · {} host{} · no latency reported",
                            report.subnet.cidr,
                            count,
                            if count == 1 { "" } else { "s" }
                        )
                    }
                };
                state.status.set_text(&status);
                *state.model.error.borrow_mut() = None;
                *state.model.report.borrow_mut() = Some(report);
            }
            Err(error) => {
                state.status.set_text(&format!("Scan failed: {error}"));
                *state.model.error.borrow_mut() = Some(error);
                *state.model.report.borrow_mut() = None;
            }
        }

        state.area.queue_draw();
        glib::ControlFlow::Break
    });
}

/// Build the hover tooltip lines for a host: name, IP, RTT, OS, OS guess and
/// the vendor (or attribution note when the MAC is shared / via gateway).
fn tooltip_lines(host: &Host) -> Vec<String> {
    let name = match &host.name {
        Some(name) if !name.is_empty() => name.clone(),
        _ => "(unnamed host)".to_string(),
    };
    let mut lines = vec![
        name,
        format!("IP:  {}", host.ip),
        match &host.rtt_secs {
            Some(rtt) => format!("RTT: {:.1} ms", rtt * 1000.0),
            None => "RTT: not reported".to_string(),
        },
    ];
    if let Some(os) = &host.os {
        lines.push(format!("OS:  {os}"));
    }
    if let Some(guess) = &host.os_guess {
        lines.push(format!("OS guess: {guess}"));
    }
    if let Some(vendor) = &host.vendor {
        lines.push(format!("Vendor: {vendor}"));
    }
    if let Some(vendor_note) = &host.vendor_note {
        let note = vendor_note.trim();
        if !note.is_empty() {
            lines.push(format!("Vendor note: {note}"));
        }
    }
    lines
}

/// Render the radial latency map, labels and footer for the current model.
fn draw(area: &DrawingArea, cr: &cairo::Context, width: i32, height: i32, model: &Model) {
    if width <= 0 || height <= 0 {
        return;
    }

    let foreground = area.style_context().color();
    let fr = foreground.red() as f64;
    let fg = foreground.green() as f64;
    let fb = foreground.blue() as f64;
    let text_color = (fr, fg, fb, 0.9);
    let w = width as f64;
    let h = height as f64;
    let (pan_x, pan_y) = model.pan.get();
    let cx = w / 2.0 + pan_x;
    let cy = h / 2.0 + pan_y;
    let margin = 72.0;
    let zoom = model.zoom.get();
    let r_max = ((w.min(h) / 2.0) - margin).max(48.0) * zoom;
    let r_min = 22.0 * zoom;

    cr.select_font_face("Sans", cairo::FontSlant::Normal, cairo::FontWeight::Normal);

    let report = model.report.borrow();
    let Some(report) = report.as_ref() else {
        let message = match model.error.borrow().as_ref() {
            Some(error) => format!("Scan failed\n{error}"),
            None => "No scan data yet\nPress Scan to start".to_string(),
        };
        draw_centered_text(cr, &message, (cx, cy), text_color, 14.0, &Canvas { w, h });
        return;
    };

    let max_rtt = plot::max_rtt(&report.hosts);

    // Reference rings with millisecond labels.
    if let Some(max_rtt) = max_rtt {
        for step in 1..=4 {
            let fraction = step as f64 / 4.0;
            let radius = plot::radius_for(max_rtt * fraction, Some(max_rtt), r_min, r_max);
            cr.set_source_rgba(fr, fg, fb, 0.16);
            cr.set_line_width(1.0);
            cr.new_path();
            cr.arc(cx, cy, radius, 0.0, TAU);
            let _ = cr.stroke();

            cr.set_source_rgba(fr, fg, fb, 0.45);
            cr.set_font_size(10.0);
            if let Some(label_y) = plot::ring_label_y(cy, radius, h) {
                cr.move_to(cx + 6.0, label_y);
                let _ = cr.show_text(&format!("{:.0} ms", max_rtt * 1000.0 * fraction));
            }
        }
    }

    // Visible dots and the one under the pointer, if any.
    let count = report.hosts.len();
    let dots: Vec<(usize, f64, f64)> = report
        .hosts
        .iter()
        .enumerate()
        .filter_map(|(index, host)| {
            let angle = plot::angle_for(index, count);
            let radius = match host.rtt_secs {
                Some(rtt) => plot::radius_for(rtt, max_rtt, r_min, r_max),
                None => r_max,
            };
            let x = cx + radius * angle.cos();
            let y = cy + radius * angle.sin();
            ((0.0..=w).contains(&x) && (0.0..=h).contains(&y)).then_some((index, x, y))
        })
        .collect();
    let points: Vec<(f64, f64)> = dots.iter().map(|&(_, x, y)| (x, y)).collect();
    let hovered = model
        .cursor
        .get()
        .and_then(|cursor| plot::hit_test(&points, cursor, 10.0).map(|slot| dots[slot].0));

    // Rays and host dots.
    for (index, host) in report.hosts.iter().enumerate() {
        let angle = plot::angle_for(index, count);
        let radius = match host.rtt_secs {
            Some(rtt) => plot::radius_for(rtt, max_rtt, r_min, r_max),
            None => r_max,
        };
        let x = cx + radius * angle.cos();
        let y = cy + radius * angle.sin();

        cr.set_source_rgba(ACCENT.0, ACCENT.1, ACCENT.2, 0.45);
        cr.set_line_width(1.5);
        cr.move_to(cx, cy);
        cr.line_to(x, y);
        let _ = cr.stroke();

        if !(0.0..=w).contains(&x) || !(0.0..=h).contains(&y) {
            continue;
        }

        cr.set_source_rgba(ACCENT.0, ACCENT.1, ACCENT.2, 0.95);
        cr.new_path();
        cr.arc(x, y, 5.0, 0.0, TAU);
        let _ = cr.fill();

        if hovered == Some(index) {
            cr.set_source_rgba(ACCENT.0, ACCENT.1, ACCENT.2, 0.35);
            cr.set_line_width(2.0);
            cr.new_path();
            cr.arc(x, y, 9.0, 0.0, TAU);
            let _ = cr.stroke();
        }

        let ip = host.ip.to_string();
        let label = match &host.name {
            Some(name) if !name.is_empty() && name != &ip => name.as_str(),
            _ => ip.as_str(),
        };
        let label_radius = radius + 26.0;
        let label_x = cx + label_radius * angle.cos();
        let label_y = cy + label_radius * angle.sin();
        draw_centered_text(
            cr,
            label,
            (label_x, label_y),
            text_color,
            11.0,
            &Canvas { w, h },
        );
    }

    // Center = this machine.
    cr.set_source_rgba(0.20, 0.75, 0.45, 1.0);
    cr.new_path();
    cr.arc(cx, cy, 7.0, 0.0, TAU);
    let _ = cr.fill();

    let center_label = format!("{}\n{}", report.subnet.hostname, report.subnet.address);
    draw_centered_text(
        cr,
        &center_label,
        (cx, cy + 34.0),
        (fr, fg, fb, 0.75),
        11.0,
        &Canvas { w, h },
    );

    if report.hosts.is_empty() {
        draw_centered_text(
            cr,
            "No hosts responded",
            (cx, cy + 80.0),
            (fr, fg, fb, 0.6),
            13.0,
            &Canvas { w, h },
        );
    }

    // Legend.
    cr.set_source_rgba(fr, fg, fb, 0.6);
    cr.set_font_size(10.0);
    cr.move_to(12.0, h - 12.0);
    let _ = cr.show_text(&format!("Interface: {}", report.subnet.interface));

    // Hover tooltip, drawn last so it sits on top of everything else.
    if let Some(index) = hovered {
        let host = &report.hosts[index];
        let lines = tooltip_lines(host);
        let dark_theme = (fr + fg + fb) / 3.0 > 0.5;
        let (background, foreground) = if dark_theme {
            ((0.09, 0.09, 0.11, 0.96), (0.96, 0.96, 0.96, 1.0))
        } else {
            ((0.99, 0.99, 0.99, 0.97), (0.10, 0.10, 0.10, 1.0))
        };
        let (cursor_x, cursor_y) = model.cursor.get().unwrap_or((cx, cy));
        draw_tooltip(
            cr,
            &lines,
            (cursor_x, cursor_y),
            &TooltipStyle {
                background,
                color: foreground,
                size: 11.0,
            },
            &Canvas { w, h },
        );
    }
}

/// RGBA color used by the drawing helpers.
type Rgba = (f64, f64, f64, f64);

/// Canvas dimensions for the drawing helpers.
struct Canvas {
    w: f64,
    h: f64,
}

/// Tooltip styling: background, foreground and font size.
struct TooltipStyle {
    background: Rgba,
    color: Rgba,
    size: f64,
}

/// Draw a rounded tooltip box with `lines` near `(x, y)`, clamped to the canvas.
fn draw_tooltip(
    cr: &cairo::Context,
    lines: &[String],
    at: (f64, f64),
    style: &TooltipStyle,
    canvas: &Canvas,
) {
    if lines.is_empty() {
        return;
    }

    let x = at.0;
    let y = at.1;
    let background = style.background;
    let color = style.color;
    let size = style.size;
    let canvas_w = canvas.w;
    let canvas_h = canvas.h;
    cr.set_font_size(size);
    let widths: Vec<f64> = lines
        .iter()
        .map(|line| {
            cr.text_extents(line)
                .map(|extents| extents.width())
                .unwrap_or(0.0)
        })
        .collect();
    let max_width = widths.iter().copied().fold(0.0, f64::max);

    let pad_x = 10.0;
    let pad_y = 8.0;
    let line_height = size * 1.35;
    let box_w = max_width + pad_x * 2.0;
    let box_h = line_height * lines.len() as f64 + pad_y * 2.0;

    let mut box_x = x + 16.0;
    let mut box_y = y + 16.0;
    if box_x + box_w > canvas_w - 8.0 {
        box_x = (x - box_w - 16.0).max(8.0);
    }
    if box_y + box_h > canvas_h - 8.0 {
        box_y = (y - box_h - 16.0).max(8.0);
    }
    let box_x = plot::fit_axis(box_x, box_w, canvas_w, 8.0);
    let box_y = plot::fit_axis(box_y, box_h, canvas_h, 8.0);

    rounded_rect(cr, box_x, box_y, box_w, box_h, 6.0);
    cr.set_source_rgba(background.0, background.1, background.2, background.3);
    let _ = cr.fill_preserve();
    cr.set_source_rgba(color.0, color.1, color.2, 0.25);
    cr.set_line_width(1.0);
    let _ = cr.stroke();

    cr.set_source_rgba(color.0, color.1, color.2, color.3);
    for (index, line) in lines.iter().enumerate() {
        let baseline = box_y + pad_y + size + line_height * index as f64;
        cr.move_to(box_x + pad_x, baseline);
        let _ = cr.show_text(line);
    }
}

/// Build a rounded-rectangle path for a tooltip box.
fn rounded_rect(cr: &cairo::Context, x: f64, y: f64, w: f64, h: f64, radius: f64) {
    let r = radius.min(w / 2.0).min(h / 2.0);
    cr.new_sub_path();
    cr.arc(x + w - r, y + r, r, -FRAC_PI_2, 0.0);
    cr.arc(x + w - r, y + h - r, r, 0.0, FRAC_PI_2);
    cr.arc(x + r, y + h - r, r, FRAC_PI_2, PI);
    cr.arc(x + r, y + r, r, PI, PI + FRAC_PI_2);
    cr.close_path();
}

/// Draw multi-line text centered at `(x, y)` with the given color and size.
fn draw_centered_text(
    cr: &cairo::Context,
    text: &str,
    at: (f64, f64),
    color: Rgba,
    size: f64,
    canvas: &Canvas,
) {
    let lines: Vec<&str> = text.lines().collect();
    let x = at.0;
    let y = at.1;
    let canvas_w = canvas.w;
    let canvas_h = canvas.h;
    if lines.is_empty() {
        return;
    }

    let line_height = size * 1.3;
    let total_height = line_height * lines.len() as f64;
    let widths: Vec<f64> = lines
        .iter()
        .map(|line| {
            cr.text_extents(line)
                .map(|extents| extents.width())
                .unwrap_or(0.0)
        })
        .collect();
    let max_width = widths.iter().copied().fold(0.0, f64::max);

    let half_w = max_width / 2.0;
    let min_x = half_w + 6.0;
    let max_x = (canvas_w - half_w - 6.0).max(min_x);
    let x = x.clamp(min_x, max_x);

    let half_h = total_height / 2.0;
    let min_y = half_h + 6.0;
    let max_y = (canvas_h - half_h - 6.0).max(min_y);
    let y = y.clamp(min_y, max_y);

    cr.set_source_rgba(color.0, color.1, color.2, color.3);
    cr.set_font_size(size);
    for (index, line) in lines.iter().enumerate() {
        let baseline = y - half_h + line_height * (index as f64 + 0.8);
        cr.move_to(x - widths[index] / 2.0, baseline);
        let _ = cr.show_text(line);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A worker that drops its sender without sending classifies as `Lost`.
    #[test]
    fn poll_receiver_classifies_disconnected_worker_as_lost() {
        let (sender, receiver) = channel();
        drop(sender);
        assert!(matches!(poll_receiver(&receiver), PollOutcome::Lost));
    }

    /// A live sender with no message yet classifies as `Pending`.
    #[test]
    fn poll_receiver_waits_while_sender_is_alive() {
        let (sender, receiver) = channel();
        assert!(matches!(poll_receiver(&receiver), PollOutcome::Pending));
        sender
            .send(Update::Done(Err(
                "scan worker stopped unexpectedly".to_string()
            )))
            .unwrap();
        assert!(matches!(poll_receiver(&receiver), PollOutcome::Finished(_)));
    }

    /// A delivered terminal error classifies as `Finished`.
    #[test]
    fn poll_receiver_classifies_delivered_done_error() {
        let (sender, receiver) = channel();
        sender
            .send(Update::Done(Err("nmap exited with error".to_string())))
            .unwrap();
        assert!(matches!(poll_receiver(&receiver), PollOutcome::Finished(_)));
    }

    /// Tooltip lines include the vendor note for shared / via-gateway MACs.
    #[test]
    fn tooltip_lines_includes_vendor_note() {
        use std::net::Ipv4Addr;

        let shared = Host {
            ip: Ipv4Addr::new(192, 168, 1, 50),
            name: Some("extender".to_string()),
            rtt_secs: Some(0.002),
            os: None,
            os_guess: None,
            vendor: None,
            vendor_note: Some("shared MAC (AP/extender): AA:BB:CC:DD:EE:FF".to_string()),
        };
        let lines = tooltip_lines(&shared);
        assert!(lines.iter().any(|l| l.contains("shared MAC")));
        assert!(!lines.iter().any(|l| l.starts_with("Vendor:")));

        let via = Host {
            ip: Ipv4Addr::new(192, 168, 1, 20),
            name: None,
            rtt_secs: None,
            os: None,
            os_guess: None,
            vendor: None,
            vendor_note: Some("via gateway/AP: 28:3B:82:32:E7:E5".to_string()),
        };
        let lines = tooltip_lines(&via);
        assert!(lines.iter().any(|l| l.contains("via gateway")));
        assert!(!lines.iter().any(|l| l.starts_with("Vendor:")));

        let normal = Host {
            ip: Ipv4Addr::new(192, 168, 1, 60),
            name: Some("router".to_string()),
            rtt_secs: Some(0.005),
            os: Some("Linux 5.4".to_string()),
            os_guess: None,
            vendor: Some("D-Link Corporation".to_string()),
            vendor_note: None,
        };
        let lines = tooltip_lines(&normal);
        assert!(lines.iter().any(|l| l.starts_with("Vendor: D-Link")));
        assert!(!lines.iter().any(|l| l.starts_with("Vendor note:")));
    }
}
