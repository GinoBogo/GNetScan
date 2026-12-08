//! GNetScan — GTK4 application entry point and UI wiring.
//!
//! Author:  Gino Bogo
//! Date:    2026-12-08
//! Version: 0.1.0
//! License: MIT

mod plot;
mod scan;

use std::cell::{Cell, RefCell};
use std::f64::consts::TAU;
use std::rc::Rc;
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use gtk::cairo;
use gtk::glib;
use gtk::prelude::*;
use gtk::{
    Application, ApplicationWindow, Box as GtkBox, Button, DrawingArea, EventControllerScroll,
    EventControllerScrollFlags, GestureClick, GestureDrag, HeaderBar, Label, Orientation, Spinner,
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
}

impl Default for Model {
    /// Initial model: no report, no error, unit zoom and no pan.
    fn default() -> Self {
        Self {
            report: RefCell::new(None),
            error: RefCell::new(None),
            zoom: Cell::new(1.0),
            pan: Cell::new((0.0, 0.0)),
        }
    }
}

struct State {
    model: Rc<Model>,
    area: DrawingArea,
    status: Label,
    spinner: Spinner,
    scan_button: Button,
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

    let header = HeaderBar::new();
    header.set_title_widget(Some(&title));
    header.pack_start(&spinner);
    header.pack_end(&scan_button);

    let area = DrawingArea::builder().hexpand(true).vexpand(true).build();
    {
        let model = model.clone();
        area.set_draw_func(move |area, cr, width, height| {
            draw(area, cr, width, height, &model);
        });
    }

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
    state.status.set_text("Detecting local network…");

    let (sender, receiver) = channel();
    *state.receiver.borrow_mut() = Some(receiver);

    std::thread::spawn(move || {
        let result = scan::detect_subnet().and_then(|subnet| {
            scan::run_scan(&subnet.cidr).map(|output| {
                let hosts = scan::parse_nmap_output(&output)
                    .into_iter()
                    .filter(|host| host.ip != subnet.address)
                    .collect();
                Report { subnet, hosts }
            })
        });
        let _ = sender.send(Update::Done(result));
    });

    poll(state.clone());
}

/// Poll the worker channel every 100 ms until the scan finishes.
fn poll(state: Rc<State>) {
    glib::timeout_add_local(Duration::from_millis(100), move || {
        let update = {
            let receiver = state.receiver.borrow();
            receiver
                .as_ref()
                .and_then(|receiver| receiver.try_recv().ok())
        };

        let Some(Update::Done(result)) = update else {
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
                    format!(
                        "{} · {} host{} · fastest {:.1} ms · slowest {:.1} ms",
                        report.subnet.cidr,
                        count,
                        if count == 1 { "" } else { "s" },
                        plot::min_rtt(&report.hosts) * 1000.0,
                        plot::max_rtt(&report.hosts) * 1000.0
                    )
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

/// Render the radial latency map, labels and footer for the current model.
fn draw(area: &DrawingArea, cr: &cairo::Context, width: i32, height: i32, model: &Model) {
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

    let _ = cr.select_font_face("Sans", cairo::FontSlant::Normal, cairo::FontWeight::Normal);

    let report = model.report.borrow();
    let Some(report) = report.as_ref() else {
        let message = match model.error.borrow().as_ref() {
            Some(error) => format!("Scan failed\n{error}"),
            None => "No scan data yet\nPress Scan to start".to_string(),
        };
        draw_centered_text(cr, &message, cx, cy, text_color, 14.0, w, h);
        return;
    };

    let max_rtt = plot::max_rtt(&report.hosts);
    let max_ms = max_rtt * 1000.0;

    // Reference rings with millisecond labels.
    if !report.hosts.is_empty() {
        for step in 1..=4 {
            let fraction = step as f64 / 4.0;
            let radius = plot::radius_for(max_rtt * fraction, max_rtt, r_min, r_max);
            cr.set_source_rgba(fr, fg, fb, 0.16);
            cr.set_line_width(1.0);
            cr.new_path();
            cr.arc(cx, cy, radius, 0.0, TAU);
            let _ = cr.stroke();

            cr.set_source_rgba(fr, fg, fb, 0.45);
            cr.set_font_size(10.0);
            let label_y = (cy - radius + 4.0).clamp(12.0, h - 4.0);
            cr.move_to(cx + 6.0, label_y);
            let _ = cr.show_text(&format!("{:.0} ms", max_ms * fraction));
        }
    }

    // Rays and host dots.
    let count = report.hosts.len();
    for (index, host) in report.hosts.iter().enumerate() {
        let angle = plot::angle_for(index, count);
        let radius = plot::radius_for(host.rtt_secs, max_rtt, r_min, r_max);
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

        let label = match &host.name {
            Some(name) if name != &host.ip.to_string() => {
                format!("{name}\n{}\n{:.1} ms", host.ip, host.rtt_secs * 1000.0)
            }
            _ => format!("{}\n{:.1} ms", host.ip, host.rtt_secs * 1000.0),
        };
        let label_radius = radius + 26.0;
        let label_x = cx + label_radius * angle.cos();
        let label_y = cy + label_radius * angle.sin();
        draw_centered_text(cr, &label, label_x, label_y, text_color, 11.0, w, h);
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
        cx,
        cy + 34.0,
        (fr, fg, fb, 0.75),
        11.0,
        w,
        h,
    );

    if report.hosts.is_empty() {
        draw_centered_text(
            cr,
            "No hosts responded",
            cx,
            cy + 80.0,
            (fr, fg, fb, 0.6),
            13.0,
            w,
            h,
        );
    }

    // Legend.
    cr.set_source_rgba(fr, fg, fb, 0.6);
    cr.set_font_size(10.0);
    cr.move_to(12.0, h - 12.0);
    let _ = cr.show_text(&format!("Interface: {}", report.subnet.interface));
}

/// Draw multi-line text centered at `(x, y)` with the given color and size.
fn draw_centered_text(
    cr: &cairo::Context,
    text: &str,
    x: f64,
    y: f64,
    color: (f64, f64, f64, f64),
    size: f64,
    canvas_w: f64,
    canvas_h: f64,
) {
    let lines: Vec<&str> = text.lines().collect();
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
