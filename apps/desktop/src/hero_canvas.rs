use iced::mouse;
use iced::widget::canvas::{self, Frame, Geometry, Path, Stroke, Text};
use iced::{Color, Font, Point, Rectangle, Renderer, Size, Theme};

use crate::theme::Palette;

/// Tactile Braun / Teenage Engineering recessed hardware toggle switch rendered on GPU.
/// - ON: vibrant jade-green recessed track + brushed aluminum knob slid right
/// - OFF: warm recessed aluminum groove + crisp International Orange indicator dot + knob slid left
pub struct HardwareToggleCanvas<Message: Clone> {
    pub on: bool,
    pub busy: bool,
    pub palette: Palette,
    pub on_press: Message,
}

impl<Message: Clone> canvas::Program<Message> for HardwareToggleCanvas<Message> {
    type State = bool; // hovered

    fn update(
        &self,
        hovered: &mut Self::State,
        event: canvas::Event,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> (canvas::event::Status, Option<Message>) {
        let over = cursor.is_over(bounds);
        match event {
            canvas::Event::Mouse(mouse::Event::CursorMoved { .. }) => {
                if *hovered != over {
                    *hovered = over;
                }
                (canvas::event::Status::Ignored, None)
            }
            canvas::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)) if over => {
                (canvas::event::Status::Captured, Some(self.on_press.clone()))
            }
            _ => (canvas::event::Status::Ignored, None),
        }
    }

    fn mouse_interaction(
        &self,
        hovered: &Self::State,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> mouse::Interaction {
        if cursor.is_over(bounds) && *hovered {
            mouse::Interaction::Pointer
        } else {
            mouse::Interaction::default()
        }
    }

    fn draw(
        &self,
        hovered: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let w = bounds.width;
        let h = bounds.height;
        if w < 24.0 || h < 14.0 {
            return vec![frame.into_geometry()];
        }
        let r = h * 0.5;

        // 1. Recessed capsule groove
        let track_color = if self.busy {
            self.palette.amber
        } else if self.on {
            self.palette.jade
        } else {
            self.palette.recessed
        };
        let capsule = rounded_rect_path(0.0, 0.0, w, h, r);
        frame.fill(&capsule, track_color);

        // Subtle inner groove shadow along top edge
        frame.stroke(
            &rounded_rect_path(0.75, 0.75, w - 1.5, h - 1.5, r - 0.75),
            Stroke::default()
                .with_color(Color::from_rgba(0.0, 0.0, 0.0, if self.on { 0.14 } else { 0.11 }))
                .with_width(1.5),
        );

        // 2. Crisp International Orange status dot when OFF (signature Braun / TE detail!)
        if !self.on && !self.busy {
            let dot_r = (h * 0.125).clamp(2.6, 5.0);
            let dot_x = w - r * 0.92;
            let dot_y = h * 0.5;
            frame.fill(&Path::circle(Point::new(dot_x, dot_y), dot_r), self.palette.orange);
        }

        // 3. Tactile brushed aluminum circular knob with soft drop shadow
        let pad = (h * 0.10).clamp(2.5, 5.5);
        let knob_r = r - pad;
        let knob_x = if self.on { w - r } else { r };
        let knob_y = h * 0.5;

        // Soft drop shadow under knob
        frame.fill(
            &Path::circle(Point::new(knob_x, knob_y + 1.8), knob_r + 0.5),
            Color::from_rgba(0.0, 0.0, 0.0, 0.18),
        );
        // Metallic outer rim
        let knob_outer = if *hovered {
            Color::from_rgb8(242, 240, 234)
        } else {
            Color::from_rgb8(232, 229, 222)
        };
        frame.fill(&Path::circle(Point::new(knob_x, knob_y), knob_r), knob_outer);
        // Inner machined dish
        frame.fill(
            &Path::circle(Point::new(knob_x, knob_y), knob_r * 0.80),
            Color::from_rgb8(218, 215, 207),
        );
        // Delicate top specular highlight
        frame.stroke(
            &Path::circle(Point::new(knob_x, knob_y), knob_r - 0.8),
            Stroke::default()
                .with_color(Color::from_rgba(1.0, 1.0, 1.0, 0.65))
                .with_width(1.0),
        );

        vec![frame.into_geometry()]
    }
}

fn rounded_rect_path(x: f32, y: f32, w: f32, h: f32, r: f32) -> Path {
    let r = r.min(w * 0.5).min(h * 0.5);
    Path::new(|b| {
        b.move_to(Point::new(x + r, y));
        b.line_to(Point::new(x + w - r, y));
        b.arc_to(Point::new(x + w, y), Point::new(x + w, y + r), r);
        b.line_to(Point::new(x + w, y + h - r));
        b.arc_to(Point::new(x + w, y + h), Point::new(x + w - r, y + h), r);
        b.line_to(Point::new(x + r, y + h));
        b.arc_to(Point::new(x, y + h), Point::new(x, y + h - r), r);
        b.line_to(Point::new(x, y + r));
        b.arc_to(Point::new(x, y), Point::new(x + r, y), r);
        b.close();
    })
}

const LAND_COLS: usize = 120;
const LAND_ROWS: usize = 54;
const LAND_MASK: &[u8] = &[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0xff, 0xff, 0xff, 0x3f, 0x80, 0x1f, 0x00, 0x00, 0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf8, 0xff, 0xf3, 0xff, 0x3f, 0x00, 0x02, 0x80, 0x07, 0xfe, 0x03, 0x2c, 0x00, 0x00, 0x00, 0xfc, 0xfd, 0x07, 0xfe, 0x1f, 0x00, 0x00, 0x60, 0xc8, 0xff, 0x7f, 0x3c, 0x00, 0xe0, 0xbf, 0xff, 0xfb, 0x3f, 0xfe, 0x1f, 0x00, 0xfc, 0x60, 0xff, 0xff, 0xff, 0xff, 0xef, 0xf7, 0xff, 0xff, 0xff, 0x7d, 0xfc, 0x71, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0x7f, 0x7c, 0x70, 0xc0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xf0, 0xff, 0xff, 0x1f, 0x5e, 0x38, 0x00, 0xe0, 0xfb, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f, 0xc0, 0xe1, 0xff, 0x3f, 0xfe, 0x00, 0x00, 0xe4, 0xfb, 0xff, 0xff, 0xff, 0xff, 0x47, 0x07, 0x60, 0x00, 0xff, 0xff, 0xff, 0x01, 0x00, 0xce, 0xff, 0xff, 0xff, 0xff, 0xff, 0x8f, 0x03, 0x00, 0x80, 0xfe, 0xff, 0xff, 0x03, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x0f, 0x01, 0x00, 0x00, 0xfe, 0xff, 0xff, 0x03, 0x00, 0xfc, 0xff, 0xff, 0xff, 0xff, 0xff, 0x0f, 0x00, 0x00, 0x00, 0xfc, 0xff, 0xff, 0x02, 0x00, 0xf8, 0xff, 0xff, 0xff, 0xff, 0xff, 0x0b, 0x00, 0x00, 0x00, 0xfc, 0xff, 0x1f, 0x00, 0x00, 0xfe, 0x3f, 0xee, 0xff, 0xff, 0xff, 0x1d, 0x00, 0x00, 0x00, 0xfc, 0xff, 0x0f, 0x00, 0x00, 0x4e, 0xff, 0xff, 0xff, 0xff, 0x7f, 0x04, 0x00, 0x00, 0x00, 0xf8, 0xff, 0x07, 0x00, 0x00, 0xfe, 0xf9, 0xff, 0xff, 0xff, 0x7f, 0x06, 0x00, 0x00, 0x00, 0xf8, 0xff, 0x07, 0x00, 0x00, 0xfe, 0xc0, 0xff, 0xff, 0xff, 0xcf, 0x07, 0x00, 0x00, 0x00, 0xe0, 0xff, 0x01, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0x9f, 0x00, 0x00, 0x00, 0x00, 0xe0, 0x0f, 0x01, 0x00, 0x80, 0xff, 0xff, 0xff, 0xff, 0xff, 0x1f, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x0f, 0x03, 0x00, 0x80, 0xff, 0xff, 0xff, 0xff, 0xff, 0x1f, 0x00, 0x00, 0xc0, 0x00, 0x00, 0xcf, 0x07, 0x00, 0xc0, 0xff, 0xff, 0xfe, 0xf8, 0xff, 0x17, 0x00, 0x00, 0x00, 0x01, 0x00, 0x7f, 0x3c, 0x00, 0xc0, 0xff, 0xff, 0x7f, 0xf0, 0xf9, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfc, 0x00, 0x00, 0xc0, 0xff, 0xff, 0x3f, 0xf0, 0xf8, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0x00, 0x00, 0xc0, 0xff, 0xff, 0x0f, 0x70, 0xf0, 0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0xff, 0x00, 0x80, 0xff, 0xff, 0x1f, 0x60, 0xd0, 0x38, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0x01, 0x80, 0xff, 0xff, 0x1f, 0x40, 0x20, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfc, 0x07, 0x00, 0xea, 0xff, 0x0f, 0x00, 0x78, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfe, 0x07, 0x00, 0x80, 0xff, 0x07, 0x00, 0x70, 0x7f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfe, 0x3f, 0x00, 0xc0, 0xff, 0x03, 0x00, 0x60, 0x9f, 0x47, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0x00, 0x80, 0xff, 0x01, 0x00, 0x40, 0x18, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfe, 0xff, 0x01, 0x00, 0xff, 0x01, 0x00, 0x80, 0x5f, 0x3c, 0x03, 0x00, 0x00, 0x00, 0x00, 0xfe, 0xff, 0x00, 0x00, 0xff, 0x03, 0x00, 0x00, 0x20, 0x29, 0x02, 0x00, 0x00, 0x00, 0x00, 0xfc, 0x7f, 0x00, 0x00, 0xff, 0x13, 0x00, 0x00, 0xc0, 0x1b, 0x08, 0x00, 0x00, 0x00, 0x00, 0xf8, 0x7f, 0x00, 0x80, 0xff, 0x1d, 0x00, 0x00, 0xf0, 0x1f, 0x88, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x7f, 0x00, 0x00, 0xff, 0x0c, 0x00, 0x00, 0xf8, 0x3f, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x3f, 0x00, 0x00, 0xff, 0x0c, 0x00, 0x00, 0xfe, 0x7f, 0x08, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x0f, 0x00, 0x00, 0x7f, 0x0c, 0x00, 0x00, 0xfe, 0x7f, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x0f, 0x00, 0x00, 0x7e, 0x00, 0x00, 0x00, 0xfc, 0x7f, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x07, 0x00, 0x00, 0x3c, 0x00, 0x00, 0x00, 0xfc, 0x7f, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf8, 0x03, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x0c, 0x3e, 0x20, 0x00, 0x00, 0x00, 0x00, 0xf8, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3c, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x60, 0x00, 0x00, 0x00, 0x00, 0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x30, 0x00, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x60, 0x00, 0x00, 0x00, 0x80, 0xfc, 0xc7, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x04, 0xf8, 0x00, 0x00, 0xff, 0xff, 0xff, 0xf7, 0xff, 0xff, 0xff, 0x1f];

fn is_land(col: usize, row: usize) -> bool {
    if col >= LAND_COLS || row >= LAND_ROWS {
        return false;
    }
    let idx = row * LAND_COLS + col;
    (LAND_MASK[idx >> 3] >> (idx & 7)) & 1 == 1
}

/// Maps Asia-Pacific (lon 55E..175E, lat 58N..-8S) cleanly onto the Swiss Map Card.
fn project_ap(lon_deg: f32, lat_deg: f32, w: f32, h: f32) -> Point {
    let lon_e = if lon_deg < 0.0 { lon_deg + 360.0 } else { lon_deg };
    let x = ((lon_e - 55.0) / 118.0) * w;
    let y = ((58.0 - lat_deg) / 68.0) * h;
    Point::new(x, y)
}

/// Swiss Precision Minimalist Dotted Asia-Pacific Route Map (orange -> jade curved flight arc).
pub struct SwissRouteMapCanvas {
    pub active: bool,
    pub active_region: String,
    pub pulse: f32,
    pub palette: Palette,
}

impl<Message> canvas::Program<Message> for SwissRouteMapCanvas {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let w = bounds.width;
        let h = bounds.height;
        if w < 80.0 || h < 60.0 {
            return vec![frame.into_geometry()];
        }

        // 1. Subtle warm dot-matrix continent silhouette
        let dot_color = Color::from_rgba(self.palette.text.r, self.palette.text.g, self.palette.text.b, 0.14);
        for row in 0..LAND_ROWS {
            let lat = 88.5 - (row as f32 * 3.0);
            if !(-8.0..=58.0).contains(&lat) {
                continue;
            }
            for col in 0..LAND_COLS {
                if !is_land(col, row) {
                    continue;
                }
                let lon = -178.5 + (col as f32 * 3.0);
                let lon_e = if lon < 0.0 { lon + 360.0 } else { lon };
                if (55.0..=173.0).contains(&lon_e) {
                    let pt = project_ap(lon, lat, w, h);
                    frame.fill(&Path::circle(pt, 1.35), dot_color);
                }
            }
        }

        let sans = Font::with_name("Microsoft YaHei UI");
        let shanghai = project_ap(121.4, 31.2, w, h);
        let target = match self.active_region.as_str() {
            "日本" => ("东京", project_ap(139.7, 35.7, w, h)),
            "新加坡" => ("新加坡", project_ap(103.8, 1.3, w, h)),
            "台湾" => ("台北", project_ap(121.5, 25.0, w, h)),
            "韩国" => ("首尔", project_ap(127.0, 37.5, w, h)),
            _ => ("香港", project_ap(114.1, 22.3, w, h)),
        };

        // 2. Curved orange-to-jade precision flight arc (segmented color lerp!)
        let dst = target.1;
        let ctrl = Point::new(
            (shanghai.x + dst.x) * 0.5 + 10.0,
            shanghai.y.min(dst.y) - 24.0,
        );
        let segs = 24usize;
        let mut prev = shanghai;
        for i in 1..=segs {
            let t = i as f32 / segs as f32;
            let u = 1.0 - t;
            let cur = Point::new(
                u * u * shanghai.x + 2.0 * u * t * ctrl.x + t * t * dst.x,
                u * u * shanghai.y + 2.0 * u * t * ctrl.y + t * t * dst.y,
            );
            let col = Color::from_rgba(
                self.palette.orange.r + (self.palette.jade.r - self.palette.orange.r) * t,
                self.palette.orange.g + (self.palette.jade.g - self.palette.orange.g) * t,
                self.palette.orange.b + (self.palette.jade.b - self.palette.orange.b) * t,
                if self.active { 0.92 } else { 0.35 },
            );
            frame.stroke(
                &Path::line(prev, cur),
                Stroke::default().with_color(col).with_width(if self.active { 2.4 } else { 1.6 }),
            );
            prev = cur;
        }

        // Animated pulse dot along arc when connected
        if self.active {
            let t = self.pulse;
            let u = 1.0 - t;
            let px = u * u * shanghai.x + 2.0 * u * t * ctrl.x + t * t * dst.x;
            let py = u * u * shanghai.y + 2.0 * u * t * ctrl.y + t * t * dst.y;
            frame.fill(
                &Path::circle(Point::new(px, py), 5.5),
                Color::from_rgba(self.palette.jade.r, self.palette.jade.g, self.palette.jade.b, 0.25),
            );
            frame.fill(&Path::circle(Point::new(px, py), 2.8), self.palette.jade);
        }

        // Origin dot & label
        frame.fill(&Path::circle(shanghai, 3.8), self.palette.orange);
        frame.fill_text(Text {
            content: "本机".to_owned(),
            position: Point::new(shanghai.x - 30.0, shanghai.y - 7.0),
            color: self.palette.text,
            size: 11.0.into(),
            font: sans,
            ..Text::default()
        });

        // Target dot & label
        frame.fill(
            &Path::circle(dst, 4.2),
            if self.active { self.palette.jade } else { self.palette.text_muted },
        );
        frame.fill_text(Text {
            content: target.0.to_owned(),
            position: Point::new(dst.x + 8.0, dst.y - 6.0),
            color: self.palette.text,
            size: 11.5.into(),
            font: sans,
            ..Text::default()
        });

        // Swiss corner calibration dots (bottom-right micro-detail!)
        let base_x = w - 42.0;
        let base_y = h - 10.0;
        frame.fill(&Path::circle(Point::new(base_x, base_y), 2.0), self.palette.text_muted);
        frame.fill(&Path::circle(Point::new(base_x + 9.0, base_y), 2.4), self.palette.orange);
        frame.fill(&Path::circle(Point::new(base_x + 19.0, base_y), 2.0), self.palette.text);
        frame.fill_rectangle(
            Point::new(base_x + 26.0, base_y - 1.5),
            Size::new(10.0, 3.0),
            self.palette.recessed,
        );

        vec![frame.into_geometry()]
    }
}

/// Real 10-slot Swiss hardware latency signal bars (charcoal filled + jade peak / outlined empty slots).
pub struct LatencyBars {
    pub history: Vec<Option<u64>>,
    pub palette: Palette,
}

impl<Message> canvas::Program<Message> for LatencyBars {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let bar_count = 10usize;
        let bar_w = 2.6f32;
        let gap = 2.4f32;
        let h = bounds.height;
        let empty_stroke = Color::from_rgba(self.palette.text.r, self.palette.text.g, self.palette.text.b, 0.22);

        let offset = bar_count.saturating_sub(self.history.len());
        for i in 0..bar_count {
            let x = i as f32 * (bar_w + gap);
            if i < offset {
                frame.stroke(
                    &Path::rectangle(Point::new(x, 1.0), Size::new(bar_w, h - 2.0)),
                    Stroke::default().with_color(empty_stroke).with_width(0.8),
                );
                continue;
            }
            match self.history[i - offset] {
                Some(ms) => {
                    let col = if ms < 130 {
                        if i == bar_count - 1 { self.palette.jade } else { self.palette.text }
                    } else if ms < 260 {
                        self.palette.amber
                    } else {
                        self.palette.orange
                    };
                    frame.fill_rectangle(Point::new(x, 1.0), Size::new(bar_w, h - 2.0), col);
                }
                None => {
                    frame.fill_rectangle(Point::new(x, h - 4.0), Size::new(bar_w, 3.0), self.palette.orange);
                }
            }
        }
        vec![frame.into_geometry()]
    }
}
