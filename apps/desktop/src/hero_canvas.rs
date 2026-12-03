use iced::mouse;
use iced::widget::canvas::{self, Frame, Geometry, Path, Stroke, Text};
use iced::{Color, Font, Point, Rectangle, Renderer, Theme};

use crate::theme::Palette;

/// Bowel-inspired Live Topological Route Map drawn directly on GPU Canvas:
/// LOCAL (本机) ──▶ WINTUN (内核) ──▶ OUTBOUND (节点) ──▶ EXIT (真实出口)
pub struct RouteTopologyCanvas {
    pub active: bool,
    pub busy: bool,
    pub node_label: String,
    pub proto_label: String,
    pub exit_label: String,
    pub route_mode: String,
    pub pulse: f32,
    pub palette: Palette,
}

impl<Message> canvas::Program<Message> for RouteTopologyCanvas {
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
        if w < 120.0 || h < 60.0 {
            return vec![frame.into_geometry()];
        }

        // Subtle editorial dot-matrix background
        let dot_color = Color::from_rgba(self.palette.text.r, self.palette.text.g, self.palette.text.b, 0.045);
        let step = 20.0f32;
        let mut gx = step * 0.5;
        while gx < w {
            let mut gy = step * 0.5;
            while gy < h {
                frame.fill(&Path::circle(Point::new(gx, gy), 1.0), dot_color);
                gy += step;
            }
            gx += step;
        }

        let y_mid = h * 0.46;
        let xs = [w * 0.11, w * 0.37, w * 0.63, w * 0.89];
        let line_color = if self.active {
            self.palette.green
        } else if self.busy {
            self.palette.amber
        } else {
            self.palette.border
        };

        // Draw connecting bezier route lines between stations
        for i in 0..3 {
            let p0 = Point::new(xs[i] + 16.0, y_mid);
            let p1 = Point::new(xs[i + 1] - 16.0, y_mid);
            let bend = if i % 2 == 0 { -16.0 } else { 16.0 };
            let mid_x = (p0.x + p1.x) * 0.5;
            let curve = Path::new(|b| {
                b.move_to(p0);
                b.bezier_curve_to(
                    Point::new(mid_x, y_mid + bend),
                    Point::new(mid_x, y_mid - bend),
                    p1,
                );
            });
            frame.stroke(
                &curve,
                Stroke::default()
                    .with_color(Color::from_rgba(line_color.r, line_color.g, line_color.b, if self.active { 0.85 } else { 0.7 }))
                    .with_width(if self.active { 2.0 } else { 1.3 }),
            );

            // Animated traveling signal dot when active
            if self.active {
                let t = (self.pulse + i as f32 * 0.33).fract();
                let u = 1.0 - t;
                let c1 = Point::new(mid_x, y_mid + bend);
                let c2 = Point::new(mid_x, y_mid - bend);
                let px = u * u * u * p0.x + 3.0 * u * u * t * c1.x + 3.0 * u * t * t * c2.x + t * t * t * p1.x;
                let py = u * u * u * p0.y + 3.0 * u * u * t * c1.y + 3.0 * u * t * t * c2.y + t * t * t * p1.y;
                frame.fill(&Path::circle(Point::new(px, py), 3.6), self.palette.accent);
            }
        }

        let stations = [
            ("LOCAL", "本机终端", true),
            ("CORE", &self.route_mode, self.active),
            (&self.proto_label, &self.node_label, self.active),
            ("EXIT", &self.exit_label, self.active),
        ];

        let mono = Font::MONOSPACE;
        let sans = Font::with_name("Microsoft YaHei UI");

        for (idx, (kicker, title, lit)) in stations.iter().enumerate() {
            let cx = xs[idx];
            let center = Point::new(cx, y_mid);

            // Station halo & node ring
            if *lit && self.active {
                frame.fill(
                    &Path::circle(center, 15.0),
                    Color::from_rgba(self.palette.green.r, self.palette.green.g, self.palette.green.b, 0.16),
                );
            }
            frame.fill(&Path::circle(center, 9.0), self.palette.surface);
            frame.stroke(
                &Path::circle(center, 9.0),
                Stroke::default()
                    .with_color(if *lit && self.active { self.palette.green } else if idx == 0 { self.palette.accent } else { self.palette.text_muted })
                    .with_width(2.0),
            );
            frame.fill(
                &Path::circle(center, 3.5),
                if *lit && self.active { self.palette.green } else if idx == 0 { self.palette.accent } else { self.palette.text_muted },
            );

            // Top Kicker (Monospace uppercase)
            frame.fill_text(Text {
                content: (*kicker).to_owned(),
                position: Point::new(cx - 26.0, y_mid - 30.0),
                color: self.palette.text_muted,
                size: 10.5.into(),
                font: mono,
                ..Text::default()
            });

            // Bottom Station Label
            let clipped = if title.chars().count() > 14 {
                let s: String = title.chars().take(13).collect();
                format!("{s}…")
            } else {
                (*title).to_owned()
            };
            frame.fill_text(Text {
                content: clipped,
                position: Point::new(cx - 42.0, y_mid + 18.0),
                color: self.palette.text,
                size: 12.0.into(),
                font: sans,
                ..Text::default()
            });
        }

        vec![frame.into_geometry()]
    }
}
