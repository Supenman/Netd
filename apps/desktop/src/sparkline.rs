use iced::mouse;
use iced::widget::canvas::{self, Frame, Geometry, Path, Stroke};
use iced::{Color, Point, Rectangle, Renderer, Theme};

use crate::theme::Palette;

pub struct TrafficSparkline {
    pub rx: Vec<f32>,
    pub tx: Vec<f32>,
    pub palette: Palette,
}

impl<Message> canvas::Program<Message> for TrafficSparkline {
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
        if w <= 2.0 || h <= 2.0 {
            return vec![frame.into_geometry()];
        }

        // Subtle horizontal reference hairlines
        let grid_color = Color::from_rgba(
            self.palette.text.r,
            self.palette.text.g,
            self.palette.text.b,
            0.055,
        );
        for frac in [0.25f32, 0.5, 0.75] {
            let y = h * frac;
            let line = Path::line(Point::new(0.0, y), Point::new(w, y));
            frame.stroke(&line, Stroke::default().with_color(grid_color).with_width(1.0));
        }

        let peak = self
            .rx
            .iter()
            .chain(self.tx.iter())
            .copied()
            .fold(0.0f32, f32::max);

        if peak > 0.5 {
            let max_val = peak.max(1024.0);
            draw_smooth_series(&mut frame, &self.tx, max_val, w, h, self.palette.accent, 0.13);
            draw_smooth_series(&mut frame, &self.rx, max_val, w, h, self.palette.green, 0.22);
        } else {
            // Calm idle baseline
            let base_y = h - 8.0;
            let base = Path::line(Point::new(0.0, base_y), Point::new(w, base_y));
            frame.stroke(
                &base,
                Stroke::default()
                    .with_color(Color::from_rgba(self.palette.accent.r, self.palette.accent.g, self.palette.accent.b, 0.16))
                    .with_width(1.4),
            );
        }

        vec![frame.into_geometry()]
    }
}

fn draw_smooth_series(
    frame: &mut Frame,
    data: &[f32],
    max_val: f32,
    w: f32,
    h: f32,
    color: Color,
    fill_alpha: f32,
) {
    if data.len() < 2 {
        return;
    }
    let step = w / (data.len() - 1) as f32;
    let pad_top = 12.0;
    let pad_bot = 6.0;
    let usable_h = (h - pad_top - pad_bot).max(1.0);

    let pts: Vec<Point> = data
        .iter()
        .enumerate()
        .map(|(i, &v)| {
            let x = i as f32 * step;
            let ratio = (v / max_val).clamp(0.0, 1.0);
            let y = h - pad_bot - ratio * usable_h;
            Point::new(x, y)
        })
        .collect();

    let area = Path::new(|b| {
        b.move_to(Point::new(0.0, h));
        b.line_to(pts[0]);
        for pair in pts.windows(2) {
            let mid_x = (pair[0].x + pair[1].x) * 0.5;
            b.bezier_curve_to(
                Point::new(mid_x, pair[0].y),
                Point::new(mid_x, pair[1].y),
                pair[1],
            );
        }
        b.line_to(Point::new(w, h));
        b.close();
    });
    frame.fill(&area, Color::from_rgba(color.r, color.g, color.b, fill_alpha));

    let stroke_path = Path::new(|b| {
        b.move_to(pts[0]);
        for pair in pts.windows(2) {
            let mid_x = (pair[0].x + pair[1].x) * 0.5;
            b.bezier_curve_to(
                Point::new(mid_x, pair[0].y),
                Point::new(mid_x, pair[1].y),
                pair[1],
            );
        }
    });
    frame.stroke(&stroke_path, Stroke::default().with_color(color).with_width(2.2));

    // Glowing live endpoint dot
    if let Some(&last) = pts.last() {
        frame.fill(&Path::circle(last, 5.5), Color::from_rgba(color.r, color.g, color.b, 0.28));
        frame.fill(&Path::circle(last, 2.8), color);
    }
}
