use iced::mouse;
use iced::widget::canvas::{self, Frame, Geometry, Path, Stroke};
use iced::{Color, Point, Rectangle, Renderer, Theme};

use crate::theme::Palette;

/// Crisp Swiss Jade live throughput curve on clean matte paper surface.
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

        let peak = self
            .rx
            .iter()
            .chain(self.tx.iter())
            .copied()
            .fold(0.0f32, f32::max);

        if peak > 0.5 {
            let max_val = peak.max(1024.0);
            draw_smooth_series(&mut frame, &self.tx, max_val, w, h, self.palette.text_muted, 0.08);
            draw_smooth_series(&mut frame, &self.rx, max_val, w, h, self.palette.jade, 0.16);
        } else {
            // Crisp idle jade baseline (matches Swiss mockup)
            let base_y = h - 4.0;
            frame.stroke(
                &Path::line(Point::new(0.0, base_y), Point::new(w, base_y)),
                Stroke::default()
                    .with_color(Color::from_rgba(self.palette.jade.r, self.palette.jade.g, self.palette.jade.b, 0.45))
                    .with_width(1.6),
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
    let pad_top = 8.0;
    let pad_bot = 4.0;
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
    frame.stroke(&stroke_path, Stroke::default().with_color(color).with_width(1.8));
}
