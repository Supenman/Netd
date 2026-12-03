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

        // Subtle horizontal gridlines
        let grid_color = Color::from_rgba(
            self.palette.text.r,
            self.palette.text.g,
            self.palette.text.b,
            0.06,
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
            draw_series(&mut frame, &self.tx, max_val, w, h, self.palette.accent, 0.14);
            draw_series(&mut frame, &self.rx, max_val, w, h, self.palette.green, 0.20);
        }

        vec![frame.into_geometry()]
    }
}

fn draw_series(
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
    let pad_top = 10.0;
    let pad_bot = 4.0;
    let usable_h = (h - pad_top - pad_bot).max(1.0);

    let to_pt = |i: usize, v: f32| -> Point {
        let x = i as f32 * step;
        let ratio = (v / max_val).clamp(0.0, 1.0);
        let y = h - pad_bot - ratio * usable_h;
        Point::new(x, y)
    };

    let area = Path::new(|b| {
        b.move_to(Point::new(0.0, h));
        for (i, &v) in data.iter().enumerate() {
            b.line_to(to_pt(i, v));
        }
        b.line_to(Point::new(w, h));
        b.close();
    });
    frame.fill(&area, Color::from_rgba(color.r, color.g, color.b, fill_alpha));

    let stroke_path = Path::new(|b| {
        b.move_to(to_pt(0, data[0]));
        for (i, &v) in data.iter().enumerate().skip(1) {
            b.line_to(to_pt(i, v));
        }
    });
    frame.stroke(&stroke_path, Stroke::default().with_color(color).with_width(2.0));
}
