use iced::mouse;
use iced::widget::canvas::{self, Frame, Geometry, Path, Stroke};
use iced::{Color, Point, Rectangle, Renderer, Theme};

use crate::theme::Palette;

/// Custom GPU-accelerated architectural backdrop for the Home Hero card:
/// subtle dot-matrix texture + concentric tonal radar rings centered behind the power orb.
pub struct HeroBackdrop {
    pub active: bool,
    pub busy: bool,
    pub palette: Palette,
}

impl<Message> canvas::Program<Message> for HeroBackdrop {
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
        if w < 10.0 || h < 10.0 {
            return vec![frame.into_geometry()];
        }

        // Subtle architectural dot grid on right half
        let dot_color = Color::from_rgba(
            self.palette.text.r,
            self.palette.text.g,
            self.palette.text.b,
            0.045,
        );
        let step = 22.0f32;
        let mut x = step * 0.5;
        while x < w {
            let mut y = step * 0.5;
            while y < h {
                let dot = Path::circle(Point::new(x, y), 1.1);
                frame.fill(&dot, dot_color);
                y += step;
            }
            x += step;
        }

        // Concentric radar rings centered on the Power Orb area
        let center = Point::new(72.0, h * 0.44);
        let ring_tint = if self.busy {
            self.palette.amber
        } else if self.active {
            self.palette.green
        } else {
            self.palette.accent
        };

        for (radius, alpha) in [(66.0f32, 0.14f32), (98.0, 0.09), (134.0, 0.05), (176.0, 0.025)] {
            let ring = Path::circle(center, radius);
            frame.stroke(
                &ring,
                Stroke::default()
                    .with_color(Color::from_rgba(ring_tint.r, ring_tint.g, ring_tint.b, alpha))
                    .with_width(1.2),
            );
        }

        if self.active {
            let glow = Path::circle(center, 74.0);
            frame.fill(
                &glow,
                Color::from_rgba(self.palette.green.r, self.palette.green.g, self.palette.green.b, 0.08),
            );
        }

        vec![frame.into_geometry()]
    }
}
