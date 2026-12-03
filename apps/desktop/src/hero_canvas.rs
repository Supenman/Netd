use std::f32::consts::TAU;

use iced::mouse;
use iced::widget::canvas::{self, Frame, Geometry, Path, Stroke};
use iced::{Color, Point, Rectangle, Renderer, Size, Theme};

use crate::theme::Palette;

/// Interactive GPU-accelerated Luminous Power Core Orb.
/// - Idle: refined brushed obsidian core with subtle luminous ring (glows softly on hover)
/// - Busy: smooth 60fps sweeping cobalt/amber progress arc
/// - Active: serene mint-emerald core with gentle breathing sonar ripples
pub struct PowerOrbCanvas<Message: Clone> {
    pub active: bool,
    pub busy: bool,
    pub offline: bool,
    pub pulse: f32,
    pub palette: Palette,
    pub on_press: Message,
}

impl<Message: Clone> canvas::Program<Message> for PowerOrbCanvas<Message> {
    type State = bool; // hovered

    fn update(
        &self,
        hovered: &mut Self::State,
        event: canvas::Event,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> (canvas::event::Status, Option<Message>) {
        let center = Point::new(bounds.width * 0.5, bounds.height * 0.5);
        let hit_r = (bounds.width.min(bounds.height) * 0.42).max(34.0);
        let is_in = cursor.position_in(bounds).is_some_and(|p| {
            let dx = p.x - center.x;
            let dy = p.y - center.y;
            dx * dx + dy * dy <= hit_r * hit_r
        });

        match event {
            canvas::Event::Mouse(mouse::Event::CursorMoved { .. }) => {
                if *hovered != is_in {
                    *hovered = is_in;
                }
                (canvas::event::Status::Ignored, None)
            }
            canvas::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)) if is_in => {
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
        let cx = bounds.width * 0.5;
        let cy = bounds.height * 0.5;
        let center = Point::new(cx, cy);
        let core_r = (bounds.width.min(bounds.height) * 0.30).clamp(32.0, 44.0);

        let accent = if self.busy {
            self.palette.amber
        } else if self.active {
            self.palette.green
        } else if self.offline {
            self.palette.text_muted
        } else {
            self.palette.accent
        };

        // 1. Calm ambient breathing halo when active
        if self.active {
            for k in 0..2 {
                let phase = (self.pulse + k as f32 * 0.5).fract();
                let r = core_r + 6.0 + phase * 26.0;
                let a = (1.0 - phase) * 0.24;
                frame.stroke(
                    &Path::circle(center, r),
                    Stroke::default()
                        .with_color(Color::from_rgba(accent.r, accent.g, accent.b, a))
                        .with_width(1.6),
                );
            }
            frame.fill(
                &Path::circle(center, core_r + 12.0),
                Color::from_rgba(accent.r, accent.g, accent.b, if *hovered { 0.20 } else { 0.13 }),
            );
        } else if *hovered && !self.offline {
            frame.fill(
                &Path::circle(center, core_r + 10.0),
                Color::from_rgba(accent.r, accent.g, accent.b, 0.14),
            );
        }

        // 2. Outer precision ring
        frame.stroke(
            &Path::circle(center, core_r + 6.0),
            Stroke::default()
                .with_color(Color::from_rgba(accent.r, accent.g, accent.b, if self.active || *hovered { 0.45 } else { 0.18 }))
                .with_width(1.5),
        );

        // 3. Busy sweeping arc
        if self.busy {
            let start = self.pulse * TAU;
            let arc = Path::new(|b| {
                let steps = 24;
                for i in 0..=steps {
                    let ang = start + (i as f32 / steps as f32) * (TAU * 0.36);
                    let pt = Point::new(cx + (core_r + 6.0) * ang.cos(), cy + (core_r + 6.0) * ang.sin());
                    if i == 0 {
                        b.move_to(pt);
                    } else {
                        b.line_to(pt);
                    }
                }
            });
            frame.stroke(
                &arc,
                Stroke::default()
                    .with_color(accent)
                    .with_width(3.0),
            );
        }

        // 4. Inner tactile core disc
        let disc_fill = if self.active {
            Color::from_rgba(accent.r, accent.g, accent.b, if *hovered { 0.28 } else { 0.20 })
        } else if *hovered {
            self.palette.surface_hover
        } else {
            self.palette.surface_high
        };
        frame.fill(&Path::circle(center, core_r), disc_fill);
        frame.stroke(
            &Path::circle(center, core_r),
            Stroke::default()
                .with_color(if self.active { accent } else if *hovered { accent } else { self.palette.border_strong })
                .with_width(if self.active || *hovered { 2.0 } else { 1.2 }),
        );

        // 5. Crisp Vector Power Glyph centered inside the orb
        let glyph_color = if self.active {
            accent
        } else if *hovered && !self.offline {
            self.palette.text
        } else {
            self.palette.text_secondary
        };
        let icon_r = core_r * 0.38;
        let open_arc = Path::new(|b| {
            let steps = 28;
            let start = -std::f32::consts::FRAC_PI_2 + 0.58;
            let end = std::f32::consts::FRAC_PI_2 * 3.0 - 0.58;
            for i in 0..=steps {
                let ang = start + (end - start) * (i as f32 / steps as f32);
                let pt = Point::new(cx + icon_r * ang.cos(), cy + icon_r * ang.sin());
                if i == 0 {
                    b.move_to(pt);
                } else {
                    b.line_to(pt);
                }
            }
        });
        frame.stroke(
            &open_arc,
            Stroke::default().with_color(glyph_color).with_width(2.6),
        );
        let stem = Path::line(
            Point::new(cx, cy - icon_r * 1.18),
            Point::new(cx, cy - icon_r * 0.12),
        );
        frame.stroke(
            &stem,
            Stroke::default().with_color(glyph_color).with_width(2.6),
        );

        vec![frame.into_geometry()]
    }
}

/// Real 10-probe rolling latency history bars (zero fake waves).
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
        let gap = 2.8f32;
        let h = bounds.height;
        let dim = Color::from_rgba(self.palette.text.r, self.palette.text.g, self.palette.text.b, 0.14);

        let offset = bar_count.saturating_sub(self.history.len());
        for i in 0..bar_count {
            let x = i as f32 * (bar_w + gap);
            if i < offset {
                frame.fill_rectangle(Point::new(x, h - 2.5), Size::new(bar_w, 2.5), dim);
                continue;
            }
            match self.history[i - offset] {
                Some(ms) => {
                    let ratio = (ms as f32 / 320.0).clamp(0.24, 1.0);
                    let bh = (h * ratio).max(3.5);
                    let col = if ms < 130 {
                        self.palette.green
                    } else if ms < 260 {
                        self.palette.amber
                    } else {
                        self.palette.red
                    };
                    frame.fill_rectangle(Point::new(x, h - bh), Size::new(bar_w, bh), col);
                }
                None => {
                    frame.fill_rectangle(
                        Point::new(x, h - 4.0),
                        Size::new(bar_w, 4.0),
                        Color::from_rgba(self.palette.red.r, self.palette.red.g, self.palette.red.b, 0.85),
                    );
                }
            }
        }
        vec![frame.into_geometry()]
    }
}
