use iced::widget::{button, container, text_input};
use iced::{Background, Border, Color, Theme};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppTheme {
    Dark,
    Light,
}

/// Fusion of Material 3 Expressive smoothness + Bowel Dark Zinc & Electric Lime Telemetry.
#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub bg: Color,
    pub sidebar: Color,
    pub surface: Color,
    pub surface_high: Color,
    pub surface_hover: Color,
    pub recessed: Color,
    pub border: Color,
    pub text: Color,
    pub text_secondary: Color,
    pub text_muted: Color,
    pub lime: Color, // Electric Lime active tab / highlight
    pub lime_ink: Color,
    pub accent: Color, // Google Blue / Primary action
    pub accent_on_container: Color,
    pub accent_container: Color,
    pub green: Color,
    pub green_on_container: Color,
    pub green_container: Color,
    pub amber: Color,
    pub amber_container: Color,
    pub red: Color,
    pub red_container: Color,
    // Route Spectrum
    pub route_ai: Color,
    pub route_media: Color,
    pub route_dev: Color,
    pub route_other: Color,
}

impl AppTheme {
    pub fn iced_theme(self) -> Theme {
        match self {
            Self::Dark => Theme::Dark,
            Self::Light => Theme::Light,
        }
    }

    pub fn palette(self) -> Palette {
        match self {
            Self::Dark => Palette {
                bg: Color::from_rgb8(16, 17, 20),                 // #101114 deep obsidian zinc
                sidebar: Color::from_rgb8(21, 22, 26),            // #15161a top bar
                surface: Color::from_rgb8(24, 25, 30),            // #18191e panel
                surface_high: Color::from_rgb8(34, 36, 43),       // #22242b pill/input
                surface_hover: Color::from_rgb8(43, 46, 55),
                recessed: Color::from_rgb8(13, 14, 17),           // #0d0e11 map canvas
                border: Color::from_rgba8(255, 255, 255, 0.08),   // crisp 1px hairline
                text: Color::from_rgb8(240, 242, 246),
                text_secondary: Color::from_rgb8(163, 170, 182),
                text_muted: Color::from_rgb8(105, 112, 125),
                lime: Color::from_rgb8(196, 245, 59),             // #c4f53b Electric Lime
                lime_ink: Color::from_rgb8(15, 17, 20),
                accent: Color::from_rgb8(96, 165, 250),           // Blue 400
                accent_on_container: Color::from_rgb8(219, 234, 254),
                accent_container: Color::from_rgba8(59, 130, 246, 0.18),
                green: Color::from_rgb8(52, 211, 153),            // Emerald 400
                green_on_container: Color::from_rgb8(209, 250, 229),
                green_container: Color::from_rgba8(16, 185, 129, 0.16),
                amber: Color::from_rgb8(251, 191, 36),
                amber_container: Color::from_rgba8(245, 158, 11, 0.16),
                red: Color::from_rgb8(248, 113, 113),
                red_container: Color::from_rgba8(239, 68, 68, 0.18),
                route_ai: Color::from_rgb8(168, 85, 247),         // Purple
                route_media: Color::from_rgb8(236, 72, 153),      // Pink
                route_dev: Color::from_rgb8(34, 211, 238),        // Cyan
                route_other: Color::from_rgb8(96, 165, 250),      // Blue
            },
            Self::Light => Palette {
                bg: Color::from_rgb8(244, 246, 250),
                sidebar: Color::from_rgb8(236, 240, 246),
                surface: Color::from_rgb8(255, 255, 255),
                surface_high: Color::from_rgb8(232, 236, 244),
                surface_hover: Color::from_rgb8(222, 228, 238),
                recessed: Color::from_rgb8(241, 244, 249),
                border: Color::from_rgba8(15, 23, 42, 0.10),
                text: Color::from_rgb8(17, 24, 39),
                text_secondary: Color::from_rgb8(75, 85, 99),
                text_muted: Color::from_rgb8(120, 130, 145),
                lime: Color::from_rgb8(132, 204, 22),             // Crisp Lime 500
                lime_ink: Color::from_rgb8(15, 23, 42),
                accent: Color::from_rgb8(37, 99, 235),
                accent_on_container: Color::from_rgb8(30, 58, 138),
                accent_container: Color::from_rgba8(37, 99, 235, 0.13),
                green: Color::from_rgb8(5, 150, 105),
                green_on_container: Color::from_rgb8(6, 78, 59),
                green_container: Color::from_rgba8(16, 185, 129, 0.14),
                amber: Color::from_rgb8(217, 119, 6),
                amber_container: Color::from_rgba8(245, 158, 11, 0.14),
                red: Color::from_rgb8(220, 38, 38),
                red_container: Color::from_rgba8(239, 68, 68, 0.14),
                route_ai: Color::from_rgb8(147, 51, 234),
                route_media: Color::from_rgb8(219, 39, 119),
                route_dev: Color::from_rgb8(8, 145, 178),
                route_other: Color::from_rgb8(37, 99, 235),
            },
        }
    }
}

pub fn sidebar_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.sidebar)),
        ..Default::default()
    }
}

pub fn main_bg_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.bg)),
        border: Border { color: p.border, width: 1.0, radius: 0.0.into() },
        ..Default::default()
    }
}

pub fn card_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.surface)),
        border: Border { color: p.border, width: 1.0, radius: 14.0.into() },
        ..Default::default()
    }
}

pub fn bento_cell_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.surface)),
        ..Default::default()
    }
}

pub fn drawer_panel_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.sidebar)),
        border: Border {
            color: Color::from_rgba(p.lime.r, p.lime.g, p.lime.b, 0.24),
            width: 1.0,
            radius: 0.0.into(),
        },
        ..Default::default()
    }
}

pub fn bento_btn_style(p: Palette, expanded: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        let bg = if expanded {
            Color::from_rgba(p.lime.r, p.lime.g, p.lime.b, 0.09)
        } else if hovered {
            p.surface_high
        } else {
            p.surface
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: p.text,
            border: Border {
                color: if expanded {
                    Color::from_rgba(p.lime.r, p.lime.g, p.lime.b, 0.45)
                } else {
                    Color::TRANSPARENT
                },
                width: if expanded { 1.0 } else { 0.0 },
                radius: 0.0.into(),
            },
            ..Default::default()
        }
    }
}

pub fn recessed_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.recessed)),
        border: Border { color: p.border, width: 1.0, radius: 12.0.into() },
        ..Default::default()
    }
}

pub fn divider_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.border)),
        ..Default::default()
    }
}

pub fn segmented_wrap_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.surface_high)),
        border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 999.0.into() },
        ..Default::default()
    }
}

pub fn badge_style(bg: Color, fg: Color) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(bg)),
        text_color: Some(fg),
        border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 999.0.into() },
        ..Default::default()
    }
}

pub fn switch_track_style(p: Palette, on: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, _| button::Style {
        background: Some(Background::Color(if on { p.lime } else { p.surface_high })),
        border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 999.0.into() },
        ..Default::default()
    }
}

pub fn switch_knob_style() -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(Color::from_rgb8(16, 17, 20))),
        border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 999.0.into() },
        ..Default::default()
    }
}

/// Top Masthead Tab Pill: Electric Lime when active.
pub fn nav_button_style(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if active {
                p.lime
            } else if hovered {
                p.surface_high
            } else {
                Color::TRANSPARENT
            })),
            text_color: if active {
                p.lime_ink
            } else if hovered {
                p.text
            } else {
                p.text_secondary
            },
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 8.0.into() },
            ..Default::default()
        }
    }
}

pub fn primary_btn_style(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = match status {
            button::Status::Hovered => Color::from_rgba(p.lime.r, p.lime.g, p.lime.b, 0.88),
            button::Status::Disabled => Color::from_rgba(p.lime.r, p.lime.g, p.lime.b, 0.45),
            _ => p.lime,
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: p.lime_ink,
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 999.0.into() },
            ..Default::default()
        }
    }
}

pub fn secondary_btn_style(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if hovered { p.surface_hover } else { p.surface_high })),
            text_color: p.text,
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 999.0.into() },
            ..Default::default()
        }
    }
}

pub fn seg_btn_style(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if active {
                p.lime
            } else if hovered {
                p.surface_hover
            } else {
                Color::TRANSPARENT
            })),
            text_color: if active { p.lime_ink } else { p.text_secondary },
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 999.0.into() },
            ..Default::default()
        }
    }
}

pub fn danger_btn_style(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if hovered {
                Color::from_rgba(p.red.r, p.red.g, p.red.b, 0.28)
            } else {
                p.red_container
            })),
            text_color: p.red,
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 999.0.into() },
            ..Default::default()
        }
    }
}

pub fn pill_btn_style(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if active {
                p.accent_container
            } else if hovered {
                p.surface_hover
            } else {
                p.surface_high
            })),
            text_color: if active { p.accent_on_container } else { p.text_secondary },
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 999.0.into() },
            ..Default::default()
        }
    }
}

pub fn toggle_pill_style(p: Palette, on: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered);
        button::Style {
            background: Some(Background::Color(if on {
                p.green_container
            } else if hovered {
                p.surface_hover
            } else {
                p.surface_high
            })),
            text_color: if on { p.green_on_container } else { p.text_secondary },
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 999.0.into() },
            ..Default::default()
        }
    }
}

pub fn power_seal_style(p: Palette, active: bool, busy: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered);
        let (bg, fg) = if busy {
            (p.amber, p.lime_ink)
        } else if active {
            (p.green, p.lime_ink)
        } else if hovered {
            (Color::from_rgba(p.lime.r, p.lime.g, p.lime.b, 0.88), p.lime_ink)
        } else {
            (p.lime, p.lime_ink)
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: fg,
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 999.0.into() },
            ..Default::default()
        }
    }
}

pub fn node_row_btn_style(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if active {
                Color::from_rgba(p.lime.r, p.lime.g, p.lime.b, 0.10)
            } else if hovered {
                p.surface_hover
            } else {
                Color::TRANSPARENT
            })),
            text_color: p.text,
            border: Border {
                color: if active {
                    Color::from_rgba(p.lime.r, p.lime.g, p.lime.b, 0.35)
                } else {
                    Color::TRANSPARENT
                },
                width: if active { 1.0 } else { 0.0 },
                radius: 10.0.into(),
            },
            ..Default::default()
        }
    }
}

pub fn node_card_btn_style(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if active {
                p.accent_container
            } else if hovered {
                p.surface_hover
            } else {
                p.surface
            })),
            text_color: p.text,
            border: Border {
                color: if active { p.accent } else { p.border },
                width: 1.0,
                radius: 14.0.into(),
            },
            ..Default::default()
        }
    }
}

pub fn input_style(p: Palette) -> impl Fn(&Theme, text_input::Status) -> text_input::Style {
    move |_, status| {
        let focused = matches!(status, text_input::Status::Focused);
        text_input::Style {
            background: Background::Color(p.surface_high),
            border: Border {
                color: if focused { p.lime } else { Color::TRANSPARENT },
                width: if focused { 1.5 } else { 0.0 },
                radius: 10.0.into(),
            },
            icon: p.text_muted,
            placeholder: p.text_muted,
            value: p.text,
            selection: p.accent_container,
        }
    }
}

pub fn win_ctrl_btn_style(p: Palette, close: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if hovered && close {
                p.red
            } else if hovered {
                p.surface_hover
            } else {
                Color::TRANSPARENT
            })),
            text_color: if hovered && close { Color::WHITE } else { p.text_secondary },
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 6.0.into() },
            ..Default::default()
        }
    }
}
