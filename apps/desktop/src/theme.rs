use iced::widget::{button, container, text_input};
use iced::{Background, Border, Color, Theme};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppTheme {
    Dark,
    Light,
}

#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub bg: Color,
    pub sidebar: Color,
    pub surface: Color,
    pub surface_hover: Color,
    pub recessed: Color,
    pub border: Color,
    pub border_strong: Color,
    pub text: Color,
    pub text_secondary: Color,
    pub text_muted: Color,
    pub accent: Color,
    pub accent_soft: Color,
    pub green: Color,
    pub green_soft: Color,
    pub amber: Color,
    pub amber_soft: Color,
    pub red: Color,
    pub red_soft: Color,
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
                bg: Color::from_rgb8(9, 11, 16),
                sidebar: Color::from_rgb8(13, 16, 23),
                surface: Color::from_rgb8(19, 24, 36),
                surface_hover: Color::from_rgb8(26, 33, 49),
                recessed: Color::from_rgb8(12, 16, 24),
                border: Color::from_rgba8(255, 255, 255, 0.075),
                border_strong: Color::from_rgba8(255, 255, 255, 0.16),
                text: Color::from_rgb8(241, 245, 251),
                text_secondary: Color::from_rgb8(152, 166, 187),
                text_muted: Color::from_rgb8(100, 116, 139),
                accent: Color::from_rgb8(59, 130, 246),
                accent_soft: Color::from_rgba8(59, 130, 246, 0.16),
                green: Color::from_rgb8(16, 185, 129),
                green_soft: Color::from_rgba8(16, 185, 129, 0.16),
                amber: Color::from_rgb8(245, 158, 11),
                amber_soft: Color::from_rgba8(245, 158, 11, 0.16),
                red: Color::from_rgb8(239, 68, 68),
                red_soft: Color::from_rgba8(239, 68, 68, 0.16),
            },
            Self::Light => Palette {
                bg: Color::from_rgb8(244, 246, 250),
                sidebar: Color::from_rgb8(234, 238, 246),
                surface: Color::from_rgb8(255, 255, 255),
                surface_hover: Color::from_rgb8(248, 250, 252),
                recessed: Color::from_rgb8(241, 245, 249),
                border: Color::from_rgba8(15, 23, 42, 0.09),
                border_strong: Color::from_rgba8(15, 23, 42, 0.18),
                text: Color::from_rgb8(15, 23, 42),
                text_secondary: Color::from_rgb8(71, 85, 105),
                text_muted: Color::from_rgb8(100, 116, 139),
                accent: Color::from_rgb8(37, 99, 235),
                accent_soft: Color::from_rgba8(37, 99, 235, 0.12),
                green: Color::from_rgb8(5, 150, 105),
                green_soft: Color::from_rgba8(16, 185, 129, 0.14),
                amber: Color::from_rgb8(217, 119, 6),
                amber_soft: Color::from_rgba8(245, 158, 11, 0.14),
                red: Color::from_rgb8(220, 38, 38),
                red_soft: Color::from_rgba8(239, 68, 68, 0.14),
            },
        }
    }
}

pub fn sidebar_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.sidebar)),
        border: Border { color: p.border, width: 1.0, radius: 0.0.into() },
        ..Default::default()
    }
}

pub fn main_bg_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.bg)),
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

pub fn hero_card_style(p: Palette, active: bool) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.surface)),
        border: Border {
            color: if active {
                Color::from_rgba(p.green.r, p.green.g, p.green.b, 0.48)
            } else {
                p.border
            },
            width: if active { 1.5 } else { 1.0 },
            radius: 16.0.into(),
        },
        ..Default::default()
    }
}

pub fn recessed_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.recessed)),
        border: Border { color: p.border, width: 1.0, radius: 10.0.into() },
        ..Default::default()
    }
}

pub fn banner_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.surface)),
        border: Border {
            color: Color::from_rgba(p.amber.r, p.amber.g, p.amber.b, 0.42),
            width: 1.0,
            radius: 14.0.into(),
        },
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
        background: Some(Background::Color(p.surface)),
        border: Border { color: p.border, width: 1.0, radius: 11.0.into() },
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

pub fn logo_badge_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.accent)),
        text_color: Some(Color::WHITE),
        border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 11.0.into() },
        ..Default::default()
    }
}

pub fn power_halo_style(p: Palette, active: bool, busy: bool) -> impl Fn(&Theme) -> container::Style {
    move |_| {
        let halo = if busy {
            Color::from_rgba(p.amber.r, p.amber.g, p.amber.b, 0.16)
        } else if active {
            Color::from_rgba(p.green.r, p.green.g, p.green.b, 0.16)
        } else {
            Color::from_rgba(p.text.r, p.text.g, p.text.b, 0.04)
        };
        container::Style {
            background: Some(Background::Color(halo)),
            border: Border {
                color: if active {
                    Color::from_rgba(p.green.r, p.green.g, p.green.b, 0.30)
                } else {
                    p.border
                },
                width: 1.0,
                radius: 56.0.into(),
            },
            ..Default::default()
        }
    }
}

pub fn switch_track_style(p: Palette, on: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, _| button::Style {
        background: Some(Background::Color(if on {
            p.accent
        } else {
            Color::from_rgba(p.text.r, p.text.g, p.text.b, 0.14)
        })),
        border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 999.0.into() },
        ..Default::default()
    }
}

pub fn switch_knob_style() -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(Color::WHITE)),
        border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 999.0.into() },
        ..Default::default()
    }
}

pub fn nav_button_style(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if active {
                p.accent_soft
            } else if hovered {
                Color::from_rgba(p.text.r, p.text.g, p.text.b, 0.05)
            } else {
                Color::TRANSPARENT
            })),
            text_color: if active { p.accent } else if hovered { p.text } else { p.text_secondary },
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 10.0.into() },
            ..Default::default()
        }
    }
}

pub fn primary_btn_style(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = match status {
            button::Status::Hovered => Color::from_rgba(p.accent.r, p.accent.g, p.accent.b, 0.88),
            button::Status::Disabled => Color::from_rgba(p.accent.r, p.accent.g, p.accent.b, 0.45),
            _ => p.accent,
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: Color::WHITE,
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 9.0.into() },
            ..Default::default()
        }
    }
}

pub fn secondary_btn_style(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if hovered { p.surface_hover } else { p.recessed })),
            text_color: p.text,
            border: Border { color: if hovered { p.border_strong } else { p.border }, width: 1.0, radius: 9.0.into() },
            ..Default::default()
        }
    }
}

pub fn seg_btn_style(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |theme, status| {
        if active {
            primary_btn_style(p)(theme, status)
        } else {
            let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
            button::Style {
                background: Some(Background::Color(if hovered { p.surface_hover } else { Color::TRANSPARENT })),
                text_color: if hovered { p.text } else { p.text_secondary },
                border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 8.0.into() },
                ..Default::default()
            }
        }
    }
}

pub fn danger_btn_style(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if hovered {
                Color::from_rgba(p.red.r, p.red.g, p.red.b, 0.25)
            } else {
                p.red_soft
            })),
            text_color: p.red,
            border: Border {
                color: Color::from_rgba(p.red.r, p.red.g, p.red.b, 0.35),
                width: 1.0,
                radius: 9.0.into(),
            },
            ..Default::default()
        }
    }
}

pub fn pill_btn_style(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if active {
                p.accent_soft
            } else if hovered {
                p.surface_hover
            } else {
                p.surface
            })),
            text_color: if active { p.accent } else { p.text_secondary },
            border: Border {
                color: if active {
                    Color::from_rgba(p.accent.r, p.accent.g, p.accent.b, 0.48)
                } else {
                    p.border
                },
                width: 1.0,
                radius: 999.0.into(),
            },
            ..Default::default()
        }
    }
}

pub fn toggle_pill_style(p: Palette, on: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, _| button::Style {
        background: Some(Background::Color(if on { p.green_soft } else { p.recessed })),
        text_color: if on { p.green } else { p.text_secondary },
        border: Border {
            color: if on {
                Color::from_rgba(p.green.r, p.green.g, p.green.b, 0.45)
            } else {
                p.border
            },
            width: 1.0,
            radius: 10.0.into(),
        },
        ..Default::default()
    }
}

pub fn power_btn_style(p: Palette, active: bool, busy: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered);
        let (bg, border, text_color) = if busy {
            (p.amber, p.amber, Color::WHITE)
        } else if active {
            (p.green, Color::from_rgba(1.0, 1.0, 1.0, 0.38), Color::WHITE)
        } else if hovered {
            (p.surface_hover, p.accent, p.text)
        } else {
            (p.recessed, p.border_strong, p.text)
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color,
            border: Border { color: border, width: 2.0, radius: 44.0.into() },
            ..Default::default()
        }
    }
}

pub fn node_card_btn_style(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if active {
                p.accent_soft
            } else if hovered {
                p.surface_hover
            } else {
                p.surface
            })),
            text_color: p.text,
            border: Border {
                color: if active {
                    Color::from_rgba(p.accent.r, p.accent.g, p.accent.b, 0.65)
                } else if hovered {
                    p.border_strong
                } else {
                    p.border
                },
                width: if active { 1.5 } else { 1.0 },
                radius: 12.0.into(),
            },
            ..Default::default()
        }
    }
}

pub fn input_style(p: Palette) -> impl Fn(&Theme, text_input::Status) -> text_input::Style {
    move |_, status| {
        let focused = matches!(status, text_input::Status::Focused);
        text_input::Style {
            background: Background::Color(p.recessed),
            border: Border {
                color: if focused { p.accent } else { p.border },
                width: 1.0,
                radius: 9.0.into(),
            },
            icon: p.text_muted,
            placeholder: p.text_muted,
            value: p.text,
            selection: p.accent_soft,
        }
    }
}
