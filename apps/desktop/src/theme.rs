use iced::widget::{button, container, text_input};
use iced::{Background, Border, Color, Theme};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppTheme {
    Dark,
    Light,
}

/// "Aether" Design System: Midnight Obsidian + Luminous Cobalt + Mint Emerald (Dark)
/// and Pearl Alabaster + Sapphire + Jade (Light). Calm, tactile, zero harsh neon.
#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub bg: Color,
    pub sidebar: Color,
    pub surface: Color,
    pub surface_high: Color,
    pub surface_hover: Color,
    pub recessed: Color,
    pub border: Color,
    pub border_strong: Color,
    pub text: Color,
    pub text_secondary: Color,
    pub text_muted: Color,
    pub accent: Color,
    pub accent_ink: Color,
    pub accent_on_container: Color,
    pub accent_container: Color,
    pub green: Color,
    pub green_on_container: Color,
    pub green_container: Color,
    pub amber: Color,
    pub amber_container: Color,
    pub red: Color,
    pub red_container: Color,
    pub route_ai: Color,
    pub route_media: Color,
    pub route_dev: Color,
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
                bg: Color::from_rgb8(11, 13, 18),                 // #0b0d12 midnight obsidian
                sidebar: Color::from_rgb8(15, 18, 25),            // #0f1219 rail surface
                surface: Color::from_rgb8(20, 24, 34),            // #141822 elevated card
                surface_high: Color::from_rgb8(28, 33, 46),       // #1c212e control fill
                surface_hover: Color::from_rgb8(36, 43, 60),      // #242b3c hover lift
                recessed: Color::from_rgb8(13, 16, 23),           // #0d1017 chart well
                border: Color::from_rgba8(255, 255, 255, 0.065),
                border_strong: Color::from_rgba8(255, 255, 255, 0.13),
                text: Color::from_rgb8(241, 245, 252),
                text_secondary: Color::from_rgb8(162, 174, 194),
                text_muted: Color::from_rgb8(102, 114, 136),
                accent: Color::from_rgb8(99, 140, 255),           // #638cff luminous cobalt
                accent_ink: Color::from_rgb8(255, 255, 255),
                accent_on_container: Color::from_rgb8(199, 218, 255),
                accent_container: Color::from_rgba8(99, 140, 255, 0.16),
                green: Color::from_rgb8(45, 212, 168),            // #2dd4a8 mint emerald
                green_on_container: Color::from_rgb8(186, 247, 229),
                green_container: Color::from_rgba8(45, 212, 168, 0.15),
                amber: Color::from_rgb8(245, 183, 66),
                amber_container: Color::from_rgba8(245, 183, 66, 0.14),
                red: Color::from_rgb8(244, 108, 118),
                red_container: Color::from_rgba8(244, 108, 118, 0.16),
                route_ai: Color::from_rgb8(167, 139, 250),
                route_media: Color::from_rgb8(244, 114, 182),
                route_dev: Color::from_rgb8(56, 189, 248),
            },
            Self::Light => Palette {
                bg: Color::from_rgb8(245, 247, 251),              // #f5f7fb pearl alabaster
                sidebar: Color::from_rgb8(238, 242, 249),         // #eef2f9 rail
                surface: Color::from_rgb8(255, 255, 255),         // pure elevated card
                surface_high: Color::from_rgb8(236, 240, 248),
                surface_hover: Color::from_rgb8(226, 232, 244),
                recessed: Color::from_rgb8(242, 245, 251),
                border: Color::from_rgba8(15, 23, 42, 0.08),
                border_strong: Color::from_rgba8(15, 23, 42, 0.15),
                text: Color::from_rgb8(17, 24, 39),
                text_secondary: Color::from_rgb8(75, 85, 105),
                text_muted: Color::from_rgb8(126, 138, 158),
                accent: Color::from_rgb8(59, 108, 245),           // refined sapphire
                accent_ink: Color::from_rgb8(255, 255, 255),
                accent_on_container: Color::from_rgb8(30, 64, 175),
                accent_container: Color::from_rgba8(59, 108, 245, 0.12),
                green: Color::from_rgb8(16, 163, 127),            // crisp jade
                green_on_container: Color::from_rgb8(6, 95, 70),
                green_container: Color::from_rgba8(16, 163, 127, 0.12),
                amber: Color::from_rgb8(217, 119, 6),
                amber_container: Color::from_rgba8(245, 158, 11, 0.13),
                red: Color::from_rgb8(220, 38, 38),
                red_container: Color::from_rgba8(239, 68, 68, 0.12),
                route_ai: Color::from_rgb8(124, 58, 237),
                route_media: Color::from_rgb8(219, 39, 119),
                route_dev: Color::from_rgb8(2, 132, 199),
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
        border: Border { color: p.border, width: 1.0, radius: 16.0.into() },
        ..Default::default()
    }
}

pub fn hero_card_style(p: Palette, active: bool) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.surface)),
        border: Border {
            color: if active {
                Color::from_rgba(p.green.r, p.green.g, p.green.b, 0.34)
            } else {
                p.border
            },
            width: 1.0,
            radius: 18.0.into(),
        },
        ..Default::default()
    }
}

pub fn setup_banner_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.amber_container)),
        border: Border {
            color: Color::from_rgba(p.amber.r, p.amber.g, p.amber.b, 0.35),
            width: 1.0,
            radius: 14.0.into(),
        },
        ..Default::default()
    }
}

pub fn palette_modal_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.surface)),
        border: Border { color: p.border_strong, width: 1.0, radius: 16.0.into() },
        ..Default::default()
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
        background: Some(Background::Color(p.recessed)),
        border: Border { color: p.border, width: 1.0, radius: 999.0.into() },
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
        background: Some(Background::Color(if on { p.accent } else { p.surface_high })),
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

/// Left Navigation Rail item (Linear / macOS Sequoia inspired)
pub fn nav_button_style(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if active {
                p.accent_container
            } else if hovered {
                p.surface_high
            } else {
                Color::TRANSPARENT
            })),
            text_color: if active {
                p.accent_on_container
            } else if hovered {
                p.text
            } else {
                p.text_secondary
            },
            border: Border {
                color: if active {
                    Color::from_rgba(p.accent.r, p.accent.g, p.accent.b, 0.25)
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

/// Centered Command Palette Trigger Pill in Title Bar
pub fn cmd_trigger_style(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if hovered { p.surface_hover } else { p.surface })),
            text_color: if hovered { p.text } else { p.text_muted },
            border: Border {
                color: if hovered { p.border_strong } else { p.border },
                width: 1.0,
                radius: 10.0.into(),
            },
            ..Default::default()
        }
    }
}

pub fn primary_btn_style(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = match status {
            button::Status::Hovered => Color::from_rgba(p.accent.r, p.accent.g, p.accent.b, 0.88),
            button::Status::Disabled => Color::from_rgba(p.accent.r, p.accent.g, p.accent.b, 0.42),
            _ => p.accent,
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: p.accent_ink,
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 10.0.into() },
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
            border: Border { color: p.border, width: 1.0, radius: 10.0.into() },
            ..Default::default()
        }
    }
}

pub fn seg_btn_style(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if active {
                p.accent
            } else if hovered {
                p.surface_hover
            } else {
                Color::TRANSPARENT
            })),
            text_color: if active { p.accent_ink } else { p.text_secondary },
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
                Color::from_rgba(p.red.r, p.red.g, p.red.b, 0.25)
            } else {
                p.red_container
            })),
            text_color: p.red,
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 10.0.into() },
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
            border: Border {
                color: if active {
                    Color::from_rgba(p.accent.r, p.accent.g, p.accent.b, 0.30)
                } else {
                    Color::TRANSPARENT
                },
                width: if active { 1.0 } else { 0.0 },
                radius: 999.0.into(),
            },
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
            border: Border {
                color: if on {
                    Color::from_rgba(p.green.r, p.green.g, p.green.b, 0.32)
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

pub fn node_row_btn_style(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if active {
                p.accent_container
            } else if hovered {
                p.surface_high
            } else {
                Color::TRANSPARENT
            })),
            text_color: p.text,
            border: Border {
                color: if active {
                    Color::from_rgba(p.accent.r, p.accent.g, p.accent.b, 0.35)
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
            background: Background::Color(p.recessed),
            border: Border {
                color: if focused { p.accent } else { p.border_strong },
                width: if focused { 1.5 } else { 1.0 },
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
