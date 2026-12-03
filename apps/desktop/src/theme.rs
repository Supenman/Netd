use iced::widget::{button, container, text_input};
use iced::{Background, Border, Color, Theme};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppTheme {
    Dark,
    Light,
}

/// Google Material Design 3 (Material You) Tonal Elevation Palette.
/// Separates surfaces via luminance steps rather than wireframe box borders.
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
    pub accent_on_container: Color,
    pub accent_container: Color,
    pub green: Color,
    pub green_on_container: Color,
    pub green_container: Color,
    pub amber: Color,
    pub amber_container: Color,
    pub red: Color,
    pub red_container: Color,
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
            // Material 3 Dark (Google Blue Tonal Slate)
            Self::Dark => Palette {
                bg: Color::from_rgb8(14, 17, 22),                 // Surface
                sidebar: Color::from_rgb8(19, 23, 32),            // Surface Container Low
                surface: Color::from_rgb8(25, 30, 41),            // Surface Container
                surface_high: Color::from_rgb8(35, 41, 56),       // Surface Container High
                surface_hover: Color::from_rgb8(42, 50, 68),      // State Layer Hover
                recessed: Color::from_rgb8(18, 22, 31),           // Subtle Recessed
                border: Color::from_rgba8(255, 255, 255, 0.05),   // Hairline only when needed
                border_strong: Color::from_rgba8(255, 255, 255, 0.12),
                text: Color::from_rgb8(227, 232, 240),            // On Surface
                text_secondary: Color::from_rgb8(168, 178, 195),  // On Surface Variant
                text_muted: Color::from_rgb8(116, 127, 146),      // Outline
                accent: Color::from_rgb8(138, 180, 248),          // Google Blue 300
                accent_on_container: Color::from_rgb8(194, 231, 255),
                accent_container: Color::from_rgb8(0, 74, 119),   // M3 Primary Container
                green: Color::from_rgb8(109, 213, 140),           // Google Green 300
                green_on_container: Color::from_rgb8(196, 238, 208),
                green_container: Color::from_rgb8(15, 82, 35),    // M3 Tertiary Container
                amber: Color::from_rgb8(253, 214, 99),            // Google Yellow 300
                amber_container: Color::from_rgb8(54, 42, 20),
                red: Color::from_rgb8(242, 139, 130),             // Google Red 300
                red_container: Color::from_rgb8(76, 29, 29),
            },
            // Material 3 Light (Google Workspace Surface)
            Self::Light => Palette {
                bg: Color::from_rgb8(248, 250, 253),              // M3 Light Canvas
                sidebar: Color::from_rgb8(240, 244, 249),         // M3 Nav Rail
                surface: Color::from_rgb8(255, 255, 255),         // Pure White Card
                surface_high: Color::from_rgb8(233, 238, 246),    // Tonal Chip / Input
                surface_hover: Color::from_rgb8(225, 232, 242),
                recessed: Color::from_rgb8(243, 246, 251),
                border: Color::from_rgba8(15, 23, 42, 0.06),
                border_strong: Color::from_rgba8(15, 23, 42, 0.14),
                text: Color::from_rgb8(31, 31, 31),
                text_secondary: Color::from_rgb8(68, 71, 70),
                text_muted: Color::from_rgb8(116, 119, 117),
                accent: Color::from_rgb8(11, 87, 208),            // Google Blue 600
                accent_on_container: Color::from_rgb8(0, 29, 53),
                accent_container: Color::from_rgb8(194, 231, 255),
                green: Color::from_rgb8(20, 108, 46),             // Google Green 700
                green_on_container: Color::from_rgb8(7, 39, 17),
                green_container: Color::from_rgb8(196, 238, 208),
                amber: Color::from_rgb8(176, 96, 0),
                amber_container: Color::from_rgb8(254, 243, 199),
                red: Color::from_rgb8(179, 38, 30),
                red_container: Color::from_rgb8(249, 222, 220),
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
        ..Default::default()
    }
}

/// M3 Tonal Card: zero wireframe border, pure elevation contrast + generous 20px radius.
pub fn card_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.surface)),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 20.0.into(),
        },
        ..Default::default()
    }
}

pub fn hero_card_style(p: Palette, active: bool) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(if active {
            Color::from_rgba(p.green_container.r, p.green_container.g, p.green_container.b, 0.32)
        } else {
            p.surface
        })),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 22.0.into(),
        },
        ..Default::default()
    }
}

pub fn recessed_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.recessed)),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 14.0.into(),
        },
        ..Default::default()
    }
}

pub fn banner_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.amber_container)),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 18.0.into(),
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
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 999.0.into(),
        },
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
        background: Some(Background::Color(p.accent_container)),
        text_color: Some(p.accent_on_container),
        border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 14.0.into() },
        ..Default::default()
    }
}

/// M3 Expressive Squircle Outer Aura (radius 34px, zero hard stroke).
pub fn power_halo_style(p: Palette, active: bool, busy: bool) -> impl Fn(&Theme) -> container::Style {
    move |_| {
        let halo = if busy {
            p.amber_container
        } else if active {
            Color::from_rgba(p.green.r, p.green.g, p.green.b, 0.16)
        } else {
            p.surface_high
        };
        container::Style {
            background: Some(Background::Color(halo)),
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 34.0.into() },
            ..Default::default()
        }
    }
}

/// M3 Expressive Squircle Power FAB (radius 26px).
pub fn power_btn_style(p: Palette, active: bool, busy: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered);
        let (bg, fg) = if busy {
            (p.amber, Color::from_rgb8(24, 18, 8))
        } else if active {
            (p.green, Color::from_rgb8(7, 39, 17))
        } else if hovered {
            (p.accent, Color::from_rgb8(6, 46, 111))
        } else {
            (p.accent_container, p.accent_on_container)
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: fg,
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 26.0.into() },
            ..Default::default()
        }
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

/// M3 Full-Pill Navigation Drawer Item (`radius: 999px`).
pub fn nav_button_style(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if active {
                p.accent_container
            } else if hovered {
                Color::from_rgba(p.text.r, p.text.g, p.text.b, 0.06)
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
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 999.0.into() },
            ..Default::default()
        }
    }
}

/// M3 Filled Pill Primary Button (`radius: 999px`).
pub fn primary_btn_style(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = match status {
            button::Status::Hovered => Color::from_rgba(p.accent.r, p.accent.g, p.accent.b, 0.90),
            button::Status::Disabled => Color::from_rgba(p.accent.r, p.accent.g, p.accent.b, 0.45),
            _ => p.accent,
        };
        let fg = if p.bg.r < 0.2 { Color::from_rgb8(6, 46, 111) } else { Color::WHITE };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: fg,
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 999.0.into() },
            ..Default::default()
        }
    }
}

/// M3 Tonal Secondary Pill Button (`radius: 999px`, 0px border).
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
                p.accent_container
            } else if hovered {
                p.surface_high
            } else {
                Color::TRANSPARENT
            })),
            text_color: if active { p.accent_on_container } else { p.text_secondary },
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
            text_color: if active { p.accent_on_container } else { p.text },
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 18.0.into() },
            ..Default::default()
        }
    }
}

/// M3 Filled Tonal Input Field (zero harsh border until focused).
pub fn input_style(p: Palette) -> impl Fn(&Theme, text_input::Status) -> text_input::Style {
    move |_, status| {
        let focused = matches!(status, text_input::Status::Focused);
        text_input::Style {
            background: Background::Color(p.surface_high),
            border: Border {
                color: if focused { p.accent } else { Color::TRANSPARENT },
                width: if focused { 1.5 } else { 0.0 },
                radius: 14.0.into(),
            },
            icon: p.text_muted,
            placeholder: p.text_muted,
            value: p.text,
            selection: p.accent_container,
        }
    }
}
