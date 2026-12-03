use iced::widget::{button, container, text_input};
use iced::{Background, Border, Color, Theme};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppTheme {
    Dark,
    Light,
}

/// Bowel-inspired Broadsheet Editorial Palette (Warm Paper / Charcoal + Hairline Rules + Vermilion Signal).
#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub bg: Color,       // paper
    pub sidebar: Color,  // paper2 (masthead / secondary band)
    pub surface: Color,  // card
    pub surface_high: Color, // sheet
    pub surface_hover: Color,
    pub recessed: Color,
    pub border: Color,   // hair
    pub text: Color,     // ink
    pub text_secondary: Color, // ink2
    pub text_muted: Color,     // mute
    pub accent: Color,   // signal (vermilion / crimson)
    pub accent_on_container: Color,
    pub accent_container: Color,
    pub green: Color,    // good
    pub green_on_container: Color,
    pub green_container: Color,
    pub amber: Color,    // warn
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
            // Broadsheet Dark (Warm Charcoal + Cream Ink + Vermilion Signal)
            Self::Dark => Palette {
                bg: Color::from_rgb8(26, 24, 20),                 // #1a1814
                sidebar: Color::from_rgb8(32, 29, 24),            // #201d18
                surface: Color::from_rgb8(36, 33, 27),            // #24211b
                surface_high: Color::from_rgb8(42, 38, 31),       // #2a261f
                surface_hover: Color::from_rgba8(239, 230, 208, 0.06),
                recessed: Color::from_rgb8(22, 20, 17),
                border: Color::from_rgba8(239, 230, 208, 0.14),   // warm hairline
                text: Color::from_rgb8(239, 230, 208),            // #efe6d0
                text_secondary: Color::from_rgb8(205, 195, 171),  // #cdc3ab
                text_muted: Color::from_rgb8(143, 134, 112),      // #8f8670
                accent: Color::from_rgb8(224, 83, 63),            // #e0533f vermilion
                accent_on_container: Color::from_rgb8(255, 224, 218),
                accent_container: Color::from_rgba8(224, 83, 63, 0.18),
                green: Color::from_rgb8(111, 184, 122),           // #6fb87a sage
                green_on_container: Color::from_rgb8(212, 242, 216),
                green_container: Color::from_rgba8(111, 184, 122, 0.16),
                amber: Color::from_rgb8(226, 165, 64),            // #e2a540 ochre
                amber_container: Color::from_rgba8(226, 165, 64, 0.16),
                red: Color::from_rgb8(224, 83, 63),
                red_container: Color::from_rgba8(224, 83, 63, 0.18),
            },
            // Broadsheet Light (Warm Newsprint Paper + Deep Espresso Ink + Crimson Signal)
            Self::Light => Palette {
                bg: Color::from_rgb8(239, 231, 212),              // #efe7d4
                sidebar: Color::from_rgb8(231, 222, 200),         // #e7dec8
                surface: Color::from_rgb8(245, 238, 221),         // #f5eedd
                surface_high: Color::from_rgb8(248, 242, 228),    // #f8f2e4
                surface_hover: Color::from_rgba8(27, 23, 18, 0.05),
                recessed: Color::from_rgb8(232, 223, 202),
                border: Color::from_rgba8(27, 23, 18, 0.16),      // ink hairline
                text: Color::from_rgb8(27, 23, 18),               // #1b1712
                text_secondary: Color::from_rgb8(62, 55, 45),     // #3e372d
                text_muted: Color::from_rgb8(127, 116, 97),       // #7f7461
                accent: Color::from_rgb8(179, 38, 30),            // #b3261e crimson
                accent_on_container: Color::from_rgb8(120, 20, 15),
                accent_container: Color::from_rgba8(179, 38, 30, 0.13),
                green: Color::from_rgb8(47, 107, 58),             // #2f6b3a forest
                green_on_container: Color::from_rgb8(24, 66, 32),
                green_container: Color::from_rgba8(47, 107, 58, 0.14),
                amber: Color::from_rgb8(168, 112, 12),            // #a8700c
                amber_container: Color::from_rgba8(168, 112, 12, 0.14),
                red: Color::from_rgb8(179, 38, 30),
                red_container: Color::from_rgba8(179, 38, 30, 0.14),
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
        border: Border { color: p.border, width: 1.0, radius: 0.0.into() },
        ..Default::default()
    }
}

/// Editorial Broadsheet Card: crisp 1px hairline border, tight 4px corners, warm paper surface.
pub fn card_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.surface)),
        border: Border { color: p.border, width: 1.0, radius: 4.0.into() },
        ..Default::default()
    }
}

pub fn hero_card_style(p: Palette, active: bool) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.surface)),
        border: Border {
            color: if active {
                Color::from_rgba(p.green.r, p.green.g, p.green.b, 0.5)
            } else {
                p.border
            },
            width: 1.0,
            radius: 4.0.into(),
        },
        ..Default::default()
    }
}

pub fn recessed_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.recessed)),
        border: Border { color: p.border, width: 1.0, radius: 4.0.into() },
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
        border: Border { color: p.border, width: 1.0, radius: 4.0.into() },
        ..Default::default()
    }
}

pub fn badge_style(bg: Color, fg: Color) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(bg)),
        text_color: Some(fg),
        border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 3.0.into() },
        ..Default::default()
    }
}

pub fn logo_badge_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.accent)),
        text_color: Some(Color::WHITE),
        border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 3.0.into() },
        ..Default::default()
    }
}

pub fn switch_track_style(p: Palette, on: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, _| button::Style {
        background: Some(Background::Color(if on { p.accent } else { p.recessed })),
        border: Border { color: if on { p.accent } else { p.border }, width: 1.0, radius: 3.0.into() },
        ..Default::default()
    }
}

pub fn switch_knob_style() -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(Color::WHITE)),
        border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 2.0.into() },
        ..Default::default()
    }
}

/// Editorial Masthead Tab Button with crisp highlight.
pub fn nav_button_style(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if active {
                p.surface_high
            } else if hovered {
                p.surface_hover
            } else {
                Color::TRANSPARENT
            })),
            text_color: if active {
                p.accent
            } else if hovered {
                p.text
            } else {
                p.text_muted
            },
            border: Border {
                color: if active { p.accent } else { Color::TRANSPARENT },
                width: if active { 1.0 } else { 0.0 },
                radius: 4.0.into(),
            },
            ..Default::default()
        }
    }
}

/// Editorial Vermilion Primary Action Button.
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
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 4.0.into() },
            ..Default::default()
        }
    }
}

/// Editorial Ink-Outline Button.
pub fn secondary_btn_style(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if hovered { p.surface_hover } else { p.surface_high })),
            text_color: p.text,
            border: Border { color: p.border, width: 1.0, radius: 4.0.into() },
            ..Default::default()
        }
    }
}

pub fn seg_btn_style(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if active {
                p.text
            } else if hovered {
                p.surface_hover
            } else {
                Color::TRANSPARENT
            })),
            text_color: if active { p.bg } else { p.text_secondary },
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 3.0.into() },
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
            border: Border { color: p.red, width: 1.0, radius: 4.0.into() },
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
            text_color: if active { p.accent } else { p.text_secondary },
            border: Border {
                color: if active { p.accent } else { p.border },
                width: 1.0,
                radius: 4.0.into(),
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
            text_color: if on { p.green } else { p.text_secondary },
            border: Border {
                color: if on { p.green } else { p.border },
                width: 1.0,
                radius: 4.0.into(),
            },
            ..Default::default()
        }
    }
}

/// Editorial Power Seal Button (Vermilion when idle, Forest/Sage Green when connected).
pub fn power_seal_style(p: Palette, active: bool, busy: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered);
        let bg = if busy {
            p.amber
        } else if active {
            p.green
        } else if hovered {
            Color::from_rgba(p.accent.r, p.accent.g, p.accent.b, 0.88)
        } else {
            p.accent
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: Color::WHITE,
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 4.0.into() },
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
                radius: 4.0.into(),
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
                radius: 4.0.into(),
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
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 3.0.into() },
            ..Default::default()
        }
    }
}
