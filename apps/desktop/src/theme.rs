use iced::widget::{button, container, text_input};
use iced::{Background, Border, Color, Shadow, Theme, Vector};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppTheme {
    Light, // Default: Swiss Precision (Warm Alabaster + Titanium + Jade + International Orange)
    Dark,  // Optional: Dark Matte Instrument
}

/// Swiss Precision Design System (Braun / Teenage Engineering / Leica aesthetic).
#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub chrome: Color,        // Top brushed titanium window bar
    pub bg: Color,            // Warm matte alabaster canvas (#F3F2EE)
    pub surface: Color,       // Tactile raised white module (#FAF9F6)
    pub surface_high: Color,  // Subtle pill / control fill (#EAE8E2)
    pub surface_hover: Color, // Gentle hover lift
    pub recessed: Color,      // Recessed groove / search well (#E5E3DC)
    pub border: Color,        // Ultra-subtle edge highlight
    pub shadow: Color,        // Soft diffused elevation shadow
    pub text: Color,          // Matte charcoal ink (#18181B)
    pub text_secondary: Color,
    pub text_muted: Color,
    pub ink_pill: Color,      // Dark charcoal active pill (#1F2024)
    pub ink_pill_text: Color, // Crisp white text on dark pill
    pub jade: Color,          // Signal Jade Green (#10B981)
    pub jade_soft: Color,     // Soft jade pill background
    pub jade_ink: Color,
    pub orange: Color,        // International Vermilion Orange (#FF4F17)
    pub orange_soft: Color,
    pub amber: Color,
    pub amber_soft: Color,
    pub red: Color,
    pub red_soft: Color,
}

impl AppTheme {
    pub fn iced_theme(self) -> Theme {
        match self {
            Self::Light => Theme::Light,
            Self::Dark => Theme::Dark,
        }
    }

    pub fn palette(self) -> Palette {
        match self {
            Self::Light => Palette {
                chrome: Color::from_rgb8(216, 213, 205),          // #D8D5CD brushed titanium
                bg: Color::from_rgb8(243, 242, 238),              // #F3F2EE warm alabaster
                surface: Color::from_rgb8(251, 250, 247),         // #FBFAF7 tactile raised white
                surface_high: Color::from_rgb8(233, 231, 225),    // #E9E7E1
                surface_hover: Color::from_rgb8(224, 222, 215),   // #E0DED7
                recessed: Color::from_rgb8(229, 227, 220),        // #E5E3DC
                border: Color::from_rgba8(24, 24, 27, 0.07),
                shadow: Color::from_rgba8(24, 24, 27, 0.085),
                text: Color::from_rgb8(24, 24, 27),               // #18181B matte charcoal
                text_secondary: Color::from_rgb8(82, 82, 91),     // #52525B
                text_muted: Color::from_rgb8(136, 136, 144),      // #888890
                ink_pill: Color::from_rgb8(28, 29, 32),           // #1C1D20
                ink_pill_text: Color::from_rgb8(250, 250, 249),
                jade: Color::from_rgb8(16, 185, 129),             // #10B981
                jade_soft: Color::from_rgba8(16, 185, 129, 0.16),
                jade_ink: Color::from_rgb8(6, 95, 70),
                orange: Color::from_rgb8(255, 79, 23),            // #FF4F17 International Orange
                orange_soft: Color::from_rgba8(255, 79, 23, 0.14),
                amber: Color::from_rgb8(217, 119, 6),
                amber_soft: Color::from_rgba8(245, 158, 11, 0.15),
                red: Color::from_rgb8(220, 38, 38),
                red_soft: Color::from_rgba8(239, 68, 68, 0.13),
            },
            Self::Dark => Palette {
                chrome: Color::from_rgb8(24, 25, 29),
                bg: Color::from_rgb8(18, 19, 22),
                surface: Color::from_rgb8(28, 30, 35),
                surface_high: Color::from_rgb8(39, 41, 48),
                surface_hover: Color::from_rgb8(48, 51, 60),
                recessed: Color::from_rgb8(22, 23, 27),
                border: Color::from_rgba8(255, 255, 255, 0.06),
                shadow: Color::from_rgba8(0, 0, 0, 0.28),
                text: Color::from_rgb8(242, 242, 244),
                text_secondary: Color::from_rgb8(166, 168, 176),
                text_muted: Color::from_rgb8(112, 115, 124),
                ink_pill: Color::from_rgb8(240, 240, 242),
                ink_pill_text: Color::from_rgb8(18, 19, 22),
                jade: Color::from_rgb8(22, 201, 142),
                jade_soft: Color::from_rgba8(22, 201, 142, 0.18),
                jade_ink: Color::from_rgb8(167, 243, 208),
                orange: Color::from_rgb8(255, 92, 38),
                orange_soft: Color::from_rgba8(255, 92, 38, 0.18),
                amber: Color::from_rgb8(245, 183, 66),
                amber_soft: Color::from_rgba8(245, 183, 66, 0.16),
                red: Color::from_rgb8(248, 113, 113),
                red_soft: Color::from_rgba8(239, 68, 68, 0.18),
            },
        }
    }
}

pub fn chrome_bar_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.chrome)),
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

pub fn sidebar_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.bg)),
        ..Default::default()
    }
}

/// Tactile raised Swiss module card with soft diffused drop shadow (zero harsh wireframe!).
pub fn card_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.surface)),
        border: Border { color: p.border, width: 0.8, radius: 14.0.into() },
        shadow: Shadow {
            color: p.shadow,
            offset: Vector::new(0.0, 2.5),
            blur_radius: 10.0,
        },
        ..Default::default()
    }
}

pub fn setup_banner_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.amber_soft)),
        border: Border {
            color: Color::from_rgba(p.amber.r, p.amber.g, p.amber.b, 0.30),
            width: 1.0,
            radius: 12.0.into(),
        },
        ..Default::default()
    }
}

pub fn palette_modal_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.surface)),
        border: Border { color: p.border, width: 1.0, radius: 16.0.into() },
        shadow: Shadow {
            color: Color::from_rgba(0.0, 0.0, 0.0, 0.22),
            offset: Vector::new(0.0, 12.0),
            blur_radius: 32.0,
        },
        ..Default::default()
    }
}

pub fn recessed_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.recessed)),
        border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 10.0.into() },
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

/// Top navigation text tab (active has bold charcoal + tiny orange dot rendered below).
pub fn top_tab_btn_style(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(Color::TRANSPARENT)),
            text_color: if active {
                p.text
            } else if hovered {
                p.text
            } else {
                p.text_secondary
            },
            border: Border::default(),
            ..Default::default()
        }
    }
}

/// Recessed search trigger pill in top bar
pub fn cmd_trigger_style(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if hovered { p.surface_hover } else { p.recessed })),
            text_color: if hovered { p.text } else { p.text_muted },
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 999.0.into() },
            ..Default::default()
        }
    }
}

/// Jade Green primary CTA (matches "自动选最快" button in Nodes mockup)
pub fn primary_btn_style(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = match status {
            button::Status::Hovered => Color::from_rgba(p.jade.r, p.jade.g, p.jade.b, 0.88),
            button::Status::Disabled => Color::from_rgba(p.jade.r, p.jade.g, p.jade.b, 0.45),
            _ => p.jade,
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: Color::WHITE,
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 9.0.into() },
            shadow: Shadow {
                color: Color::from_rgba(p.jade.r, p.jade.g, p.jade.b, 0.25),
                offset: Vector::new(0.0, 2.0),
                blur_radius: 6.0,
            },
            ..Default::default()
        }
    }
}

/// Tactile raised white secondary button (matches "全部测速", "导入订阅", "仅看活跃")
pub fn secondary_btn_style(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if hovered { p.surface_high } else { p.surface })),
            text_color: p.text,
            border: Border { color: p.border, width: 1.0, radius: 9.0.into() },
            shadow: Shadow {
                color: p.shadow,
                offset: Vector::new(0.0, 1.5),
                blur_radius: 4.0,
            },
            ..Default::default()
        }
    }
}

/// Dark charcoal active segmented pill (matches "实时连接", "常规", "全部")
pub fn seg_btn_style(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if active {
                p.ink_pill
            } else if hovered {
                p.surface_hover
            } else {
                Color::TRANSPARENT
            })),
            text_color: if active { p.ink_pill_text } else { p.text_secondary },
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 999.0.into() },
            ..Default::default()
        }
    }
}

/// Raised white active segmented pill (matches Settings "浅色仪表" / "1.1.1.1")
pub fn seg_raised_btn_style(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if active {
                p.surface
            } else if hovered {
                p.surface_hover
            } else {
                Color::TRANSPARENT
            })),
            text_color: if active { p.text } else { p.text_secondary },
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 999.0.into() },
            shadow: if active {
                Shadow {
                    color: p.shadow,
                    offset: Vector::new(0.0, 1.5),
                    blur_radius: 5.0,
                }
            } else {
                Shadow::default()
            },
            ..Default::default()
        }
    }
}

pub fn danger_btn_style(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if hovered {
                Color::from_rgba(p.red.r, p.red.g, p.red.b, 0.22)
            } else {
                p.red_soft
            })),
            text_color: p.red,
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 9.0.into() },
            ..Default::default()
        }
    }
}

pub fn pill_btn_style(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if active {
                p.ink_pill
            } else if hovered {
                p.surface_hover
            } else {
                p.surface_high
            })),
            text_color: if active { p.ink_pill_text } else { p.text_secondary },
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
                p.surface
            } else if hovered {
                p.surface_high
            } else {
                p.surface
            })),
            text_color: p.text,
            border: Border {
                color: if active {
                    Color::from_rgba(p.jade.r, p.jade.g, p.jade.b, 0.45)
                } else {
                    p.border
                },
                width: if active { 1.2 } else { 0.8 },
                radius: 10.0.into(),
            },
            shadow: Shadow {
                color: p.shadow,
                offset: Vector::new(0.0, 1.5),
                blur_radius: 5.0,
            },
            ..Default::default()
        }
    }
}

pub fn node_card_btn_style(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: Some(Background::Color(if hovered && !active {
                p.bg
            } else {
                p.surface
            })),
            text_color: p.text,
            border: Border {
                color: if active { p.jade } else { p.border },
                width: if active { 1.4 } else { 0.8 },
                radius: 14.0.into(),
            },
            shadow: Shadow {
                color: p.shadow,
                offset: Vector::new(0.0, 2.5),
                blur_radius: 10.0,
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
                color: if focused { p.jade } else { Color::TRANSPARENT },
                width: if focused { 1.5 } else { 0.0 },
                radius: 999.0.into(),
            },
            icon: p.text_muted,
            placeholder: p.text_muted,
            value: p.text,
            selection: p.jade_soft,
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
                Color::from_rgba(0.0, 0.0, 0.0, 0.08)
            } else {
                Color::TRANSPARENT
            })),
            text_color: if hovered && close { Color::WHITE } else { p.text_secondary },
            border: Border { color: Color::TRANSPARENT, width: 0.0, radius: 4.0.into() },
            ..Default::default()
        }
    }
}
