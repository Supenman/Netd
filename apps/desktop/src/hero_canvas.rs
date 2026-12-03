use iced::mouse;
use iced::widget::canvas::{self, Frame, Geometry, Path, Stroke, Text};
use iced::{Color, Font, Point, Rectangle, Renderer, Theme};

use crate::theme::Palette;

const LAND_COLS: usize = 120;
const LAND_ROWS: usize = 54;
const LAND_MASK: &[u8] = &[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0xff, 0xff, 0xff, 0x3f, 0x80, 0x1f, 0x00, 0x00, 0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf8, 0xff, 0xf3, 0xff, 0x3f, 0x00, 0x02, 0x80, 0x07, 0xfe, 0x03, 0x2c, 0x00, 0x00, 0x00, 0xfc, 0xfd, 0x07, 0xfe, 0x1f, 0x00, 0x00, 0x60, 0xc8, 0xff, 0x7f, 0x3c, 0x00, 0xe0, 0xbf, 0xff, 0xfb, 0x3f, 0xfe, 0x1f, 0x00, 0xfc, 0x60, 0xff, 0xff, 0xff, 0xff, 0xef, 0xf7, 0xff, 0xff, 0xff, 0x7d, 0xfc, 0x71, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0x7f, 0x7c, 0x70, 0xc0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xf0, 0xff, 0xff, 0x1f, 0x5e, 0x38, 0x00, 0xe0, 0xfb, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f, 0xc0, 0xe1, 0xff, 0x3f, 0xfe, 0x00, 0x00, 0xe4, 0xfb, 0xff, 0xff, 0xff, 0xff, 0x47, 0x07, 0x60, 0x00, 0xff, 0xff, 0xff, 0x01, 0x00, 0xce, 0xff, 0xff, 0xff, 0xff, 0xff, 0x8f, 0x03, 0x00, 0x80, 0xfe, 0xff, 0xff, 0x03, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x0f, 0x01, 0x00, 0x00, 0xfe, 0xff, 0xff, 0x03, 0x00, 0xfc, 0xff, 0xff, 0xff, 0xff, 0xff, 0x0f, 0x00, 0x00, 0x00, 0xfc, 0xff, 0xff, 0x02, 0x00, 0xf8, 0xff, 0xff, 0xff, 0xff, 0xff, 0x0b, 0x00, 0x00, 0x00, 0xfc, 0xff, 0x1f, 0x00, 0x00, 0xfe, 0x3f, 0xee, 0xff, 0xff, 0xff, 0x1d, 0x00, 0x00, 0x00, 0xfc, 0xff, 0x0f, 0x00, 0x00, 0x4e, 0xff, 0xff, 0xff, 0xff, 0x7f, 0x04, 0x00, 0x00, 0x00, 0xf8, 0xff, 0x07, 0x00, 0x00, 0xfe, 0xf9, 0xff, 0xff, 0xff, 0x7f, 0x06, 0x00, 0x00, 0x00, 0xf8, 0xff, 0x07, 0x00, 0x00, 0xfe, 0xc0, 0xff, 0xff, 0xff, 0xcf, 0x07, 0x00, 0x00, 0x00, 0xe0, 0xff, 0x01, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0x9f, 0x00, 0x00, 0x00, 0x00, 0xe0, 0x0f, 0x01, 0x00, 0x80, 0xff, 0xff, 0xff, 0xff, 0xff, 0x1f, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x0f, 0x03, 0x00, 0x80, 0xff, 0xff, 0xff, 0xff, 0xff, 0x1f, 0x00, 0x00, 0xc0, 0x00, 0x00, 0xcf, 0x07, 0x00, 0xc0, 0xff, 0xff, 0xfe, 0xf8, 0xff, 0x17, 0x00, 0x00, 0x00, 0x01, 0x00, 0x7f, 0x3c, 0x00, 0xc0, 0xff, 0xff, 0x7f, 0xf0, 0xf9, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfc, 0x00, 0x00, 0xc0, 0xff, 0xff, 0x3f, 0xf0, 0xf8, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe0, 0x00, 0x00, 0xc0, 0xff, 0xff, 0x0f, 0x70, 0xf0, 0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0xff, 0x00, 0x80, 0xff, 0xff, 0x1f, 0x60, 0xd0, 0x38, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0x01, 0x80, 0xff, 0xff, 0x1f, 0x40, 0x20, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfc, 0x07, 0x00, 0xea, 0xff, 0x0f, 0x00, 0x78, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfe, 0x07, 0x00, 0x80, 0xff, 0x07, 0x00, 0x70, 0x7f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfe, 0x3f, 0x00, 0xc0, 0xff, 0x03, 0x00, 0x60, 0x9f, 0x47, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0x00, 0x80, 0xff, 0x01, 0x00, 0x40, 0x18, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfe, 0xff, 0x01, 0x00, 0xff, 0x01, 0x00, 0x80, 0x5f, 0x3c, 0x03, 0x00, 0x00, 0x00, 0x00, 0xfe, 0xff, 0x00, 0x00, 0xff, 0x03, 0x00, 0x00, 0x20, 0x29, 0x02, 0x00, 0x00, 0x00, 0x00, 0xfc, 0x7f, 0x00, 0x00, 0xff, 0x13, 0x00, 0x00, 0xc0, 0x1b, 0x08, 0x00, 0x00, 0x00, 0x00, 0xf8, 0x7f, 0x00, 0x80, 0xff, 0x1d, 0x00, 0x00, 0xf0, 0x1f, 0x88, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x7f, 0x00, 0x00, 0xff, 0x0c, 0x00, 0x00, 0xf8, 0x3f, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x3f, 0x00, 0x00, 0xff, 0x0c, 0x00, 0x00, 0xfe, 0x7f, 0x08, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x0f, 0x00, 0x00, 0x7f, 0x0c, 0x00, 0x00, 0xfe, 0x7f, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x0f, 0x00, 0x00, 0x7e, 0x00, 0x00, 0x00, 0xfc, 0x7f, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x07, 0x00, 0x00, 0x3c, 0x00, 0x00, 0x00, 0xfc, 0x7f, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf8, 0x03, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x0c, 0x3e, 0x20, 0x00, 0x00, 0x00, 0x00, 0xf8, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3c, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x60, 0x00, 0x00, 0x00, 0x00, 0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x30, 0x00, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x60, 0x00, 0x00, 0x00, 0x80, 0xfc, 0xc7, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x04, 0xf8, 0x00, 0x00, 0xff, 0xff, 0xff, 0xf7, 0xff, 0xff, 0xff, 0x1f];

fn is_land(col: usize, row: usize) -> bool {
    if col >= LAND_COLS || row >= LAND_ROWS {
        return false;
    }
    let idx = row * LAND_COLS + col;
    (LAND_MASK[idx >> 3] >> (idx & 7)) & 1 == 1
}

/// Maps (lon in degrees [-180..180], lat in degrees [-66..87]) onto a Pacific-centered
/// East-Asia -> North-America viewport (lon 65E .. 255E / -105W, lat 62N .. -18S).
fn project(lon_deg: f32, lat_deg: f32, w: f32, h: f32) -> Point {
    let lon_e = if lon_deg < 0.0 { lon_deg + 360.0 } else { lon_deg };
    let x = ((lon_e - 65.0) / 195.0) * w;
    let y = ((62.0 - lat_deg) / 82.0) * h;
    Point::new(x, y)
}

struct HubSpec {
    region: &'static str,
    city: &'static str,
    lon: f32,
    lat: f32,
    color_idx: u8,
}

const HUBS: [HubSpec; 5] = [
    HubSpec { region: "香港", city: "香港", lon: 114.1, lat: 22.3, color_idx: 1 },
    HubSpec { region: "台湾", city: "台北", lon: 121.5, lat: 25.0, color_idx: 3 },
    HubSpec { region: "日本", city: "东京", lon: 139.7, lat: 35.7, color_idx: 2 },
    HubSpec { region: "新加坡", city: "新加坡", lon: 103.8, lat: 1.3, color_idx: 3 },
    HubSpec { region: "美国", city: "洛杉矶", lon: -118.2, lat: 34.0, color_idx: 0 },
];

fn hub_color(p: &Palette, idx: u8) -> Color {
    match idx {
        0 => p.route_ai,
        1 => p.route_media,
        2 => p.route_dev,
        _ => p.route_other,
    }
}

pub struct RouteMapCanvas<Message> {
    pub active: bool,
    pub active_region: String,
    pub filtered_region: Option<String>,
    pub available_regions: Vec<String>,
    pub throughput_bps: f32,
    pub pulse: f32,
    pub palette: Palette,
    pub on_region_click: fn(String) -> Message,
}

impl<Message> RouteMapCanvas<Message> {
    fn hit_test(&self, pos: Point, bounds: Rectangle) -> Option<String> {
        let w = bounds.width;
        let h = bounds.height;
        if w < 80.0 || h < 80.0 {
            return None;
        }
        for (idx, hub) in HUBS.iter().enumerate() {
            let is_target = self.active_region == hub.region;
            let has_region = self.available_regions.iter().any(|r| r == hub.region);
            if !is_target && !has_region && idx > 2 {
                continue;
            }
            let pt = project(hub.lon, hub.lat, w, h);
            let dx = pos.x - pt.x;
            let dy = pos.y - pt.y;
            if dx * dx + dy * dy <= 24.0 * 24.0 {
                return Some(hub.region.to_owned());
            }
        }
        let origin = project(116.4, 31.2, w, h);
        let dx = pos.x - origin.x;
        let dy = pos.y - origin.y;
        if dx * dx + dy * dy <= 20.0 * 20.0 {
            return Some(String::new()); // "" clears region filter
        }
        None
    }
}

impl<Message> canvas::Program<Message> for RouteMapCanvas<Message> {
    type State = Option<String>;

    fn update(
        &self,
        state: &mut Self::State,
        event: canvas::Event,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> (canvas::event::Status, Option<Message>) {
        let Some(pos) = cursor.position_in(bounds) else {
            if state.is_some() {
                *state = None;
            }
            return (canvas::event::Status::Ignored, None);
        };

        match event {
            canvas::Event::Mouse(mouse::Event::CursorMoved { .. }) => {
                let hit = self.hit_test(pos, bounds);
                if *state != hit {
                    *state = hit;
                }
                (canvas::event::Status::Ignored, None)
            }
            canvas::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)) => {
                if let Some(region) = self.hit_test(pos, bounds) {
                    return (
                        canvas::event::Status::Captured,
                        Some((self.on_region_click)(region)),
                    );
                }
                (canvas::event::Status::Ignored, None)
            }
            _ => (canvas::event::Status::Ignored, None),
        }
    }

    fn mouse_interaction(
        &self,
        state: &Self::State,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> mouse::Interaction {
        if cursor.is_over(bounds) && state.is_some() {
            mouse::Interaction::Pointer
        } else {
            mouse::Interaction::default()
        }
    }

    fn draw(
        &self,
        state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let w = bounds.width;
        let h = bounds.height;
        if w < 80.0 || h < 80.0 {
            return vec![frame.into_geometry()];
        }

        // 1. Natural Earth 1:110m dotted continent grid
        let land_color = Color::from_rgba(self.palette.text.r, self.palette.text.g, self.palette.text.b, 0.14);
        for row in 0..LAND_ROWS {
            let lat = 88.5 - (row as f32 * 3.0);
            if !(-18.0..=62.0).contains(&lat) {
                continue;
            }
            for col in 0..LAND_COLS {
                if !is_land(col, row) {
                    continue;
                }
                let lon = -178.5 + (col as f32 * 3.0);
                let lon_e = if lon < 0.0 { lon + 360.0 } else { lon };
                if (65.0..=260.0).contains(&lon_e) {
                    let pt = project(lon, lat, w, h);
                    frame.fill(&Path::circle(pt, 1.35), land_color);
                }
            }
        }

        // 2. Origin: "你" (East Asia)
        let origin = project(116.4, 31.2, w, h);
        let sans = Font::with_name("Microsoft YaHei UI");
        let load_factor = (self.throughput_bps / 524_288.0).clamp(0.0, 1.0); // saturates around 512 KB/s

        // 3. Interactive flight arcs & hubs
        for (idx, hub) in HUBS.iter().enumerate() {
            let is_target = self.active_region == hub.region;
            let is_filtered = self.filtered_region.as_deref() == Some(hub.region);
            let is_hovered = state.as_deref() == Some(hub.region);
            let has_region = self.available_regions.iter().any(|r| r == hub.region);
            if !is_target && !has_region && idx > 2 {
                continue;
            }

            let color = hub_color(&self.palette, hub.color_idx);
            let dst = project(hub.lon, hub.lat, w, h);
            let ctrl_x = (origin.x + dst.x) * 0.5;
            let lift = ((dst.x - origin.x).abs() * 0.24).max(22.0);
            let ctrl_y = origin.y.min(dst.y) - lift;
            let ctrl = Point::new(ctrl_x, ctrl_y);

            let arc = Path::new(|b| {
                b.move_to(origin);
                b.quadratic_curve_to(ctrl, dst);
            });

            let alpha = if is_hovered || is_filtered {
                0.96
            } else if is_target && self.active {
                0.90
            } else if is_target {
                0.62
            } else if self.active {
                0.42
            } else {
                0.22
            };

            let width = if is_target && self.active {
                2.0 + load_factor * 2.2
            } else if is_hovered || is_filtered {
                2.6
            } else if is_target {
                2.0
            } else {
                1.35
            };

            frame.stroke(
                &arc,
                Stroke::default()
                    .with_color(Color::from_rgba(color.r, color.g, color.b, alpha))
                    .with_width(width),
            );

            // Animated glowing packet(s) traveling along bezier when connected
            if self.active && (is_target || has_region) {
                let speed_mult = if is_target { 1.0 + load_factor * 0.9 } else { 1.0 };
                let t = (self.pulse * speed_mult + idx as f32 * 0.21).fract();
                let u = 1.0 - t;
                let px = u * u * origin.x + 2.0 * u * t * ctrl.x + t * t * dst.x;
                let py = u * u * origin.y + 2.0 * u * t * ctrl.y + t * t * dst.y;
                frame.fill(
                    &Path::circle(Point::new(px, py), 5.8 + load_factor * 2.0),
                    Color::from_rgba(color.r, color.g, color.b, 0.30),
                );
                frame.fill(&Path::circle(Point::new(px, py), 2.8), Color::WHITE);
            }

            // Hover / Filter luminous ring around hub
            if is_hovered || is_filtered {
                frame.fill(
                    &Path::circle(dst, 12.5),
                    Color::from_rgba(self.palette.lime.r, self.palette.lime.g, self.palette.lime.b, 0.18),
                );
            }

            // Hub circle + city label
            let hub_r = if is_hovered || is_filtered { 5.0 } else { 4.0 };
            frame.fill(&Path::circle(dst, hub_r), self.palette.bg);
            frame.stroke(
                &Path::circle(dst, hub_r),
                Stroke::default()
                    .with_color(if is_filtered {
                        self.palette.lime
                    } else if is_target || is_hovered {
                        Color::WHITE
                    } else {
                        color
                    })
                    .with_width(if is_target || is_hovered || is_filtered { 2.2 } else { 1.5 }),
            );
            frame.fill_text(Text {
                content: if is_hovered {
                    format!("{} · 点击筛选", hub.city)
                } else {
                    hub.city.to_owned()
                },
                position: Point::new(dst.x + 8.0, dst.y - 7.0),
                color: if is_filtered {
                    self.palette.lime
                } else if is_target || is_hovered {
                    self.palette.text
                } else {
                    self.palette.text_secondary
                },
                size: if is_hovered || is_filtered { 12.0 } else { 11.5 }.into(),
                font: sans,
                ..Text::default()
            });
        }

        // Origin "你" breathing sonar ring when connected
        if self.active {
            let ring_r = 8.0 + self.pulse * 14.0;
            let ring_a = (1.0 - self.pulse) * 0.32;
            frame.stroke(
                &Path::circle(origin, ring_r),
                Stroke::default()
                    .with_color(Color::from_rgba(self.palette.lime.r, self.palette.lime.g, self.palette.lime.b, ring_a))
                    .with_width(1.4),
            );
        }
        let origin_hovered = state.as_deref() == Some("");
        frame.fill(
            &Path::circle(origin, if origin_hovered { 13.0 } else { 10.5 }),
            Color::from_rgba(self.palette.text.r, self.palette.text.g, self.palette.text.b, 0.14),
        );
        frame.fill(&Path::circle(origin, 4.2), Color::WHITE);
        frame.fill_text(Text {
            content: if origin_hovered && self.filtered_region.is_some() {
                "你 · 清除筛选".to_owned()
            } else {
                "你".to_owned()
            },
            position: Point::new(origin.x + 12.0, origin.y - 6.0),
            color: self.palette.text,
            size: 12.0.into(),
            font: sans,
            ..Text::default()
        });

        // Bottom-right Route Legend
        let legend = [
            ("AI 服务", self.palette.route_ai),
            ("流媒体", self.palette.route_media),
            ("开发", self.palette.route_dev),
            ("其他流量", self.palette.route_other),
        ];
        for (i, (label, col)) in legend.iter().enumerate() {
            let y = h - 72.0 + i as f32 * 16.0;
            let x_text = w - 68.0;
            frame.fill_text(Text {
                content: (*label).to_owned(),
                position: Point::new(x_text, y),
                color: self.palette.text_muted,
                size: 10.5.into(),
                font: sans,
                ..Text::default()
            });
            let line = Path::line(Point::new(w - 22.0, y + 7.0), Point::new(w - 10.0, y + 7.0));
            frame.stroke(&line, Stroke::default().with_color(*col).with_width(2.0));
        }

        vec![frame.into_geometry()]
    }
}

/// Real 10-probe rolling latency history bars (zero fake waves).
/// Each bar reflects an actual measured latency sample or timeout.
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
        let gap = 3.0f32;
        let h = bounds.height;
        let dim = Color::from_rgba(self.palette.text.r, self.palette.text.g, self.palette.text.b, 0.16);

        let offset = bar_count.saturating_sub(self.history.len());
        for i in 0..bar_count {
            let x = i as f32 * (bar_w + gap);
            if i < offset {
                // Unmeasured slot: subtle baseline dot
                frame.fill_rectangle(Point::new(x, h - 2.5), iced::Size::new(bar_w, 2.5), dim);
                continue;
            }
            let sample = self.history[i - offset];
            match sample {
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
                    frame.fill_rectangle(Point::new(x, h - bh), iced::Size::new(bar_w, bh), col);
                }
                None => {
                    // Timeout probe: crisp red warning notch
                    frame.fill_rectangle(
                        Point::new(x, h - 4.0),
                        iced::Size::new(bar_w, 4.0),
                        Color::from_rgba(self.palette.red.r, self.palette.red.g, self.palette.red.b, 0.85),
                    );
                }
            }
        }
        vec![frame.into_geometry()]
    }
}
