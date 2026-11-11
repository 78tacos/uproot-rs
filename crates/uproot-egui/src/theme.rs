//! Colours, fonts and widget looks, matching the WPF window's palette in both themes.
//!
//! The label tones are the part that needs care: a chip has to stay legible and keep its meaning
//! in both themes, so each tone pairs a pale tint with a saturated foreground rather than simply
//! inverting the dark values. Critical stays a filled red with white text in both.

use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, Stroke, TextStyle, Theme,
    ThemePreference, Visuals,
};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Neutral,
    Info,
    Success,
    Warning,
    Danger,
    Critical,
}

#[derive(Clone, Copy, Debug)]
pub struct Palette {
    pub surface: Color32,
    pub surface_panel: Color32,
    pub surface_row: Color32,
    pub row_hover: Color32,
    pub row_selected: Color32,
    pub divider: Color32,
    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub text_muted: Color32,
    pub accent: Color32,
    pub accent_hover: Color32,
    pub accent_pressed: Color32,
    pub on_accent: Color32,
    tones: [(Color32, Color32); 6],
    pub scroll_thumb: Color32,
    pub row_action_bg: Color32,
    pub row_action_border: Color32,
    pub cta_bg: Color32,
    pub cta_border: Color32,
    pub cta_hover: Color32,
    pub cta_pressed: Color32,
}

const fn rgb(hex: u32) -> Color32 {
    Color32::from_rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

pub const LIGHT: Palette = Palette {
    surface: rgb(0xF4F6F9),
    surface_panel: rgb(0xFFFFFF),
    surface_row: rgb(0xFFFFFF),
    row_hover: rgb(0xEDF0F5),
    row_selected: rgb(0xDDE8FA),
    divider: rgb(0xD8DDE5),
    text_primary: rgb(0x171A1F),
    text_secondary: rgb(0x464D5B),
    text_muted: rgb(0x6F7788),
    accent: rgb(0x2A66D6),
    accent_hover: rgb(0x3A76E6),
    accent_pressed: rgb(0x2054B4),
    on_accent: rgb(0xFFFFFF),
    tones: [
        (rgb(0xE8EBF0), rgb(0x4A5160)),
        (rgb(0xDCE8FB), rgb(0x184C9F)),
        (rgb(0xDAF1E1), rgb(0x15602C)),
        (rgb(0xFAEBD3), rgb(0x7D5104)),
        (rgb(0xFBDEDC), rgb(0x9C1F1A)),
        (rgb(0xC0332B), rgb(0xFFFFFF)),
    ],
    scroll_thumb: rgb(0xC0C7D2),
    row_action_bg: rgb(0xEEF1F6),
    row_action_border: rgb(0xCFD6E0),
    cta_bg: rgb(0x1C7038),
    cta_border: rgb(0x15602E),
    cta_hover: rgb(0x238344),
    cta_pressed: rgb(0x155A2C),
};

pub const DARK: Palette = Palette {
    surface: rgb(0x16181D),
    surface_panel: rgb(0x1B1E24),
    surface_row: rgb(0x20242C),
    row_hover: rgb(0x272C36),
    row_selected: rgb(0x2F3644),
    divider: rgb(0x2C313B),
    text_primary: rgb(0xE8EAF0),
    text_secondary: rgb(0x9AA2B1),
    text_muted: rgb(0x6C7488),
    accent: rgb(0x5B8DEF),
    accent_hover: rgb(0x6E9BF2),
    accent_pressed: rgb(0x4A7BD8),
    on_accent: rgb(0xFFFFFF),
    tones: [
        (rgb(0x2A2F39), rgb(0xAEB6C4)),
        (rgb(0x1E3352), rgb(0x8FB8F5)),
        (rgb(0x16371F), rgb(0x77D58F)),
        (rgb(0x43320F), rgb(0xE8B65C)),
        (rgb(0x4A1E1E), rgb(0xF2857F)),
        (rgb(0xB3261E), rgb(0xFFE9E7)),
    ],
    scroll_thumb: rgb(0x3A4150),
    row_action_bg: rgb(0x323947),
    row_action_border: rgb(0x424B5C),
    cta_bg: rgb(0x1F7A3D),
    cta_border: rgb(0x2E9E52),
    cta_hover: rgb(0x268C49),
    cta_pressed: rgb(0x1A6633),
};

impl Palette {
    pub fn of(ui: &egui::Ui) -> &'static Palette {
        if ui.visuals().dark_mode { &DARK } else { &LIGHT }
    }

    pub fn tone(&self, tone: Tone) -> (Color32, Color32) {
        self.tones[tone as usize]
    }
}

/// The semibold face, used for headings and names.
pub fn semibold() -> FontFamily {
    FontFamily::Name("semibold".into())
}

pub fn mono() -> FontFamily {
    FontFamily::Monospace
}

pub const H1: f32 = 20.0;
pub const H2: f32 = 14.0;
pub const BODY: f32 = 13.0;
pub const CAPTION: f32 = 12.0;

/// Segoe UI from the Windows fonts folder, with egui's own fonts behind it for anything it lacks.
fn fonts() -> FontDefinitions {
    let mut fonts = FontDefinitions::default();
    let defaults = fonts.families[&FontFamily::Proportional].clone();
    let folder = std::env::var("WINDIR").map(|w| format!(r"{w}\Fonts")).unwrap_or_else(|_| r"C:\Windows\Fonts".into());

    let mut load = |name: &str, files: &[&str]| -> Option<String> {
        let bytes = files.iter().find_map(|f| std::fs::read(format!(r"{folder}\{f}")).ok())?;
        fonts.font_data.insert(name.into(), Arc::new(FontData::from_owned(bytes)));
        Some(name.to_string())
    };

    let regular = load("segoe", &["segoeui.ttf"]);
    let bold = load("segoe-semibold", &["seguisb.ttf", "segoeuib.ttf"]).or_else(|| regular.clone());
    let mono = load("mono", &["CascadiaMono.ttf", "consola.ttf"]);
    let symbols = load("symbols", &["seguisym.ttf"]);

    let family = |first: Option<String>| -> Vec<String> {
        first.into_iter().chain(symbols.clone()).chain(defaults.iter().cloned()).collect()
    };
    fonts.families.insert(FontFamily::Proportional, family(regular));
    fonts.families.insert(semibold(), family(bold));
    if let Some(mono) = mono {
        fonts.families.entry(FontFamily::Monospace).or_default().insert(0, mono);
    }

    fonts
}

fn visuals(palette: &Palette, dark: bool) -> Visuals {
    let mut v = if dark { Visuals::dark() } else { Visuals::light() };
    let radius = CornerRadius::same(6);

    v.panel_fill = palette.surface;
    v.window_fill = palette.surface_panel;
    v.extreme_bg_color = palette.surface_row;
    v.faint_bg_color = palette.row_hover;
    v.window_stroke = Stroke::new(1.0, palette.divider);
    v.window_corner_radius = CornerRadius::same(8);
    v.menu_corner_radius = CornerRadius::same(6);
    v.hyperlink_color = palette.accent;
    // egui outlines a focused text box with the selection stroke, and shows selected items in a
    // list in its colour on the selection fill: an accent outline, and accent text on a pale fill.
    v.selection.bg_fill = palette.row_selected;
    v.selection.stroke = Stroke::new(1.0, palette.accent);
    v.override_text_color = Some(palette.text_secondary);
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, palette.divider);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, palette.text_secondary);

    for (state, fill, border) in [
        (&mut v.widgets.inactive, palette.row_action_bg, palette.row_action_border),
        (&mut v.widgets.hovered, palette.row_hover, palette.accent),
        (&mut v.widgets.active, palette.row_selected, palette.accent),
        (&mut v.widgets.open, palette.row_selected, palette.accent),
    ] {
        state.bg_fill = fill;
        state.weak_bg_fill = fill;
        state.bg_stroke = Stroke::new(1.0, border);
        state.fg_stroke = Stroke::new(1.0, palette.text_primary);
        state.corner_radius = radius;
        state.expansion = 0.0;
    }
    v
}

/// Fonts and both palettes; the theme then follows Windows' app setting as it changes.
pub fn install(ctx: &egui::Context) {
    ctx.set_fonts(fonts());

    ctx.set_visuals_of(Theme::Dark, visuals(&DARK, true));
    ctx.set_visuals_of(Theme::Light, visuals(&LIGHT, false));

    ctx.all_styles_mut(|style| {
        style.text_styles = [
            (TextStyle::Heading, FontId::new(H1, semibold())),
            (TextStyle::Body, FontId::new(BODY, FontFamily::Proportional)),
            (TextStyle::Button, FontId::new(BODY, FontFamily::Proportional)),
            (TextStyle::Small, FontId::new(11.0, FontFamily::Proportional)),
            (TextStyle::Monospace, FontId::new(11.5, FontFamily::Monospace)),
        ]
        .into();
        style.spacing.button_padding = egui::vec2(12.0, 5.0);
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.interact_size.y = 28.0;
        style.spacing.combo_height = 300.0;
        style.spacing.menu_margin = Margin::same(6);
        style.interaction.tooltip_delay = 0.25;
    });

    ctx.set_theme(ThemePreference::System);
}
