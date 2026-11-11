//! Small pieces drawn the way the WPF window drew them: buttons, chips, headings and notices.

use eframe::egui::{
    self, Align2, Color32, CornerRadius, CursorIcon, FontFamily, FontId, Frame, Label, Margin, Response, RichText,
    Sense, Stroke, StrokeKind, Ui, Vec2,
};

use crate::theme::{self, Palette, Tone};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The accent-coloured main action.
    Primary,
    /// Outlined, for everything else.
    Ghost,
    /// The green call to action: installing Uproot.
    Cta,
    /// Red, for removing things.
    Danger,
}

/// A button. Disabled, it shows but does nothing.
pub fn button(ui: &mut Ui, kind: Kind, text: &str, enabled: bool) -> Response {
    let p = Palette::of(ui);
    let family = if kind == Kind::Ghost { FontFamily::Proportional } else { theme::semibold() };
    let font = FontId::new(theme::BODY, family);
    let galley = ui.painter().layout_no_wrap(text.to_string(), font, Color32::PLACEHOLDER);
    let padding = Vec2::new(14.0, 7.0);
    let size = galley.size() + padding * 2.0;

    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, response) = ui.allocate_exact_size(size, sense);
    // Screen readers and UI Automation see it as the button it is, by its label.
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, text));
    if !ui.is_rect_visible(rect) {
        return response;
    }

    let hovered = enabled && response.hovered();
    let pressed = enabled && response.is_pointer_button_down_on();
    let (danger_bg, danger_fg) = p.tone(Tone::Critical);
    let (fill, stroke, fg) = match (kind, enabled) {
        (Kind::Ghost, true) => {
            (if hovered { p.row_hover } else { Color32::TRANSPARENT }, Stroke::new(1.0, p.divider), p.text_secondary)
        }
        (Kind::Ghost, false) => (Color32::TRANSPARENT, Stroke::new(1.0, p.divider.gamma_multiply(0.5)), p.text_muted),
        (_, false) => (p.tone(Tone::Neutral).0, Stroke::NONE, p.text_muted),
        (Kind::Primary, true) => (
            if pressed {
                p.accent_pressed
            } else if hovered {
                p.accent_hover
            } else {
                p.accent
            },
            Stroke::NONE,
            p.on_accent,
        ),
        (Kind::Cta, true) => (
            if pressed {
                p.cta_pressed
            } else if hovered {
                p.cta_hover
            } else {
                p.cta_bg
            },
            Stroke::new(1.0, p.cta_border),
            Color32::WHITE,
        ),
        (Kind::Danger, true) => {
            (if hovered { danger_bg.gamma_multiply(1.15) } else { danger_bg }, Stroke::NONE, danger_fg)
        }
    };

    let painter = ui.painter();
    painter.rect(rect, CornerRadius::same(5), fill, stroke, StrokeKind::Inside);
    painter.galley(rect.center() - galley.size() / 2.0, galley, fg);

    if hovered {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    response
}

pub fn ghost(ui: &mut Ui, text: &str) -> Response {
    button(ui, Kind::Ghost, text, true)
}

/// A small coloured label, with its explanation on hover.
pub fn chip(ui: &mut Ui, text: &str, tone: Tone, explanation: &str) -> Response {
    let (bg, fg) = Palette::of(ui).tone(tone);
    let response = Frame::new()
        .fill(bg)
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin { left: 7, right: 7, top: 2, bottom: 3 })
        .show(ui, |ui| {
            ui.add(Label::new(RichText::new(text).size(11.0).family(theme::semibold()).color(fg)).selectable(false))
        })
        .response;
    if explanation.is_empty() { response } else { response.on_hover_text(explanation) }
}

pub fn h1(ui: &mut Ui, text: &str) -> Response {
    let p = Palette::of(ui);
    ui.add(Label::new(RichText::new(text).size(theme::H1).family(theme::semibold()).color(p.text_primary)).wrap())
}

pub fn h2(ui: &mut Ui, text: &str) -> Response {
    let p = Palette::of(ui);
    ui.add(Label::new(RichText::new(text).size(theme::H2).family(theme::semibold()).color(p.text_primary)).truncate())
}

pub fn body(ui: &mut Ui, text: &str) -> Response {
    let p = Palette::of(ui);
    ui.add(Label::new(RichText::new(text).size(theme::BODY).color(p.text_secondary)).wrap())
}

pub fn strong(ui: &mut Ui, text: &str) -> Response {
    let p = Palette::of(ui);
    ui.add(Label::new(RichText::new(text).size(theme::BODY).family(theme::semibold()).color(p.text_primary)).wrap())
}

pub fn caption(ui: &mut Ui, text: &str) -> Response {
    let p = Palette::of(ui);
    ui.add(Label::new(RichText::new(text).size(theme::CAPTION).color(p.text_muted)).wrap())
}

/// "INSTALLED AT": small, muted, with room above.
pub fn section(ui: &mut Ui, text: &str) {
    let p = Palette::of(ui);
    ui.add_space(14.0);
    ui.label(RichText::new(text).size(10.5).family(theme::semibold()).color(p.text_muted));
    ui.add_space(2.0);
}

pub fn field_label(ui: &mut Ui, text: &str) {
    ui.add_space(6.0);
    caption(ui, text);
}

/// A path or command, in a fixed-width face, selectable so it can be copied.
pub fn field_value(ui: &mut Ui, text: &str) -> Response {
    let p = Palette::of(ui);
    ui.add(Label::new(RichText::new(text).size(11.5).family(FontFamily::Monospace).color(p.text_primary)).wrap())
}

/// A coloured band across the window, with an optional button at its end.
pub fn notice(ui: &mut Ui, tone: Tone, text: &str, button_text: Option<&str>, tooltip: &str) -> bool {
    let (_, fg) = Palette::of(ui).tone(tone);
    let mut clicked = false;
    ui.horizontal(|ui| {
        let button_width = if button_text.is_some() { 150.0 } else { 0.0 };
        ui.scope(|ui| {
            ui.set_max_width((ui.available_width() - button_width).max(200.0));
            ui.add(Label::new(RichText::new(text).size(theme::BODY).color(fg)).wrap());
        });
        if let Some(label) = button_text {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let response = ghost(ui, label);
                let response = if tooltip.is_empty() { response } else { response.on_hover_text(tooltip) };
                clicked = response.clicked();
            });
        }
    });
    clicked
}

/// A round marker with a symbol in it, for a finding.
pub fn marker(ui: &mut Ui, tone: Tone, symbol: &str) {
    let (bg, fg) = Palette::of(ui).tone(tone);
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(20.0), Sense::hover());
    let painter = ui.painter();
    painter.circle_filled(rect.center(), 10.0, bg);
    painter.text(rect.center(), Align2::CENTER_CENTER, symbol, FontId::new(11.0, theme::semibold()), fg);
}

/// An indeterminate progress line: a short accent bar sliding across.
pub fn busy_line(ui: &mut Ui) {
    let p = Palette::of(ui);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 2.0), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, 0.0, p.surface_row);
    let t = ui.input(|i| i.time) as f32;
    let width = rect.width() * 0.25;
    let x = rect.left() + ((t * 0.6).fract() * (rect.width() + width)) - width;
    let bar = egui::Rect::from_min_max(
        egui::pos2(x.max(rect.left()), rect.top()),
        egui::pos2((x + width).min(rect.right()), rect.bottom()),
    );
    painter.rect_filled(bar, 0.0, p.accent);
    ui.ctx().request_repaint();
}
