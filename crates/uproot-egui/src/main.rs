//! Uproot's window, built with egui.

#![windows_subsystem = "windows"]

mod app;
mod main_window;
mod programs;
mod restore;
mod search_dialog;
mod session;
mod session_window;
mod theme;
mod widgets;

use eframe::egui;

/// The largest picture in the app's .ico, which holds PNGs, for the title bar and taskbar.
pub fn window_icon() -> Option<egui::IconData> {
    let ico: &[u8] = include_bytes!("../assets/app.ico");
    let count = u16::from_le_bytes([*ico.get(4)?, *ico.get(5)?]) as usize;
    let mut best: Option<(u32, &[u8])> = None;

    for entry in 0..count {
        let at = 6 + entry * 16;
        let header = ico.get(at..at + 16)?;
        let side = if header[0] == 0 { 256 } else { u32::from(header[0]) };
        let size = u32::from_le_bytes(header[8..12].try_into().ok()?) as usize;
        let offset = u32::from_le_bytes(header[12..16].try_into().ok()?) as usize;
        let image = ico.get(offset..offset + size)?;
        if image.starts_with(&[0x89, b'P', b'N', b'G']) && best.is_none_or(|(b, _)| side > b) {
            best = Some((side, image));
        }
    }

    eframe::icon_data::from_png_bytes(best?.1).ok()
}

fn main() -> eframe::Result {
    let mut viewport = egui::ViewportBuilder::default();
    if let Some(icon) = window_icon() {
        viewport = viewport.with_icon(icon);
    }

    let options = eframe::NativeOptions {
        viewport: viewport.with_title("Uproot").with_inner_size([1180.0, 760.0]).with_min_inner_size([900.0, 520.0]),
        ..Default::default()
    };

    eframe::run_native("Uproot", options, Box::new(|cc| Ok(Box::new(app::UprootApp::new(cc)))))
}
