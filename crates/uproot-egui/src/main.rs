//! Uproot's window, built with egui.

#![windows_subsystem = "windows"]

mod app;
mod install_flow;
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

/// Borrows the calling shell's console for a command given to Uproot.exe, or opens one.
/// uproot.com is the better way to run commands from a shell, because a shell does not wait for a
/// windowed program; this keeps Uproot.exe usable on its own.
mod console_host {
    use std::io::Write;

    use windows::Win32::System::Console::{ATTACH_PARENT_PROCESS, AllocConsole, AttachConsole, FreeConsole};

    /// True when the console is a new one of its own, rather than the calling shell's.
    pub fn attach() -> bool {
        unsafe { AttachConsole(ATTACH_PARENT_PROCESS).is_err() && AllocConsole().is_ok() }
    }

    pub fn release(allocated: bool) {
        let _ = std::io::stdout().flush();
        if allocated {
            // Only pause when the console is its own, so the output can be read before it closes.
            print!("\r\nPress Enter to close…");
            let _ = std::io::stdout().flush();
            let mut line = String::new();
            let _ = std::io::stdin().read_line(&mut line);
        } else {
            // A shell has already printed its next prompt by now, so emit a newline to keep the
            // caller's cursor on a clean line.
            println!();
        }
        unsafe {
            let _ = FreeConsole();
        }
    }
}

fn main() {
    use uproot_core::cli::command_line::{self, CliVerb};
    use uproot_core::installation;
    use uproot_core::text::eq_ic;

    let args: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();

    // The elevated half of installing or removing Uproot: no window, no console, no mutex.
    if let Some(first) = args.first()
        && (eq_ic(first, installation::INSTALL_ELEVATED_SWITCH)
            || eq_ic(first, installation::UNINSTALL_ELEVATED_SWITCH))
    {
        std::process::exit(install_flow::run_elevated_step(&args));
    }

    let options = command_line::parse(&args);

    // Apps & Features runs Uproot.exe self-uninstall, with no console to talk through, so these two
    // ask and report in dialogs. uproot.com does them in the console.
    match options.verb {
        CliVerb::SelfInstall => std::process::exit(install_flow::self_install(options.quiet)),
        CliVerb::SelfUninstall => std::process::exit(install_flow::self_uninstall(options.quiet)),
        CliVerb::Gui => {}
        _ => {
            let allocated = console_host::attach();
            let code = uproot_core::cli::runner::run(&options);
            console_host::release(allocated);
            std::process::exit(code);
        }
    }

    let restarted = args.iter().any(|a| eq_ic(a, "--restarted"));
    let _instance = match install_flow::acquire_single_instance(restarted) {
        install_flow::InstanceCheck::Acquired(instance) => instance,
        install_flow::InstanceCheck::AlreadyRunning { elevated } => {
            rfd::MessageDialog::new()
                .set_title("Uproot")
                .set_description(if elevated {
                    "Uproot is already running with administrator rights. Switch to that window, or close it first."
                } else {
                    "Uproot is already running. Switch to that window."
                })
                .set_level(rfd::MessageLevel::Info)
                .show();
            return;
        }
    };

    let mut viewport = egui::ViewportBuilder::default();
    if let Some(icon) = window_icon() {
        viewport = viewport.with_icon(icon);
    }

    let options = eframe::NativeOptions {
        viewport: viewport.with_title("Uproot").with_inner_size([1180.0, 760.0]).with_min_inner_size([900.0, 520.0]),
        ..Default::default()
    };

    if let Err(error) = eframe::run_native("Uproot", options, Box::new(|cc| Ok(Box::new(app::UprootApp::new(cc))))) {
        rfd::MessageDialog::new()
            .set_title("Uproot")
            .set_description(format!("Uproot could not open its window: {error}"))
            .set_level(rfd::MessageLevel::Error)
            .show();
    }
}
