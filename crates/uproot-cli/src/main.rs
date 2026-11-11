//! Console entry point. All of the work lives in uproot_core::cli, which the window also calls when
//! it is given a command, so the two never drift apart.

use uproot_core::cli::command_line::{self, CliVerb, USAGE, exit_codes};
use uproot_core::cli::runner;

fn main() {
    // A bug is reported as a failure with its message, as the C# build reported an exception,
    // rather than as Rust's panic text.
    std::panic::set_hook(Box::new(|info| {
        let message = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "an unexpected error".into());
        eprintln!("uproot failed: {message}");
        std::process::exit(exit_codes::FAILED);
    }));

    let args: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    let options = command_line::parse(&args);

    // With no arguments a command-line tool should explain itself rather than sit there, and it
    // must not try to open the window: that is what Uproot.exe is for.
    if options.verb == CliVerb::Gui {
        eprintln!("No command given. Run uproot help, or start Uproot.exe for the window.");
        eprintln!();
        eprintln!("{USAGE}");
        std::process::exit(exit_codes::USAGE_ERROR);
    }

    std::process::exit(runner::run(&options));
}
