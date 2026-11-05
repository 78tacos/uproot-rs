//! Runs a program's own uninstaller and waits until it has really finished.
//!
//! Only the result type is here so far; the runner itself is ported with the uninstall session.

/// What running an uninstaller came to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UninstallerRunResult {
    pub started: bool,
    pub exit_code: Option<i32>,
    /// The person stopped waiting before the uninstaller's processes had all exited.
    pub stopped_waiting: bool,
    /// The administrator prompt was declined.
    pub cancelled: bool,
    pub message: String,
}

impl UninstallerRunResult {
    pub fn restart_required(&self) -> bool {
        matches!(self.exit_code, Some(3010) | Some(1641))
    }
}
