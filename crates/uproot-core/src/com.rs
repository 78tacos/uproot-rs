//! COM for the calling thread, for the Task Scheduler, Windows Firewall and shell interfaces.

use windows::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx, CoUninitialize};

/// COM initialised on this thread for as long as it lives. A thread already initialised in
/// another apartment keeps it; this one then leaves it alone on drop.
pub struct ComApartment {
    initialized: bool,
}

/// Initialises COM on the calling thread. Keep the returned value alive while COM is used.
pub fn initialize() -> ComApartment {
    // S_OK and S_FALSE both count as a successful call that must be balanced with
    // CoUninitialize; RPC_E_CHANGED_MODE means another apartment owns the thread.
    let result = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    ComApartment { initialized: result.is_ok() }
}

impl Drop for ComApartment {
    fn drop(&mut self) {
        if self.initialized {
            unsafe { CoUninitialize() };
        }
    }
}
