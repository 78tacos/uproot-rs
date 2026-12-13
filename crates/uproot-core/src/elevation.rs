//! Who this process is, who is at the keyboard, and restarting with administrator rights.
//!
//! Elevating keeps the account when the signed-in user is an administrator. When they are a
//! standard user, the administrator prompt asks for another account's credentials, and the
//! elevated process then runs as that account: its HKCU, its %LOCALAPPDATA%, its per-user
//! programs, its Store apps and its Recycle Bin, none of which are the signed-in person's.
//! Everything that would act on "your" profile has to know that, or it acts on the
//! administrator's without saying so.

use std::sync::OnceLock;
use std::time::Duration;

use windows::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, HANDLE, HLOCAL, LocalFree, WAIT_OBJECT_0};
use windows::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW};
use windows::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, GetTokenInformation, LookupAccountNameW, LookupAccountSidW, PSID,
    SID_NAME_USE, TOKEN_ELEVATION_TYPE, TOKEN_QUERY, TOKEN_USER, TokenElevationType, TokenUser,
    WinBuiltinAdministratorsSid,
};
use windows::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTS_CURRENT_SERVER_HANDLE, WTS_INFO_CLASS, WTSDomainName, WTSFreeMemory,
    WTSQuerySessionInformationW, WTSUserName,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetExitCodeProcess, OpenProcessToken, WaitForSingleObject,
};
use windows::Win32::UI::Shell::{SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{PCWSTR, PWSTR};

use crate::text::eq_ic;
use crate::win;

// ---- Validation and identity ------------------------------------------------------------

/// Strips control characters before an untrusted value reaches a message, and shortens it.
pub fn sanitize(value: Option<&str>) -> String {
    let Some(value) = value.filter(|v| !v.is_empty()) else { return "(empty)".into() };
    let clean: String = value.chars().filter(|c| !c.is_control()).take(160).collect();
    if clean.is_empty() { "(empty)".into() } else { clean }
}

/// True when this process holds administrator rights: its token counts as a member of the
/// Administrators group, which a filtered (non-elevated) administrator token does not.
pub fn is_current_process_elevated() -> bool {
    unsafe {
        let mut sid_buffer = [0u8; 68];
        let mut size = sid_buffer.len() as u32;
        let sid = PSID(sid_buffer.as_mut_ptr() as _);
        if CreateWellKnownSid(WinBuiltinAdministratorsSid, None, Some(sid), &mut size).is_err() {
            return false;
        }
        let mut member = windows::core::BOOL(0);
        CheckTokenMembership(None, sid, &mut member).is_ok() && member.as_bool()
    }
}

/// The SID this process runs as, as "S-1-5-21-…".
pub fn current_user_sid() -> Option<String> {
    with_token_user(sid_to_string)
}

/// "DOMAIN\user" this process runs as.
pub fn current_account_name() -> Option<String> {
    with_token_user(account_name_of)
}

fn with_token_user<T>(f: impl FnOnce(PSID) -> Option<T>) -> Option<T> {
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).ok()?;
        let mut needed = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
        let needed_bytes = needed as usize;
        if needed_bytes < std::mem::size_of::<TOKEN_USER>() {
            let _ = CloseHandle(token);
            return None;
        }
        let words = needed_bytes.div_ceil(std::mem::size_of::<u64>());
        let mut buffer = vec![0u64; words];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            Some(buffer.as_mut_ptr() as *mut _),
            needed,
            &mut needed,
        )
        .is_ok();
        let _ = CloseHandle(token);
        if !ok || (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
            return None;
        }
        let user = &*(buffer.as_ptr() as *const TOKEN_USER);
        f(user.User.Sid)
    }
}

fn sid_to_string(sid: PSID) -> Option<String> {
    unsafe {
        let mut text = PWSTR::null();
        ConvertSidToStringSidW(sid, &mut text).ok()?;
        let value = text.to_string().ok();
        let _ = LocalFree(Some(HLOCAL(text.0 as _)));
        value
    }
}

fn account_name_of(sid: PSID) -> Option<String> {
    unsafe {
        let mut name = vec![0u16; 256];
        let mut domain = vec![0u16; 256];
        let mut name_len = name.len() as u32;
        let mut domain_len = domain.len() as u32;
        let mut use_ = SID_NAME_USE::default();
        LookupAccountSidW(
            PCWSTR::null(),
            sid,
            Some(PWSTR(name.as_mut_ptr())),
            &mut name_len,
            Some(PWSTR(domain.as_mut_ptr())),
            &mut domain_len,
            &mut use_,
        )
        .ok()?;
        let name = win::from_wide(&name);
        let domain = win::from_wide(&domain);
        Some(if domain.is_empty() { name } else { format!(r"{domain}\{name}") })
    }
}

/// The account name for a string SID, "DOMAIN\user". None when it cannot be resolved.
pub fn account_name_for_sid(sid: &str) -> Option<String> {
    unsafe {
        let mut psid = PSID::default();
        let text = win::wide(sid);
        ConvertStringSidToSidW(PCWSTR(text.as_ptr()), &mut psid).ok()?;
        let name = account_name_of(psid);
        let _ = LocalFree(Some(HLOCAL(psid.0 as _)));
        name
    }
}

fn session_id() -> Option<u32> {
    let mut session = 0u32;
    unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session).ok()? };
    Some(session)
}

fn query_session(session: u32, class: WTS_INFO_CLASS) -> Option<String> {
    unsafe {
        let mut buffer = PWSTR::null();
        let mut bytes = 0u32;
        WTSQuerySessionInformationW(Some(WTS_CURRENT_SERVER_HANDLE), session, class, &mut buffer, &mut bytes).ok()?;
        let value = buffer.to_string().ok();
        WTSFreeMemory(buffer.0 as _);
        value.filter(|v| !v.trim().is_empty())
    }
}

/// "DOMAIN\user" for the account signed in to this session, read from the session itself, so it
/// needs no domain controller. None in session 0 or when the session cannot be asked.
pub fn interactive_account_name() -> Option<String> {
    let session = session_id().filter(|&s| s != 0)?;
    let user = query_session(session, WTSUserName)?;
    Some(match query_session(session, WTSDomainName) {
        Some(domain) => format!(r"{domain}\{user}"),
        None => user,
    })
}

/// The account signed in to this session — the person at the keyboard — which is not always the
/// account this process runs as. None when it cannot be told, and the caller falls back to the
/// process's own account, which is correct whenever elevation did not switch account.
pub fn interactive_user_sid() -> Option<String> {
    let account = interactive_account_name()?;
    unsafe {
        let name = win::wide(&account);
        let mut sid_size = 0u32;
        let mut domain_size = 0u32;
        let mut use_ = SID_NAME_USE::default();
        let _ = LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(name.as_ptr()),
            None,
            &mut sid_size,
            None,
            &mut domain_size,
            &mut use_,
        );
        if sid_size == 0 {
            return None;
        }
        let mut sid = vec![0u8; sid_size as usize];
        let mut domain = vec![0u16; domain_size.max(1) as usize];
        LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(name.as_ptr()),
            Some(PSID(sid.as_mut_ptr() as _)),
            &mut sid_size,
            Some(PWSTR(domain.as_mut_ptr())),
            &mut domain_size,
            &mut use_,
        )
        .ok()?;
        sid_to_string(PSID(sid.as_mut_ptr() as _))
    }
}

// ---- State ---------------------------------------------------------------------------------

/// True when this process holds administrator rights. Cached: a process cannot gain or lose
/// elevation during its lifetime.
pub fn is_elevated() -> bool {
    static ELEVATED: OnceLock<bool> = OnceLock::new();
    *ELEVATED.get_or_init(is_current_process_elevated)
}

pub fn describe() -> &'static str {
    if is_elevated() { "Running as administrator" } else { "Running as a standard user" }
}

/// What starting something through the administrator prompt did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ElevatedStart {
    /// Started; the exit code when it was waited for.
    Started(Option<u32>),
    /// The person dismissed the prompt.
    Cancelled,
    /// It did not start, or did not finish within the wait.
    Failed(String),
}

/// Starts `executable` through the administrator prompt ("runas"), optionally waiting for it and
/// returning its exit code. The working directory is the system folder, readable by any account.
pub fn start_elevated(executable: &str, arguments: &[&str], wait: Option<Duration>) -> ElevatedStart {
    let file = win::wide(executable);
    let verb = win::wide("runas");
    let parameters = win::wide(&join_arguments(arguments));
    let directory = win::wide(&win::system_directory());

    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(parameters.as_ptr()),
        lpDirectory: PCWSTR(directory.as_ptr()),
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };

    unsafe {
        if let Err(e) = ShellExecuteExW(&mut info) {
            if e.code() == ERROR_CANCELLED.to_hresult() {
                return ElevatedStart::Cancelled;
            }
            return ElevatedStart::Failed(format!("Could not start {executable} as administrator: {}", e.message()));
        }

        let process = info.hProcess;
        let Some(wait) = wait else {
            if !process.is_invalid() {
                let _ = CloseHandle(process);
            }
            return ElevatedStart::Started(None);
        };

        if process.is_invalid() {
            return ElevatedStart::Started(None);
        }

        let waited = WaitForSingleObject(process, wait.as_millis().min(u32::MAX as u128) as u32);
        let result = if waited == WAIT_OBJECT_0 {
            let mut code = 0u32;
            if GetExitCodeProcess(process, &mut code).is_ok() {
                ElevatedStart::Started(Some(code))
            } else {
                ElevatedStart::Started(None)
            }
        } else {
            ElevatedStart::Failed(format!(
                "{} did not finish within {} minutes.",
                win::file_name(executable),
                wait.as_secs() / 60
            ))
        };
        let _ = CloseHandle(process);
        result
    }
}

/// What restarting as administrator did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelaunchOutcome {
    pub started: bool,
    pub message: String,
    pub cancelled: bool,
}

/// Restarts with the administrator prompt: this executable, or `executable` when given — the
/// copy in Program Files, which only administrators can change. The caller shuts down when
/// `started` is true, since two instances must not run at once.
pub fn relaunch_as_administrator(executable: Option<&str>) -> RelaunchOutcome {
    if is_elevated() {
        return RelaunchOutcome {
            started: false,
            message: "Uproot is already running as administrator.".into(),
            cancelled: false,
        };
    }

    let executable = match executable.map(str::to_string).or_else(current_executable) {
        Some(e) => e,
        None => {
            return RelaunchOutcome {
                started: false,
                message: "Could not determine the path to Uproot.exe.".into(),
                cancelled: false,
            };
        }
    };

    // Tells the new instance not to wait on a mutex the old one has not released yet.
    match start_elevated(&executable, &["--restarted"], None) {
        ElevatedStart::Started(_) => {
            RelaunchOutcome {
                started: true, message: "Restarting with administrator rights…".into(), cancelled: false
            }
        }
        ElevatedStart::Cancelled => RelaunchOutcome {
            started: false,
            message: "The administrator prompt was cancelled.".into(),
            cancelled: true,
        },
        ElevatedStart::Failed(message) => RelaunchOutcome { started: false, message, cancelled: false },
    }
}

/// The path of this process's executable.
pub fn current_executable() -> Option<String> {
    std::env::current_exe().ok().map(|p| p.to_string_lossy().into_owned())
}

/// Arguments joined into one command line, each quoted as the Microsoft C runtime parses it.
pub fn join_arguments(arguments: &[&str]) -> String {
    arguments.iter().map(|a| quote_argument(a)).collect::<Vec<_>>().join(" ")
}

/// One argument quoted so CommandLineToArgvW and the C runtime read it back unchanged.
pub fn quote_argument(argument: &str) -> String {
    if !argument.is_empty() && !argument.contains([' ', '\t', '"', '\n']) {
        return argument.to_string();
    }
    let mut quoted = String::from('"');
    let mut backslashes = 0;
    for c in argument.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                quoted.push_str(&"\\".repeat(backslashes * 2 + 1));
                quoted.push('"');
                backslashes = 0;
            }
            _ => {
                quoted.push_str(&"\\".repeat(backslashes));
                quoted.push(c);
                backslashes = 0;
            }
        }
    }
    quoted.push_str(&"\\".repeat(backslashes * 2));
    quoted.push('"');
    quoted
}

// ---- Account context -------------------------------------------------------------------------

/// TOKEN_ELEVATION_TYPE: how this process's token relates to UAC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenElevation {
    /// No split token: a standard user, UAC off, or the built-in Administrator.
    Default,
    /// The elevated half of an administrator's split token.
    Full,
    /// The filtered half of an administrator's split token: elevating keeps the account.
    Limited,
}

/// Who Uproot is running as, and whether that is the person at the keyboard. The check fails
/// closed: elevated, and unable to confirm the signed-in account is this one, counts as another
/// account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountContext {
    /// This process has administrator rights.
    pub elevated: bool,
    /// Elevated as an account other than the one signed in to this session, or not known to be the same.
    pub as_another_account: bool,
    /// "DOMAIN\user" this process runs as.
    pub process_account: Option<String>,
    /// "DOMAIN\user" signed in to this session, when it could be read.
    pub signed_in_account: Option<String>,
    /// Whether elevating would keep this account: true for an administrator (who gets a split
    /// token), false for a standard user, whose administrator prompt switches account.
    pub can_elevate_as_self: bool,
}

impl AccountContext {
    /// This process, worked out once: the token does not change while it runs.
    pub fn current() -> &'static AccountContext {
        static CURRENT: OnceLock<AccountContext> = OnceLock::new();
        CURRENT.get_or_init(Self::detect)
    }

    /// Decides `as_another_account` from what could be read. Pure, so every case is tested.
    pub fn evaluate(
        elevated: bool,
        process_account: Option<&str>,
        process_sid: Option<&str>,
        signed_in_account: Option<&str>,
        signed_in_sid: Option<&str>,
        elevation: TokenElevation,
        is_administrator: bool,
    ) -> AccountContext {
        let another = if !elevated {
            false
        } else if let (Some(p), Some(s)) = (process_sid, signed_in_sid) {
            !eq_ic(p, s)
        } else if let (Some(p), Some(s)) = (process_account, signed_in_account) {
            !eq_ic(p, s)
        } else {
            true // could not tell: assume it is not you
        };

        let can_elevate_as_self = match elevation {
            TokenElevation::Limited => true,
            TokenElevation::Full => !another,
            TokenElevation::Default => is_administrator && !another,
        };

        AccountContext {
            elevated,
            as_another_account: another,
            process_account: process_account.map(str::to_string),
            signed_in_account: signed_in_account.map(str::to_string),
            can_elevate_as_self,
        }
    }

    /// One sentence for a banner: "Uproot is running as PC\admin, not as you (PC\joseph)." None
    /// when it is running as you.
    pub fn describe_other_account(&self) -> Option<String> {
        if !self.as_another_account {
            return None;
        }
        let who = self.process_account.as_deref().unwrap_or("an administrator account");
        Some(match &self.signed_in_account {
            Some(you) => format!("Uproot is running as {who}, not as you ({you})."),
            None => format!("Uproot is running as {who}, and could not confirm that is the account signed in."),
        })
    }

    fn detect() -> AccountContext {
        AccountContext::evaluate(
            is_elevated(),
            current_account_name().as_deref(),
            current_user_sid().as_deref(),
            interactive_account_name().as_deref(),
            interactive_user_sid().as_deref(),
            token_elevation(),
            is_current_process_elevated(),
        )
    }
}

fn token_elevation() -> TokenElevation {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return TokenElevation::Default;
        }
        let mut kind = TOKEN_ELEVATION_TYPE(0);
        let mut returned = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevationType,
            Some(&mut kind as *mut _ as _),
            std::mem::size_of::<TOKEN_ELEVATION_TYPE>() as u32,
            &mut returned,
        )
        .is_ok();
        let _ = CloseHandle(token);
        match (ok, kind.0) {
            (true, 2) => TokenElevation::Full,
            (true, 3) => TokenElevation::Limited,
            _ => TokenElevation::Default,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: &str = r"PC\joseph";
    const MY_SID: &str = "S-1-5-21-1-2-3-1001";
    const ADMIN: &str = r"PC\admin";
    const ADMIN_SID: &str = "S-1-5-21-1-2-3-500";

    #[test]
    fn not_elevated_is_always_you() {
        let c = AccountContext::evaluate(
            false,
            Some(ADMIN),
            Some(ADMIN_SID),
            Some(ME),
            Some(MY_SID),
            TokenElevation::Default,
            false,
        );
        assert!(!c.as_another_account);
        assert!(c.describe_other_account().is_none());
    }

    #[test]
    fn elevated_as_yourself_is_you() {
        let c =
            AccountContext::evaluate(true, Some(ME), Some(MY_SID), Some(ME), Some(MY_SID), TokenElevation::Full, true);
        assert!(!c.as_another_account);
        assert!(c.can_elevate_as_self);
    }

    #[test]
    fn elevated_as_someone_else_says_so() {
        let c = AccountContext::evaluate(
            true,
            Some(ADMIN),
            Some(ADMIN_SID),
            Some(ME),
            Some(MY_SID),
            TokenElevation::Full,
            true,
        );
        assert!(c.as_another_account);
        assert!(!c.can_elevate_as_self);
        assert_eq!(c.describe_other_account().unwrap(), r"Uproot is running as PC\admin, not as you (PC\joseph).");
    }

    #[test]
    fn sids_decide_before_names() {
        // Same name, different SID: a local and a domain account can share a short name.
        let c = AccountContext::evaluate(
            true,
            Some(ME),
            Some(ADMIN_SID),
            Some(ME),
            Some(MY_SID),
            TokenElevation::Full,
            true,
        );
        assert!(c.as_another_account);
    }

    #[test]
    fn names_decide_when_sids_cannot_be_read() {
        let c = AccountContext::evaluate(true, Some(ME), None, Some(r"pc\JOSEPH"), None, TokenElevation::Full, true);
        assert!(!c.as_another_account);
    }

    #[test]
    fn unable_to_tell_counts_as_another_account() {
        let c = AccountContext::evaluate(true, Some(ADMIN), Some(ADMIN_SID), None, None, TokenElevation::Full, true);
        assert!(c.as_another_account);
        assert!(c.describe_other_account().unwrap().contains("could not confirm"));
    }

    #[test]
    fn an_administrator_with_uac_can_elevate_as_themselves() {
        let admin = AccountContext::evaluate(
            false,
            Some(ME),
            Some(MY_SID),
            Some(ME),
            Some(MY_SID),
            TokenElevation::Limited,
            false,
        );
        assert!(admin.can_elevate_as_self);

        let standard = AccountContext::evaluate(
            false,
            Some(ME),
            Some(MY_SID),
            Some(ME),
            Some(MY_SID),
            TokenElevation::Default,
            false,
        );
        assert!(!standard.can_elevate_as_self);
    }

    #[test]
    fn this_process_has_an_identity() {
        let sid = current_user_sid().unwrap();
        assert!(sid.starts_with("S-1-"));
        assert!(current_account_name().unwrap().contains('\\'));
        assert_eq!(sanitize(Some("a\u{7}b")), "ab");
        assert_eq!(sanitize(None), "(empty)");
    }

    #[test]
    fn arguments_quote_like_the_c_runtime() {
        assert_eq!(quote_argument("plain"), "plain");
        assert_eq!(quote_argument("two words"), "\"two words\"");
        assert_eq!(quote_argument(r"C:\Dir\"), r"C:\Dir\");
        assert_eq!(quote_argument(r"C:\My Dir\"), r#""C:\My Dir\\""#);
        assert_eq!(quote_argument(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(quote_argument(""), "\"\"");
    }
}
