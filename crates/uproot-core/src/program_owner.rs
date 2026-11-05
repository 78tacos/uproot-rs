//! Whose a per-user program is, when that is not the person signed in.
//!
//! Elevated with an administrator's credentials, HKCU and the Store both answer for that
//! administrator's account. Its per-user programs used to be listed as "Just me" beside the
//! signed-in person's own, read from their hive: two accounts' programs under one label. They are
//! tagged with the account's name instead, so the list says whose each one is, and an uninstall
//! looks for leftovers in that account's profile.

use std::sync::OnceLock;

use crate::elevation::{self, AccountContext};
use crate::installation;
use crate::installed_program::{InstalledProgram, ProgramScope};
use crate::registry_location::Hive;

/// The account this process runs as and its SID, when that is not the person signed in.
pub type OtherAccount = (String, Option<String>);

fn process_account_if_other() -> Option<&'static OtherAccount> {
    static VALUE: OnceLock<Option<OtherAccount>> = OnceLock::new();
    VALUE
        .get_or_init(|| {
            let account = AccountContext::current();
            match (&account.process_account, account.as_another_account) {
                (Some(name), true) => Some((name.clone(), elevation::current_user_sid())),
                _ => None,
            }
        })
        .as_ref()
}

/// The account this process runs as, when that is not the person signed in.
pub fn other_account() -> Option<&'static str> {
    process_account_if_other().map(|(name, _)| name.as_str())
}

/// Tags a program read from this process's own hive, when that hive is someone else's.
pub fn tag(program: InstalledProgram) -> InstalledProgram {
    tag_with(program, process_account_if_other())
}

/// [`tag`] with the account given, for tests.
pub fn tag_with(program: InstalledProgram, process_account_if_other: Option<&OtherAccount>) -> InstalledProgram {
    match process_account_if_other {
        Some((name, sid))
            if program.owner.is_none()
                && program.scope == ProgramScope::User
                && program.key.hive == Hive::CurrentUser =>
        {
            InstalledProgram { owner: Some(name.clone()), owner_sid: sid.clone(), ..program }
        }
        _ => program,
    }
}

/// True when the program's uninstaller can run in this process: everything machine-wide, and
/// per-user programs of the account this process runs as. Elevated as someone else, the
/// signed-in person's own per-user programs are not: their uninstaller would run as the
/// administrator, writing to that account's registry while deleting from theirs.
pub fn runs_as_owner(program: &InstalledProgram, as_another_account: bool) -> bool {
    program.scope == ProgramScope::Machine || !as_another_account || program.owner.is_some()
}

/// Why the program cannot be uninstalled from here, or None when it can.
pub fn why_not_here(program: &InstalledProgram) -> Option<String> {
    // Its own uninstaller is this program, and a scan for its leftovers would be looking at the
    // files it is running from.
    if installation::is_this_program(program) {
        return Some("This is Uproot itself. Remove it from Apps & Features, or run uproot self-uninstall.".into());
    }

    let account = AccountContext::current();
    if runs_as_owner(program, account.as_another_account) {
        return None;
    }

    let running_as = account.process_account.as_deref().unwrap_or("an administrator account");
    let who = account.describe_other_account().unwrap_or_default();

    Some(if program.is_store_app() {
        format!(
            "{who} {} is a Store app of yours, and Store apps are removed per account. Run Uproot without elevating to remove it.",
            program.display_name
        )
    } else {
        format!(
            "{who} {} is installed just for you, so its uninstaller has to run as you; here it would run as {running_as}. \
             Run Uproot without elevating to uninstall it.",
            program.display_name
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry_location::RegistryLocation;

    fn admin() -> OtherAccount {
        (r"LFND\LFND_Admin".into(), Some("S-1-5-21-1-2-3-500".into()))
    }

    fn program(key: RegistryLocation, scope: ProgramScope) -> InstalledProgram {
        InstalledProgram { key, display_name: "Example".into(), scope, ..Default::default() }
    }

    fn in_hkcu() -> InstalledProgram {
        program(
            RegistryLocation::current_user(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Example"),
            ProgramScope::User,
        )
    }

    fn in_your_hive() -> InstalledProgram {
        program(
            RegistryLocation::users(r"S-1-5-21-1-2-3-1001\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Example"),
            ProgramScope::User,
        )
    }

    fn for_everyone() -> InstalledProgram {
        program(
            RegistryLocation::machine(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Example"),
            ProgramScope::Machine,
        )
    }

    #[test]
    fn elevated_as_another_account_its_own_programs_carry_its_name() {
        let tagged = tag_with(in_hkcu(), Some(&admin()));
        assert_eq!(tagged.owner.as_deref(), Some(r"LFND\LFND_Admin"));
        assert_eq!(tagged.owner_sid.as_deref(), Some("S-1-5-21-1-2-3-500"));
        assert_eq!(tagged.installed_for(), "LFND_Admin only");
    }

    #[test]
    fn yours_and_everyones_are_left_as_they_are() {
        assert_eq!(tag_with(in_your_hive(), Some(&admin())).installed_for(), "Just me");
        assert_eq!(tag_with(for_everyone(), Some(&admin())).installed_for(), "Everyone");
    }

    #[test]
    fn running_as_yourself_nothing_is_tagged() {
        assert!(tag_with(in_hkcu(), None).owner.is_none());
        assert_eq!(tag_with(in_hkcu(), None).installed_for(), "Just me");
    }

    #[test]
    fn only_programs_of_the_account_running_can_be_uninstalled_here() {
        assert!(runs_as_owner(&for_everyone(), true));
        assert!(runs_as_owner(&tag_with(in_hkcu(), Some(&admin())), true));
        // Yours, from the administrator's session: its uninstaller would run as the administrator.
        assert!(!runs_as_owner(&in_your_hive(), true));
        // Running as yourself, everything is yours to remove.
        assert!(runs_as_owner(&in_hkcu(), false));
    }
}
