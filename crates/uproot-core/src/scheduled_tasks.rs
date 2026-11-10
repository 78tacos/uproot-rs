//! Scheduled tasks, read through the Task Scheduler's COM interface.

use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
use windows::Win32::System::TaskScheduler::{
    IExecAction, ITaskFolder, ITaskService, TASK_ACTION_EXEC, TASK_ACTION_TYPE, TaskScheduler,
};
use windows::Win32::System::Variant::VARIANT;
use windows::core::{BSTR, Interface};

use crate::cancel::{Cancel, Cancelled};
use crate::com;
use crate::elevation;
use crate::text::{eq_ic, starts_with_ic};
use crate::win;

/// A scheduled task's path, name, the commands its actions run, and whether it runs as the
/// current account.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScheduledTaskInfo {
    pub path: String,
    pub name: String,
    pub commands: Vec<String>,
    pub runs_as_current_user: bool,
}

impl ScheduledTaskInfo {
    pub fn new(path: impl Into<String>, name: impl Into<String>, commands: Vec<String>) -> Self {
        ScheduledTaskInfo { path: path.into(), name: name.into(), commands, runs_as_current_user: false }
    }
}

/// Every task outside \Microsoft, up to eight folders deep. Tasks this account cannot read are
/// skipped; a Task Scheduler that cannot be reached gives none.
pub fn read_all(cancel: &Cancel) -> Result<Vec<ScheduledTaskInfo>, Cancelled> {
    let _com = com::initialize();
    let mut tasks = Vec::new();

    let Ok(service) = (unsafe { CoCreateInstance::<_, ITaskService>(&TaskScheduler, None, CLSCTX_INPROC_SERVER) })
    else {
        return Ok(tasks);
    };

    let none = VARIANT::default();
    if unsafe { service.Connect(&none, &none, &none, &none) }.is_err() {
        return Ok(tasks);
    }

    let Ok(root) = (unsafe { service.GetFolder(&BSTR::from(r"\")) }) else { return Ok(tasks) };
    let me = CurrentUser::get();
    visit(&root, &mut tasks, cancel, 0, &me)?;
    Ok(tasks)
}

/// The commands one task runs, by its path. Empty when it is gone or unreadable.
pub fn commands_of(task_path: &str, cancel: &Cancel) -> Result<Vec<String>, Cancelled> {
    Ok(read_all(cancel)?.into_iter().find(|t| eq_ic(&t.path, task_path)).map(|t| t.commands).unwrap_or_default())
}

struct CurrentUser {
    name: Option<String>,
    sid: Option<String>,
}

impl CurrentUser {
    fn get() -> CurrentUser {
        CurrentUser { name: elevation::current_account_name(), sid: elevation::current_user_sid() }
    }

    /// A task principal naming this account, by name ("DOMAIN\user" or "user") or by SID.
    fn is(&self, user_id: Option<&str>) -> bool {
        let Some(user_id) = user_id.filter(|u| !u.trim().is_empty()) else { return false };

        if let Some(name) = &self.name {
            let short = name.split_once('\\').map_or(name.as_str(), |(_, user)| user);
            if eq_ic(user_id, name) || eq_ic(user_id, short) {
                return true;
            }
        }
        self.sid.as_deref().is_some_and(|sid| eq_ic(user_id, sid))
    }
}

fn visit(
    folder: &ITaskFolder,
    tasks: &mut Vec<ScheduledTaskInfo>,
    cancel: &Cancel,
    depth: u32,
    me: &CurrentUser,
) -> Result<(), Cancelled> {
    cancel.check()?;
    if depth > 8 {
        return Ok(());
    }

    let Ok(folder_path) = (unsafe { folder.Path() }) else { return Ok(()) };
    if starts_with_ic(&folder_path.to_string(), r"\Microsoft") {
        return Ok(());
    }

    // TASK_ENUM_HIDDEN
    if let Ok(collection) = unsafe { folder.GetTasks(1) } {
        let count = unsafe { collection.Count() }.unwrap_or(0);
        for index in 1..=count {
            let Ok(task) = (unsafe { collection.get_Item(&VARIANT::from(index)) }) else { continue };
            // A task whose definition this account cannot read is skipped, not fatal.
            if let Some(info) = read_task(&task, me) {
                tasks.push(info);
            }
        }
    }

    if let Ok(children) = unsafe { folder.GetFolders(0) } {
        let count = unsafe { children.Count() }.unwrap_or(0);
        for index in 1..=count {
            if let Ok(child) = unsafe { children.get_Item(&VARIANT::from(index)) } {
                visit(&child, tasks, cancel, depth + 1, me)?;
            }
        }
    }

    Ok(())
}

fn read_task(
    task: &windows::Win32::System::TaskScheduler::IRegisteredTask,
    me: &CurrentUser,
) -> Option<ScheduledTaskInfo> {
    unsafe {
        let path = task.Path().ok()?.to_string();
        let name = task.Name().ok()?.to_string();
        let definition = task.Definition().ok()?;
        let actions = definition.Actions().ok()?;

        let mut count = 0i32;
        actions.Count(&mut count).ok()?;

        let mut commands = Vec::new();
        for index in 1..=count {
            let action = actions.get_Item(index).ok()?;
            let mut kind = TASK_ACTION_TYPE::default();
            action.Type(&mut kind).ok()?;
            if kind != TASK_ACTION_EXEC {
                continue;
            }

            let exec: IExecAction = action.cast().ok()?;
            let mut program = BSTR::new();
            let mut arguments = BSTR::new();
            let _ = exec.Path(&mut program);
            let _ = exec.Arguments(&mut arguments);
            let program = program.to_string();
            let line = format!("\"{}\" {}", program.trim_matches('"'), arguments);
            commands.push(win::expand_env(line.trim()));
        }

        let user_id = definition.Principal().ok().and_then(|principal| {
            let mut user = BSTR::new();
            principal.UserId(&mut user).ok().map(|_| user.to_string())
        });

        Some(ScheduledTaskInfo { path, name, commands, runs_as_current_user: me.is(user_id.as_deref()) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_principal_is_recognised_by_name_or_sid() {
        let me = CurrentUser { name: Some(r"CONTOSO\pat".into()), sid: Some("S-1-5-21-1-2-3-1001".into()) };
        assert!(me.is(Some(r"contoso\PAT")));
        assert!(me.is(Some("pat")));
        assert!(me.is(Some("s-1-5-21-1-2-3-1001")));
        assert!(!me.is(Some("someone")));
        assert!(!me.is(Some("  ")));
        assert!(!me.is(None));
    }

    #[test]
    fn tasks_outside_microsoft_are_read() {
        let tasks = read_all(&Cancel::none()).unwrap();
        assert!(tasks.iter().all(|t| !starts_with_ic(&t.path, r"\Microsoft\")));
        assert!(tasks.iter().all(|t| t.path.starts_with('\\')));
    }

    #[test]
    fn reading_stops_when_cancelled() {
        let cancel = Cancel::new();
        cancel.cancel();
        assert!(read_all(&cancel).is_err());
    }
}
