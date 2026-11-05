//! Runs a console process and captures its output.

use std::io::Read;
use std::os::windows::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::cancel::Cancel;
use crate::win;

/// No console window for the child: a console flashing up over the window is not wanted.
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Clone, Debug, Default)]
pub struct ProcessResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl ProcessResult {
    pub fn success(&self) -> bool {
        self.exit_code == 0
    }

    pub fn combined(&self) -> String {
        if self.stderr.trim().is_empty() { self.stdout.clone() } else { format!("{}\n{}", self.stdout, self.stderr) }
    }
}

#[derive(Debug)]
pub enum RunError {
    /// The process could not be started.
    Start(String),
    /// It ran past its time and was stopped.
    Timeout(String),
    /// The caller asked to stop.
    Cancelled,
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RunError::Start(m) | RunError::Timeout(m) => f.write_str(m),
            RunError::Cancelled => f.write_str("stopped"),
        }
    }
}

impl std::error::Error for RunError {}

/// Called with each line of standard output as it arrives, for progress. A bare carriage return
/// ends a line too, so each redraw of a progress bar arrives separately.
pub type LineSink = Arc<dyn Fn(&str) + Send + Sync>;

/// Extra settings for a run.
#[derive(Default, Clone)]
pub struct RunOptions {
    pub on_output_line: Option<LineSink>,
    pub environment: Vec<(String, String)>,
}

/// Runs `file` with `arguments`, each quoted as Windows programs expect, and waits for it.
pub fn run(file: &str, arguments: &[&str], timeout: Duration, cancel: &Cancel) -> Result<ProcessResult, RunError> {
    run_with(file, arguments, timeout, cancel, &RunOptions::default())
}

pub fn run_with(
    file: &str,
    arguments: &[&str],
    timeout: Duration,
    cancel: &Cancel,
    options: &RunOptions,
) -> Result<ProcessResult, RunError> {
    let mut command = Command::new(file);
    command.args(arguments);
    start_and_wait(command, file, timeout, cancel, options)
}

fn start_and_wait(
    mut command: Command,
    file: &str,
    timeout: Duration,
    cancel: &Cancel,
    options: &RunOptions,
) -> Result<ProcessResult, RunError> {
    // Without this the child inherits this process's current directory, which for a portable run
    // is wherever the exe was launched from — often inside a user profile. Elevated as another
    // account, an inaccessible working directory fails the launch with "Access is denied" that
    // reads as though the executable were the problem. The system directory is readable by
    // every account.
    command
        .current_dir(win::system_directory())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);

    for (name, value) in &options.environment {
        command.env(name, value);
    }

    let mut child = command.spawn().map_err(|e| RunError::Start(format!("Failed to start {file}: {e}")))?;

    let stdout = Arc::new(Mutex::new(String::new()));
    let stderr = Arc::new(Mutex::new(String::new()));

    let out_reader = {
        let pipe = child.stdout.take();
        let sink = options.on_output_line.clone();
        let buffer = stdout.clone();
        thread::spawn(move || {
            if let Some(pipe) = pipe {
                read_lines(pipe, &buffer, sink.as_ref());
            }
        })
    };

    let err_reader = {
        let pipe = child.stderr.take();
        let buffer = stderr.clone();
        thread::spawn(move || {
            if let Some(pipe) = pipe {
                read_lines(pipe, &buffer, None);
            }
        })
    };

    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(e) => return Err(RunError::Start(format!("Lost track of {file}: {e}"))),
        }

        if cancel.is_cancelled() {
            kill_tree(&mut child);
            return Err(RunError::Cancelled);
        }

        if started.elapsed() >= timeout {
            kill_tree(&mut child);
            return Err(RunError::Timeout(format!("{file} did not exit within {}s.", timeout.as_secs())));
        }

        thread::sleep(Duration::from_millis(25));
    };

    let _ = out_reader.join();
    let _ = err_reader.join();

    let stdout = std::mem::take(&mut *stdout.lock().unwrap());
    let stderr = std::mem::take(&mut *stderr.lock().unwrap());

    Ok(ProcessResult { exit_code: status.code().unwrap_or(-1), stdout, stderr })
}

/// Reads a pipe to the end, splitting lines at \n, \r\n and a bare \r, and keeping them all.
fn read_lines(mut pipe: impl Read, buffer: &Mutex<String>, sink: Option<&LineSink>) {
    let mut bytes = [0u8; 8192];
    let mut line: Vec<u8> = Vec::new();
    let mut last_was_cr = false;

    let emit = |line: &mut Vec<u8>| {
        let text = String::from_utf8_lossy(line).into_owned();
        {
            let mut all = buffer.lock().unwrap();
            all.push_str(&text);
            all.push('\n');
        }
        if let Some(sink) = sink {
            // A failure in a progress display must not lose the output or the exit code.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sink(&text)));
        }
        line.clear();
    };

    loop {
        let n = match pipe.read(&mut bytes) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };

        for &b in &bytes[..n] {
            match b {
                b'\n' if last_was_cr => {}
                b'\n' | b'\r' => emit(&mut line),
                _ => line.push(b),
            }
            last_was_cr = b == b'\r';
        }
    }

    if !line.is_empty() {
        emit(&mut line);
    }
}

/// Stops a process and everything it started, as .NET's Kill(entireProcessTree) does.
pub fn kill_tree(child: &mut Child) {
    let pid = child.id().to_string();
    let taskkill = win::join(&win::system_directory(), "taskkill.exe");
    let _ = Command::new(taskkill)
        .args(["/PID", &pid, "/T", "/F"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status();
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd() -> String {
        win::join(&win::system_directory(), "cmd.exe")
    }

    #[test]
    fn captures_output_and_exit_code() {
        let result =
            run(&cmd(), &["/d", "/c", "echo one& echo two& exit 3"], Duration::from_secs(10), &Cancel::none()).unwrap();
        assert_eq!(result.exit_code, 3);
        assert!(result.stdout.contains("one"));
        assert!(result.stdout.contains("two"));
    }

    #[test]
    fn lines_arrive_as_they_come() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink_seen = seen.clone();
        let options = RunOptions {
            on_output_line: Some(Arc::new(move |l: &str| sink_seen.lock().unwrap().push(l.trim().to_string()))),
            ..Default::default()
        };
        run_with(&cmd(), &["/d", "/c", "echo a& echo b"], Duration::from_secs(10), &Cancel::none(), &options).unwrap();
        assert_eq!(*seen.lock().unwrap(), vec!["a", "b"]);
    }

    #[test]
    fn a_process_that_runs_too_long_is_stopped() {
        let ping = win::join(&win::system_directory(), "ping.exe");
        let started = Instant::now();
        let result = run(&ping, &["-n", "30", "127.0.0.1"], Duration::from_millis(500), &Cancel::none());
        assert!(matches!(result, Err(RunError::Timeout(_))));
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn environment_variables_reach_the_child() {
        let options =
            RunOptions { environment: vec![("UPROOT_TEST_VALUE".into(), "hello".into())], ..Default::default() };
        let result = run_with(
            &cmd(),
            &["/d", "/c", "echo %UPROOT_TEST_VALUE%"],
            Duration::from_secs(10),
            &Cancel::none(),
            &options,
        )
        .unwrap();
        assert!(result.stdout.contains("hello"));
    }
}
