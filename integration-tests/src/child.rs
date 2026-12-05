//! Owned subprocess with optional captured stderr.

use std::path::PathBuf;
use std::process::{Child, ExitStatus};

pub(crate) struct ChildProcess {
    name: &'static str,
    child: Child,
    stderr_path: Option<PathBuf>,
    exit: Option<ExitStatus>,
}

impl ChildProcess {
    pub(crate) fn new(name: &'static str, child: Child, stderr_path: Option<PathBuf>) -> Self {
        Self {
            name,
            child,
            stderr_path,
            exit: None,
        }
    }

    pub(crate) fn is_running(&mut self) -> bool {
        if self.exit.is_some() {
            return false;
        }
        match self.child.try_wait() {
            Ok(None) => true,
            Ok(Some(status)) => {
                self.exit = Some(status);
                false
            }
            Err(_) => false,
        }
    }

    /// The log so far.
    ///
    /// A character the child is still writing when the read lands is left
    /// out until a later read, and any other invalid byte is replaced. So
    /// every read starts with the text of the one before, and a length
    /// taken from one read is a mark into every later one.
    pub(crate) fn log_text(&self) -> String {
        let Some(path) = &self.stderr_path else {
            return String::new();
        };
        let mut bytes = std::fs::read(path).unwrap_or_default();
        // `error_len() == None`: the read cut off a character at its end.
        if let Err(error) = std::str::from_utf8(&bytes) {
            if error.error_len().is_none() {
                bytes.truncate(error.valid_up_to());
            }
        }
        String::from_utf8_lossy(&bytes).into_owned()
    }

    pub(crate) fn exit_detail(&self) -> String {
        let status = match self.exit {
            Some(s) => s.to_string(),
            None => "still running".to_string(),
        };
        let tail = tail_lines(&self.log_text(), 80);
        if tail.is_empty() {
            format!("{}: {status}", self.name)
        } else {
            format!("{}: {status}\n{tail}", self.name)
        }
    }

    pub(crate) fn kill_and_reap(&mut self) {
        let _ = self.child.kill();
        if let Ok(status) = self.child.wait() {
            self.exit = Some(status);
        }
    }
}

impl Drop for ChildProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn tail_lines(s: &str, n: usize) -> String {
    let mut lines: Vec<&str> = s.lines().rev().take(n).collect();
    lines.reverse();
    lines.join("\n")
}
