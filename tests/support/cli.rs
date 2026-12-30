//! Exercise real processes and check the transport before using domain data.
use anyhow::Result;
use serde_json::Value;
use std::{
    ffi::OsStr,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

pub fn pipe(command: &mut Command, input: &[u8]) -> Result<Output> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child.stdin.take().unwrap().write_all(input)?;
    Ok(child.wait_with_output()?)
}

pub fn report(out: &Output) -> Result<Value> {
    assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
    let frame: Value = serde_json::from_slice(&out.stdout)?;
    assert!(matches!(
        frame["status"].as_str(),
        Some("complete" | "partial" | "open")
    ));
    assert!(frame["next_action"].is_string() && frame["effect"].is_string());
    assert!(frame.get("data").is_some());
    Ok(frame)
}

pub fn data(out: &Output) -> Result<Value> {
    Ok(report(out)?["data"].take())
}

/// A single failed request. Terminal sessions may also have completed frames.
pub fn failure(out: &Output) -> Result<Value> {
    assert!(out.stdout.is_empty(), "{out:?}");
    let issue: Value = serde_json::from_slice(&out.stderr)?;
    assert_eq!(issue["status"], "failed");
    assert!(
        issue["code"].is_string()
            && issue["next_action"].is_string()
            && issue["effect"].is_string()
    );
    let exit = if issue["code"] == "invalid_arguments" {
        2
    } else {
        1
    };
    assert_eq!(out.status.code(), Some(exit));
    Ok(issue)
}

pub fn explicit(root: &Path, db: impl AsRef<OsStr>, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_nao"));
    command
        .current_dir(root)
        .arg("--full-ids")
        .arg("--db")
        .arg(db)
        .args(args);
    command
}

pub fn run_json(root: &Path, db: impl AsRef<OsStr>, args: &[&str]) -> Result<Value> {
    data(&explicit(root, db, args).output()?)
}

/// Select the working file through NAO_ARCHIVE, including tests of explicit overrides.
pub struct Cli<'a>(pub &'a Path, pub &'a Path);

impl Cli<'_> {
    /// Compare complete identities in conformance fixtures.
    pub fn command(&self, args: &[&str]) -> Command {
        let mut command = self.local();
        command.arg("--full-ids").args(args);
        command
    }
    pub fn local(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_nao"));
        command.current_dir(self.1).env("NAO_ARCHIVE", self.0);
        command
    }
    pub fn invoke(&self, args: &[&str]) -> Result<Output> {
        Ok(self.command(args).output()?)
    }
    pub fn stdin(&self, args: &[&str], data: &[u8]) -> Result<Output> {
        pipe(&mut self.command(args), data)
    }
    pub fn run(&self, args: &[&str]) -> Result<Value> {
        data(&self.invoke(args)?)
    }
    pub fn report(&self, args: &[&str]) -> Result<Value> {
        report(&self.invoke(args)?)
    }
    pub fn reject(&self, args: &[&str], code: &str) -> Result<Value> {
        let error = failure(&self.invoke(args)?)?;
        assert_eq!(error["code"], code, "{args:?}: {error}");
        Ok(error)
    }
}
