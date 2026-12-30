use naome_protocol::cli;
use std::{io::Write, process::ExitCode};

fn main() -> ExitCode {
    let Err(error) = cli::execute(std::env::args_os()) else {
        return ExitCode::SUCCESS;
    };
    let code = if let Some(syntax) = error.downcast_ref::<clap::Error>() {
        if !syntax.use_stderr() {
            return if syntax.print().is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
        }
        ExitCode::from(syntax.exit_code() as u8)
    } else {
        ExitCode::FAILURE
    };
    let _ = writeln!(std::io::stderr().lock(), "{}", cli::error_report(&error));
    code
}
