use anyhow::{Result, ensure};
use clap::Parser;
use naome_protocol::cli::{self, ArchiveCommand};
use std::{path::PathBuf, process::ExitCode};

#[derive(Parser)]
#[command(
    name = "nao",
    bin_name = "nao",
    version,
    about = "Store, exchange and evaluate immutable research evidence",
    after_help = "Command failures report one JSON object with code and error on stderr. The assess-session command reports individual request failures on stdout."
)]
struct Cli {
    /// Local archive path. Defaults to the absolute NAO_ARCHIVE path, or evidence.nao here. Select --db explicitly if evidence.sqlite exists.
    #[arg(long, global = true)]
    db: Option<PathBuf>,
    #[command(subcommand)]
    command: ArchiveCommand,
}
fn main() -> ExitCode {
    let args = match Cli::try_parse() {
        Ok(args) => args,
        Err(error) if !error.use_stderr() => error.exit(),
        Err(error) => {
            let status = error.exit_code() as u8;
            eprintln!("{}", cli::error_report(&error.into()));
            return ExitCode::from(status);
        }
    };
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", cli::error_report(&error));
            ExitCode::FAILURE
        }
    }
}

fn run(args: Cli) -> Result<()> {
    let db = match args.db {
        Some(path) => path,
        None => match std::env::var_os("NAO_ARCHIVE") {
            Some(path) => {
                let path = PathBuf::from(path);
                ensure!(
                    path.is_absolute(),
                    naome_protocol::store::ArchiveError::AmbiguousArchivePath
                );
                path
            }
            None => {
                if !matches!(
                    args.command,
                    ArchiveCommand::Capabilities
                        | ArchiveCommand::Specification { .. }
                        | ArchiveCommand::Kit { .. }
                        | ArchiveCommand::Trial { .. }
                        | ArchiveCommand::Suite { .. }
                        | ArchiveCommand::Grade { .. }
                        | ArchiveCommand::Keygen { .. }
                ) {
                    ensure!(
                        !std::path::Path::new("evidence.sqlite").try_exists()?,
                        naome_protocol::store::ArchiveError::AmbiguousArchivePath
                    );
                }
                PathBuf::from("evidence.nao")
            }
        },
    };
    cli::run(args.command, db)
}
