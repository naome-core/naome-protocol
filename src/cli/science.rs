use super::{Archive, Id, Path, PathBuf, Result, Subcommand, input, print};
use crate::profile::READ_ONLY;

#[derive(clap::Args)]
pub struct Arguments {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Admit exactly the listed definitions, evaluators and assumptions by ID.
    /// No notice keys are included. Use put for a policy with authorities.
    Admit {
        receiver: String,
        /// JSON array of distinct definition IDs, or - for stdin. Include every dependency.
        definitions: PathBuf,
        /// Access descriptor ID. Defaults to read only.
        #[arg(long)]
        access: Option<Id>,
    },
    /// Recompute a reported value or an evaluator's conclusion without issuing a verdict.
    /// Use assess with a defined-rule argument to check notices and a claim.
    Compute {
        head: Id,
        policy: Id,
        /// Occurrence or derivation ID.
        input: Id,
        /// Convert a numeric result to this exact unit definition. Default is the reference scale.
        #[arg(long)]
        unit: Option<Id>,
        /// Limit dependency traversal and interpreter work separately. Maximum 100000.
        #[arg(long, default_value_t = 10000)]
        budget: usize,
    },
}

pub(super) fn run(path: &Path, args: Arguments) -> Result<()> {
    match args.command {
        Command::Admit {
            receiver,
            definitions,
            access,
        } => {
            let selected: Vec<Id> = input(&definitions)?;
            print(Archive::open(path)?.science_policy(
                &receiver,
                &selected,
                access.unwrap_or(Id::blob(READ_ONLY)),
            )?)
        }
        Command::Compute {
            head,
            policy,
            input,
            unit,
            budget,
        } => print(Archive::open_for_read(path)?.compute(head, policy, input, unit, budget)?),
    }
}
