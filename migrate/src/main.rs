mod attest;
mod cli;
mod error;
mod handoff;
mod manifest;
mod persist;
mod sign;
mod source;
mod target;
mod transport;

use cli::{Command, USAGE};
use error::MigrateError;
fn main() {
    let code = match run(std::env::args()) {
        Ok(()) => 0,
        Err(error) if error.is_usage() => {
            eprintln!("{error}\n\n{USAGE}");
            2
        }
        Err(error) => {
            eprintln!("FATAL: {error}");
            1
        }
    };
    std::process::exit(code);
}

fn run<I, S>(args: I) -> Result<(), MigrateError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    match cli::parse(args)? {
        Command::Help => {
            println!("{USAGE}");
            Ok(())
        }
        Command::Run(args) => {
            let _ = tracing_subscriber::fmt().with_target(false).try_init();
            execute(args)
        }
        Command::Sign(args) => sign::run(&args),
    }
}

pub(crate) fn execute(args: cli::Args) -> Result<(), MigrateError> {
    let channel = transport::DirTransport::open(&args.transport_dir, args.timeout)?;
    for (path, kind) in [
        (args.upgrade_document.as_path(), "upgrade document"),
        (args.attestation_bundle.as_path(), "attestation bundle"),
    ] {
        transport::trusted_outside_transport(path, channel.dir(), kind)?;
    }
    let loaded = manifest::authorize(&args.upgrade_document, &args.attestation_bundle)?;
    let sealing_key =
        zns_canon::sealing::derive_sealing_key(zns_canon::sealing::SealedTo::for_this_launch()?)
            .map_err(MigrateError::Tee)?;
    match args.role {
        cli::Role::Source => source::run(&sealing_key, &args, &loaded, &channel),
        cli::Role::Target => target::run(&sealing_key, &args, &loaded, &channel),
    }
}
