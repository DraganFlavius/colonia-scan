//! `colonia` CLI entry point.
//!
//! **Scaffolding only.** No subcommand here performs any network I/O yet.
//! When one does, it MUST accept a scope token (e.g. a path to a signed
//! `colonia_common::scope::ScopeToken` JSON file) and call
//! `colonia_common::scope::assert_in_scope` before doing anything else —
//! see `crates/colonia-common/CONTRACT.md`.

use clap::Parser;

/// Colonia: authorized-scope security scanning pipeline.
#[derive(Debug, Parser)]
#[command(name = "colonia", version, about)]
struct Cli {
    // No subcommands are implemented yet (Milestone 1 scaffolding).
}

fn main() -> anyhow::Result<()> {
    let _cli = Cli::parse();
    println!("colonia: no subcommands implemented yet (Milestone 1 scaffolding)");
    Ok(())
}
