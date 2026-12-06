//! `colonia` CLI entry point.
//!
//! Three subcommands:
//! - `colonia run`: the real pipeline (recon -> validate -> prove),
//!   scope-checked throughout by the crates it calls into.
//! - `colonia keygen` / `colonia issue-scope`: **local development tools
//!   only**, clearly marked as such in their own `--help` text below --
//!   see `colonia_cli::keygen`/`colonia_cli::issue_scope`'s doc comments
//!   for why neither is the production key-management or
//!   scope-token-issuance story.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use colonia_cli::{
    ScopeTokenLoadError, TRIAGE_EGRESS_FILE, issue_scope, keygen, load_and_verify_scope_token,
    load_signing_key, run_pipeline, write_triage_egress_ledger,
};
use colonia_common::egress::MAX_SNIPPET_CHARS;
use colonia_common::openai_triage::{DEFAULT_TRIAGE_MODEL, ENV_OPENAI_API_KEY, OpenAiTriageEngine};
use colonia_common::scope::generate_dev_keypair;
use colonia_common::triage_contract::TriageEngine;
use colonia_common::trust::{TrustAnchors, issuer_fingerprint};

#[derive(Parser)]
#[command(
    name = "colonia",
    version,
    about = "Colonia: a scope-checked recon -> validate -> prove pipeline for authorized security testing."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Runs the full recon -> validate -> prove pipeline against one
    /// operator-authorized domain and writes signed artifacts plus a
    /// run-summary.json to --out.
    Run(RunArgs),
    /// LOCAL DEV TOOL, NOT THE PRODUCTION SIGNING FLOW: generates a
    /// throwaway Ed25519 keypair for local testing. A real deployment's
    /// prover/issuer identity must be managed and generated completely
    /// outside this codebase.
    Keygen(KeygenArgs),
    /// LOCAL DEV TOOL, NOT THE PRODUCTION ISSUANCE FLOW: self-signs a
    /// short-lived ScopeToken for local testing, using a keypair from
    /// `colonia keygen`. A real deployment's scope-token issuer is
    /// expected to run out-of-band, with real operator sign-off, not as a
    /// one-line local CLI command.
    IssueScope(IssueScopeArgs),
}

#[derive(clap::Args)]
struct RunArgs {
    /// The authorized domain to recon (queried against crt.sh unless
    /// --skip-crtsh is set).
    #[arg(long)]
    domain: String,
    /// Path to a signed ScopeToken JSON file authorizing this run. Loaded
    /// and verified (issuer, then signature, then expiry) before any
    /// pipeline stage runs -- a token from an unpinned issuer, an invalid
    /// one or an expired one is rejected immediately, with a specific
    /// reason, and nothing is scanned.
    #[arg(long)]
    scope_token: PathBuf,
    /// Public key of an issuer you trust to authorize scans: a file holding
    /// one line of hex-encoded, 32 raw Ed25519 public-key bytes (what
    /// `colonia keygen` writes to `issuer.pub`), obtained out-of-band from
    /// the issuer -- never taken from the scope token itself. Required.
    /// Pass it more than once to trust several issuers (for example while
    /// rotating a key). A token signed by any other key is refused, however
    /// valid its signature.
    #[arg(long = "issuer-pubkey", value_name = "FILE")]
    issuer_pubkey: Vec<PathBuf>,
    /// Directory to write signed artifacts, run-summary.json, and
    /// prover.pub (this run's prover public key) to.
    #[arg(long)]
    out: PathBuf,
    /// Skip crt.sh certificate-transparency enumeration entirely and recon
    /// only the hosts named by --seed-host. See colonia_cli's module doc
    /// for why this exists (crt.sh has, and can have, no entries for a
    /// domain like the Milestone 1 fixture's own `colonia.test`).
    #[arg(long)]
    skip_crtsh: bool,
    /// An additional known host (optionally `host:port`) to recon
    /// directly, alongside (or, with --skip-crtsh, instead of) whatever
    /// crt.sh discovers. May be passed more than once.
    #[arg(long = "seed-host")]
    seed_host: Vec<String>,
    /// Allow scanning loopback, private (RFC 1918), shared (RFC 6598) and
    /// unique-local addresses. By default the scanner refuses to connect to
    /// any address that is not globally routable, even when the name is in
    /// scope: a name under your control, or a hostile DNS answer, could
    /// otherwise point it at 127.0.0.1, your internal network or a cloud
    /// metadata service. This is the explicit opt-in for local fixtures and
    /// for authorized internal testing. Link-local (169.254.0.0/16, fe80::/10),
    /// cloud-metadata, multicast and reserved ranges stay blocked even with
    /// this flag. Never read from a scope token: it is your decision, not the
    /// token issuer's.
    #[arg(long)]
    allow_private_targets: bool,
    /// Load an existing prover signing key (see `colonia keygen`) instead
    /// of generating a fresh throwaway one for this run. Either way, this
    /// run's public key is written to --out/prover.pub so artifacts can
    /// always be verified afterwards without having to already know it.
    #[arg(long)]
    signing_key: Option<PathBuf>,
    /// Let ambiguous findings (Val B) be judged by OpenAI's triage model.
    /// Off by default: without this flag nothing is sent to OpenAI, even if
    /// OPENAI_API_KEY is set, and ambiguous findings are not promoted.
    /// With it, OPENAI_API_KEY must be set. What is sent: a redacted excerpt
    /// (at most 4000 characters) of the target's response plus Colonia's own
    /// technical signal. Secret values are replaced by markers and described
    /// only by length, provider prefix and character classes; they are not
    /// sent. Secrets in shapes Colonia does not recognise, and personal data
    /// that is not a secret, are not detected. Every message is recorded in
    /// OUT/triage-egress.json. Check the client's terms before using it.
    #[arg(long)]
    triage: bool,
}

#[derive(clap::Args)]
struct KeygenArgs {
    /// Directory to write issuer.key (hex-encoded 32-byte seed) and
    /// issuer.pub (hex-encoded 32-byte public key) to.
    #[arg(long)]
    out: PathBuf,
}

#[derive(clap::Args)]
struct IssueScopeArgs {
    /// The domain to authorize. The issued token grants both `domain`
    /// itself and `*.domain` (its subdomains) -- see
    /// `colonia_cli::issue_scope`'s doc comment.
    #[arg(long)]
    domain: String,
    /// How many days from now the token should remain valid.
    #[arg(long, default_value_t = 7)]
    days: i64,
    /// Path to a signing key produced by `colonia keygen` (its
    /// `issuer.key` file).
    #[arg(long)]
    key: PathBuf,
    /// Path to write the signed ScopeToken JSON to.
    #[arg(long)]
    out: PathBuf,
    /// An additional exact `host` or `host:port` to authorize, beyond
    /// `domain`/`*.domain`. May be passed more than once. See
    /// `colonia_cli::issue_scope`'s doc comment for why this exists.
    #[arg(long = "extra-domain")]
    extra_domain: Vec<String>,
    /// ELEVATED PERMISSION (distinct from authorizing a domain scan): sets
    /// the signed `active_exploitation_authorized=true` bit on the issued
    /// token. Required before Colonia may drive active tools such as sqlmap
    /// for `SqlInjection`. Off by default — must never be grantable by
    /// accident. Domain scope (`--domain` / `--extra-domain`) alone is not
    /// enough for active exploitation.
    #[arg(
        long = "allow-active-exploitation",
        help = "ELEVATED PERMISSION: set active_exploitation_authorized=true \
                (required for sqlmap / SqlInjection). Distinct from --domain \
                scan scope. Off by default."
    )]
    allow_active_exploitation: bool,
}

fn init_tracing() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();
}

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();
    let cli = Cli::parse();
    match cli.command {
        Command::Run(args) => run_command(args).await,
        Command::Keygen(args) => keygen_command(args),
        Command::IssueScope(args) => issue_scope_command(args),
    }
}

/// Scan targets are reached directly: a proxy resolves names itself, which
/// would bypass the address policy, so proxy settings are ignored for them (the
/// fixed third-party services, crt.sh and the OpenAI API, still honor them).
/// Say so, rather than let an operator assume their egress proxy is in the path.
fn warn_if_proxy_configured() {
    let set: Vec<&str> = [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ]
    .into_iter()
    .filter(|name| std::env::var_os(name).is_some_and(|v| !v.is_empty()))
    .collect();
    if !set.is_empty() {
        eprintln!(
            "WARNING: {} set. Requests to scan targets ignore proxy settings (a proxy resolves \
             names itself, which would bypass the address policy); crt.sh and the OpenAI API \
             still use it.",
            set.join(", ")
        );
    }
}

async fn run_command(args: RunArgs) -> ExitCode {
    // Fail before anything else: an explicit request for triage must not be
    // silently dropped because the key is missing.
    if args.triage && !openai_api_key_is_set() {
        eprintln!(
            "FAIL: --triage needs {ENV_OPENAI_API_KEY} to be set; nothing was scanned. \
             Drop --triage to run without sending anything to OpenAI."
        );
        return ExitCode::FAILURE;
    }

    // The trust anchors come first, before the token is even read: with
    // nothing pinned there is no token that could be accepted.
    if args.issuer_pubkey.is_empty() {
        eprintln!(
            "FAIL: --issuer-pubkey <FILE> is required, nothing was scanned. A scope token's \
             signature only proves it is self-consistent, because the issuer's key is inside \
             the token; you must name the issuer you trust, obtained out-of-band. \
             `colonia keygen` writes the public half to issuer.pub."
        );
        return ExitCode::FAILURE;
    }
    let anchors = match TrustAnchors::from_files(&args.issuer_pubkey) {
        Ok(anchors) => anchors,
        Err(err) => {
            eprintln!("FAIL: --issuer-pubkey rejected, nothing was scanned: {err}");
            return ExitCode::FAILURE;
        }
    };
    let token = match load_and_verify_scope_token(&args.scope_token, &anchors) {
        Ok(token) => token,
        Err(err) => {
            print_scope_token_load_failure(&err);
            return ExitCode::FAILURE;
        }
    };
    eprintln!(
        "scope token issued by {} (one of {} pinned issuer key(s))",
        issuer_fingerprint(&token.issuer_pubkey),
        anchors.len()
    );

    let policy = if args.allow_private_targets {
        eprintln!(
            "WARNING: --allow-private-targets: loopback, private, shared and unique-local \
             addresses are permitted as scan targets. Link-local, cloud-metadata, multicast and \
             reserved ranges stay blocked."
        );
        colonia_common::net_policy::AddressPolicy::AllowPrivate
    } else {
        tracing::info!("address policy: public addresses only (see --allow-private-targets)");
        colonia_common::net_policy::AddressPolicy::PublicOnly
    };
    let token = token.with_address_policy(policy);
    warn_if_proxy_configured();

    // `http` talks to scan targets, so its redirects are held to the scope
    // token: an in-scope host must not be able to send the scanner to a host
    // that was never authorized (see colonia_validator::scoped_client).
    let http = colonia_validator::scoped_client(&token, std::time::Duration::from_secs(10))
        .expect("reqwest client");
    // crt.sh and the OpenAI API are fixed third-party services, not scan
    // targets, so they get an ordinary client.
    #[allow(clippy::disallowed_methods)] // fixed third-party services, not scan targets
    let service_http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .expect("reqwest client");
    let recon = match colonia_recon::Recon::with_system_resolver(service_http.clone()) {
        Ok(recon) => recon,
        Err(err) => {
            eprintln!("FAIL: could not construct the system DNS resolver: {err:#}");
            return ExitCode::FAILURE;
        }
    };

    let signing_key = match &args.signing_key {
        Some(path) => match load_signing_key(path) {
            Ok(key) => key,
            Err(err) => {
                eprintln!("FAIL: {err:#}");
                return ExitCode::FAILURE;
            }
        },
        // No persistent identity supplied: Milestone 1 has no production
        // key-management story yet (see colonia_common::scope::generate_dev_keypair's
        // own doc comment), so a fresh throwaway key is generated per run.
        // Its public half is always written to --out/prover.pub below, so
        // this run's artifacts remain independently verifiable regardless.
        None => generate_dev_keypair(),
    };

    let crtsh_options = colonia_recon::CrtShOptions::default();

    // Val B: Prover already gates NeedsProof on TriageEngine regardless of
    // caller. The live OpenAI client is wired only when the operator passed
    // --triage: a key in the environment is not consent to send target data
    // to a third party. Otherwise pass None and NeedsProof fails closed
    // (Confirmed unchanged). SqlInjection NeedsProof skips TriageEngine and
    // uses sqlmap + active exploitation auth instead.
    let triage_engine = if args.triage {
        match OpenAiTriageEngine::from_env(service_http.clone()) {
            Ok(engine) => {
                eprintln!(
                    "TRIAGE ENABLED (--triage): ambiguous findings may be sent to OpenAI \
                     (api.openai.com, model {DEFAULT_TRIAGE_MODEL}).\n  \
                     Sent: a redacted excerpt (at most {MAX_SNIPPET_CHARS} characters) of the target's \
                     response and Colonia's own technical signal. Secret values are replaced by \
                     markers and described by length, provider prefix and character classes only.\n  \
                     Not detected: secrets in unrecognised shapes, and personal data that is not a secret.\n  \
                     Every message is recorded in {}/{TRIAGE_EGRESS_FILE}.",
                    args.out.display()
                );
                Some(engine)
            }
            Err(err) => {
                eprintln!("FAIL: --triage could not start the OpenAI engine: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        if openai_api_key_is_set() {
            eprintln!(
                "NOTE: {ENV_OPENAI_API_KEY} is set but --triage was not passed: nothing is sent to \
                 OpenAI, and ambiguous findings fail closed at the prover gate."
            );
        }
        tracing::info!("Val B TriageEngine: none (--triage not passed)");
        None
    };
    let triage: Option<&dyn TriageEngine> = triage_engine
        .as_ref()
        .map(|engine| engine as &dyn TriageEngine);

    let sqlmap_config = colonia_prover::SqlmapApiConfig::from_env();
    if let Some(ref cfg) = sqlmap_config {
        tracing::info!(
            base_url = %cfg.base_url,
            "SqlInjection proving: sqlmapapi configured (active-exploitation \
             auth still required on the scope token)"
        );
    } else {
        tracing::info!(
            "SqlInjection proving: sqlmapapi not configured \
             (SQLMAP_API_USERNAME/PASSWORD unset); SQLi candidates fail closed"
        );
    }
    let sqlmap = sqlmap_config.as_ref();

    let result = run_pipeline(
        &token,
        &args.domain,
        &recon,
        &http,
        colonia_validator::DEFAULT_FINGERPRINTS,
        &signing_key,
        &args.out,
        &crtsh_options,
        &args.seed_host,
        args.skip_crtsh,
        triage,
        sqlmap,
    )
    .await;

    // Recorded whether or not the pipeline succeeded: what was sent before a
    // failure was still sent.
    if let Some(engine) = &triage_engine {
        let records = engine.egress_records();
        match write_triage_egress_ledger(&args.out, &records) {
            Ok(path) => eprintln!(
                "triage: {} message(s) sent to OpenAI; record written to {}",
                records.len(),
                path.display()
            ),
            Err(err) => eprintln!(
                "WARNING: {} message(s) were sent to OpenAI but the record could not be written: {err:#}",
                records.len()
            ),
        }
    }

    match result {
        Ok(summary) => {
            println!(
                "PASS: pipeline complete -- {findings} finding(s) written to {out}",
                findings = summary.total_findings,
                out = args.out.display()
            );
            println!(
                "{}",
                serde_json::to_string_pretty(&summary)
                    .unwrap_or_else(|_| "<failed to render run summary as JSON>".to_string())
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("FAIL: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn openai_api_key_is_set() -> bool {
    std::env::var(ENV_OPENAI_API_KEY).is_ok_and(|key| !key.trim().is_empty())
}

fn print_scope_token_load_failure(err: &ScopeTokenLoadError) {
    eprintln!("FAIL: --scope-token rejected, nothing was scanned: {err}");
}

fn keygen_command(args: KeygenArgs) -> ExitCode {
    eprintln!(
        "colonia keygen: LOCAL DEV TOOL ONLY -- generating a throwaway Ed25519 keypair. \
         This is NOT how a real deployment should manage its signing identity."
    );
    match keygen(&args.out) {
        Ok((key_path, pub_path)) => {
            println!(
                "PASS: wrote {key} and {pubk}",
                key = key_path.display(),
                pubk = pub_path.display()
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("FAIL: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn issue_scope_command(args: IssueScopeArgs) -> ExitCode {
    eprintln!(
        "colonia issue-scope: LOCAL DEV TOOL ONLY -- self-signing a scope token for local \
         testing. This is NOT how a real deployment should issue authorization to scan a \
         domain; that requires real, out-of-band operator sign-off."
    );
    let signing_key = match load_signing_key(&args.key) {
        Ok(key) => key,
        Err(err) => {
            eprintln!("FAIL: {err:#}");
            return ExitCode::FAILURE;
        }
    };

    let token = issue_scope(
        &args.domain,
        &args.extra_domain,
        args.days,
        &signing_key,
        args.allow_active_exploitation,
    );
    let json = match serde_json::to_string_pretty(&token) {
        Ok(json) => json,
        Err(err) => {
            eprintln!("FAIL: could not serialize the issued scope token: {err}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(parent) = args.out.parent()
        && !parent.as_os_str().is_empty()
        && let Err(err) = std::fs::create_dir_all(parent)
    {
        eprintln!("FAIL: could not create directory for --out ({parent:?}): {err}");
        return ExitCode::FAILURE;
    }
    match std::fs::write(&args.out, json) {
        Ok(()) => {
            let wildcard = format!("*.{domain}", domain = args.domain);
            let extras = if args.extra_domain.is_empty() {
                String::new()
            } else {
                format!(", {extra_domains:?}", extra_domains = args.extra_domain)
            };
            let active = if args.allow_active_exploitation {
                ", active_exploitation_authorized=true (ELEVATED: active \
                 tools such as sqlmap for SqlInjection are authorized)"
            } else {
                ", active_exploitation_authorized=false (domain scan only; \
                 active exploitation still refused)"
            };
            println!(
                "PASS: wrote a scope token authorizing {domain:?}, {wildcard:?}{extras}{active} to {out}",
                domain = args.domain,
                out = args.out.display()
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("FAIL: could not write {out:?}: {err}", out = args.out);
            ExitCode::FAILURE
        }
    }
}
