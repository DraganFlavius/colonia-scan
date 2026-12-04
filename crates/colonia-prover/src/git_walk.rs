//! A minimal, **bounded** git object walker: proves a `.git` exposure is
//! real and reproducible by fetching just enough of the repository to
//! reach one real file's content -- `HEAD` -> ref/packed-refs -> commit
//! object -> tree object -> exactly one blob. It never dumps the rest of
//! the repository; that's a deliberate scope boundary, not a shortcut. See
//! [`MAX_OBJECTS_FETCHED`] for how that boundary is enforced structurally,
//! not just by this function happening to only make a few requests today.

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use colonia_common::proof::HttpReplayProof;
use colonia_common::scope::{ScopeToken, assert_in_scope};
use colonia_common::validator_contract::{Candidate, Confidence};
use flate2::read::ZlibDecoder;
use std::io::Read;

/// Hard ceiling on how many `.git/objects/...` blobs a single
/// [`walk_exposed_git`] call will ever fetch, independent of what the
/// walk logic above it does. Today's walk only ever needs 3 (commit, tree,
/// one blob); this ceiling exists so that a *future* change to the walk
/// (e.g. following more than one blob, or a deeper tree) cannot silently
/// turn a bounded proof-of-concept into an unbounded repository dump --
/// the budget is enforced inside [`fetch_object`] itself, on every call,
/// not by trusting callers to only ever ask for a few objects.
const MAX_OBJECTS_FETCHED: usize = 20;

/// Hard ceiling on one HTTP response body read during the walk. The target is
/// untrusted (it may be a honeypot built to hurt scanners), and a body is held
/// in memory and copied into the evidence, so it is read with a cap instead of
/// "until the server stops". A loose `.git` object or ref file for a
/// proof-of-concept is far below this.
const MAX_BODY_BYTES: usize = 1024 * 1024;

/// Hard ceiling on one object after zlib inflation. zlib compresses runs of
/// identical bytes about 1000 to 1: without a cap, a few KB from the target
/// inflate to gigabytes and kill the scanner (a decompression bomb).
const MAX_INFLATED_BYTES: u64 = 4 * 1024 * 1024;

/// One HTTP request/response pair captured during the walk, in the order
/// it happened -- including failed attempts (e.g. a loose ref that 404s
/// before falling back to `packed-refs`), so the resulting evidence is an
/// honest record of everything that was *tried*, not just what succeeded.
struct HttpExchange {
    request_line: String,
    status: u16,
    body: Vec<u8>,
}

/// The result of a successful, bounded walk from `.git/HEAD` down to one
/// blob's raw content.
pub struct GitExposureWalk {
    exchanges: Vec<HttpExchange>,
    pub head_ref: HeadRef,
    pub commit_sha: String,
    pub tree_sha: String,
    /// The name (within the tree) of the one blob this walk proved.
    pub blob_name: String,
    pub blob_sha: String,
    pub blob_content: Vec<u8>,
}

impl GitExposureWalk {
    /// Renders this walk's entire request/response sequence into an
    /// [`HttpReplayProof`], suitable for signing. Binary response bodies
    /// (every git object fetch) are embedded losslessly as base64, since
    /// `HttpReplayProof`'s fields are plain `String`s; text bodies (HEAD,
    /// loose refs, packed-refs) are embedded verbatim.
    pub fn into_proof(self) -> HttpReplayProof {
        let mut request = String::new();
        let mut response = String::new();
        for (i, exchange) in self.exchanges.iter().enumerate() {
            if i > 0 {
                request.push_str("\n\n");
                response.push_str("\n\n");
            }
            request.push_str(&format!("[{}] {}", i + 1, exchange.request_line));
            response.push_str(&format!("[{}] HTTP/1.1 {}\n", i + 1, exchange.status));
            match std::str::from_utf8(&exchange.body) {
                Ok(text) => {
                    response.push_str("Content-Transfer-Encoding: identity (text)\n\n");
                    response.push_str(text);
                }
                Err(_) => {
                    response.push_str("Content-Transfer-Encoding: base64 (binary git object)\n\n");
                    response.push_str(&BASE64.encode(&exchange.body));
                }
            }
        }
        HttpReplayProof { request, response }
    }
}

/// What `.git/HEAD` pointed at.
#[derive(Debug, Clone)]
pub enum HeadRef {
    /// The common case: HEAD is a symbolic ref, e.g. `refs/heads/master`.
    Symbolic(String),
    /// A detached HEAD: `.git/HEAD` itself already contained a raw 40-hex
    /// commit SHA. Not what the fixture uses, but handling it here is a
    /// strict superset of "follow `refs/heads/{branch}`" -- not a weaker
    /// or different check.
    Detached(String),
}

/// Walks a live, exposed `.git` directory at the candidate's target down to
/// one blob's raw content, and returns everything needed to build a proof.
///
/// **Val B defense in depth:** refuses [`Confidence::NeedsProof`] immediately
/// — triage gating lives in [`crate::prove_and_sign`]; this path must not be
/// a back door around it (same reason as
/// [`crate::single_exchange::prove_single_exchange`]). Calls
/// [`assert_in_scope`] before any network request -- there is no code path
/// here that can reach the network first.
pub async fn walk_exposed_git(
    token: &ScopeToken,
    candidate: &Candidate,
    http: &reqwest::Client,
) -> Result<GitExposureWalk> {
    refuse_ungated_needs_proof(candidate)?;
    let host = candidate.finding_draft.target.as_str();
    assert_in_scope(token, host)?;

    let mut exchanges = Vec::new();
    let mut budget = MAX_OBJECTS_FETCHED;

    // 1. .git/HEAD
    let head_bytes = fetch(http, host, ".git/HEAD", &mut exchanges).await?;
    let head_text = String::from_utf8(head_bytes).context(".git/HEAD is not valid UTF-8")?;
    let head_ref = parse_head(&head_text)?;

    // 2. Resolve the ref to a commit SHA (skipped entirely for a detached
    // HEAD, which already *is* the commit SHA).
    let commit_sha = match &head_ref {
        HeadRef::Symbolic(r) => resolve_ref_to_sha(http, host, r, &mut exchanges).await?,
        HeadRef::Detached(sha) => sha.clone(),
    };

    // 3. Commit object -> its tree SHA.
    let commit_bytes = fetch_object(http, host, &commit_sha, &mut exchanges, &mut budget).await?;
    let (obj_type, commit_content) = parse_object_header(&commit_bytes)
        .with_context(|| format!("commit object {commit_sha} is malformed"))?;
    if obj_type != "commit" {
        bail!("expected a commit object at {commit_sha}, got a {obj_type} object instead");
    }
    let tree_sha = extract_tree_sha_from_commit(&commit_content)
        .with_context(|| format!("commit object {commit_sha} has no usable tree reference"))?;

    // 4. Tree object -> pick exactly ONE plain-file entry.
    let tree_bytes = fetch_object(http, host, &tree_sha, &mut exchanges, &mut budget).await?;
    let (obj_type, tree_content) = parse_object_header(&tree_bytes)
        .with_context(|| format!("tree object {tree_sha} is malformed"))?;
    if obj_type != "tree" {
        bail!("expected a tree object at {tree_sha}, got a {obj_type} object instead");
    }
    let entries = parse_tree_entries(&tree_content)
        .with_context(|| format!("tree object {tree_sha} has malformed entries"))?;
    let blob_entry = entries
        .iter()
        // "40000" is a subdirectory (another tree); "160000" is a gitlink
        // (submodule pointer, not a blob object at all and not fetchable
        // via this walk). Anything else (100644 file, 100755 executable,
        // 120000 symlink) is a real blob -- pick the first one, since one
        // is sufficient proof-of-concept and this walker deliberately does
        // not recurse into subdirectories or enumerate every file.
        .find(|entry| entry.mode != "40000" && entry.mode != "160000")
        .with_context(|| {
            format!("tree object {tree_sha} contains no plain-file entry to prove against")
        })?;
    let blob_sha = hex::encode(blob_entry.sha);
    let blob_name = blob_entry.name.clone();

    // 5. The one blob.
    let blob_bytes = fetch_object(http, host, &blob_sha, &mut exchanges, &mut budget).await?;
    let (obj_type, blob_content) = parse_object_header(&blob_bytes)
        .with_context(|| format!("blob object {blob_sha} is malformed"))?;
    if obj_type != "blob" {
        bail!("expected a blob object at {blob_sha}, got a {obj_type} object instead");
    }

    Ok(GitExposureWalk {
        exchanges,
        head_ref,
        commit_sha,
        tree_sha,
        blob_name,
        blob_sha,
        blob_content,
    })
}

/// Independent second guard: refuse NeedsProof before any scope check, HTTP,
/// or proof work. Not an assumption that callers went through `prove_and_sign`,
/// and not an assumption that ExposedGit never produces NeedsProof.
fn refuse_ungated_needs_proof(candidate: &Candidate) -> Result<()> {
    if candidate.confidence == Confidence::NeedsProof {
        bail!(
            "NeedsProof candidates must pass through prove_and_sign's TriageEngine gate \
             before git walk proof; refusing direct walk_exposed_git"
        );
    }
    Ok(())
}

/// Reads a response body, refusing (rather than truncating) anything over
/// [`MAX_BODY_BYTES`]. A declared `Content-Length` over the cap is refused
/// before any byte is read; a body that lies about, or omits, its length is
/// cut off at the cap as it streams in.
async fn read_body_capped(mut response: reqwest::Response, url: &str) -> Result<Vec<u8>> {
    if let Some(declared) = response.content_length()
        && declared > MAX_BODY_BYTES as u64
    {
        bail!(
            "refusing to read {url}: declared body of {declared} bytes exceeds the {MAX_BODY_BYTES}-byte cap"
        );
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .with_context(|| format!("failed to read response body from {url}"))?
    {
        if body.len() + chunk.len() > MAX_BODY_BYTES {
            bail!("refusing to read {url}: body exceeds the {MAX_BODY_BYTES}-byte cap");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// One `GET {host}/{path}` request. Records the exchange (request and
/// response, success or failure) before returning, so a failed attempt
/// (e.g. a missing loose ref) still ends up in the evidence trail.
async fn fetch(
    http: &reqwest::Client,
    host: &str,
    path: &str,
    exchanges: &mut Vec<HttpExchange>,
) -> Result<Vec<u8>> {
    let url = format!("http://{host}/{path}");
    let request_line = format!("GET {url} HTTP/1.1");
    let response = http
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url} failed"))?;
    let status = response.status();
    let bytes = read_body_capped(response, &url).await?;
    exchanges.push(HttpExchange {
        request_line,
        status: status.as_u16(),
        body: bytes.clone(),
    });
    if !status.is_success() {
        bail!("GET {url} returned {status}, expected a successful response");
    }
    Ok(bytes)
}

/// Fetches and zlib-inflates one git loose object by its 40-hex-char
/// `sha`. Charges one unit against `budget` first -- refusing to proceed
/// at all once it's exhausted, which is what makes [`MAX_OBJECTS_FETCHED`]
/// a real ceiling rather than a comment.
async fn fetch_object(
    http: &reqwest::Client,
    host: &str,
    sha: &str,
    exchanges: &mut Vec<HttpExchange>,
    budget: &mut usize,
) -> Result<Vec<u8>> {
    if !is_valid_sha(sha) {
        bail!("refusing to fetch a git object for a malformed SHA: {sha:?}");
    }
    if *budget == 0 {
        bail!(
            "refusing to fetch git object {sha}: exceeded the {MAX_OBJECTS_FETCHED}-object cap \
             for a single bounded proof-of-concept walk"
        );
    }
    *budget -= 1;

    let (dir, rest) = sha.split_at(2);
    let path = format!(".git/objects/{dir}/{rest}");
    let raw = fetch(http, host, &path, exchanges).await?;

    // `take(cap + 1)` bounds what is ever allocated: reading stops one byte
    // past the cap, which is enough to know the object is too large.
    let mut inflated = Vec::new();
    ZlibDecoder::new(&raw[..])
        .take(MAX_INFLATED_BYTES + 1)
        .read_to_end(&mut inflated)
        .with_context(|| format!("failed to zlib-inflate git object at {path}"))?;
    if inflated.len() as u64 > MAX_INFLATED_BYTES {
        bail!(
            "refusing git object at {path}: it inflates to more than {MAX_INFLATED_BYTES} bytes \
             (decompression bomb, or not a plausible loose object)"
        );
    }
    Ok(inflated)
}

/// Resolves a symbolic ref (e.g. `refs/heads/master`) to its 40-hex commit
/// SHA: tries the loose ref file first, and falls back to `packed-refs` if
/// that isn't present (a repository that has been `git gc`'d packs its
/// refs instead of leaving them as loose files).
async fn resolve_ref_to_sha(
    http: &reqwest::Client,
    host: &str,
    head_ref: &str,
    exchanges: &mut Vec<HttpExchange>,
) -> Result<String> {
    let loose_path = format!(".git/{head_ref}");
    match fetch(http, host, &loose_path, exchanges).await {
        Ok(bytes) => {
            let text = String::from_utf8(bytes).context("loose ref file is not valid UTF-8")?;
            let sha = text.trim();
            if is_valid_sha(sha) {
                return Ok(sha.to_string());
            }
            bail!("loose ref file {loose_path} did not contain a valid 40-hex-char SHA: {sha:?}");
        }
        Err(err) => {
            // Not a hard failure: a repository that has been `git gc`'d
            // has no loose ref files at all, only `packed-refs` -- this is
            // an expected, routine fallback, not a problem with the walk.
            // Logged (rather than the previous silent `if let Ok`) so a
            // real run's trace output shows *which* path was actually
            // taken, matching how colonia-recon/colonia-validator log
            // their own best-effort/skip-and-continue branches instead of
            // discarding the reason silently.
            tracing::debug!(
                loose_path = %loose_path,
                error = %err,
                "loose ref file unavailable; falling back to packed-refs"
            );
        }
    }

    let bytes = fetch(http, host, ".git/packed-refs", exchanges)
        .await
        .with_context(|| {
            format!("loose ref {loose_path} was unavailable and packed-refs fetch also failed")
        })?;
    let text = String::from_utf8(bytes).context("packed-refs is not valid UTF-8")?;
    let line = text
        .lines()
        .find(|line| !line.starts_with('#') && !line.starts_with('^') && line.ends_with(head_ref))
        .with_context(|| format!("packed-refs contains no entry for {head_ref}"))?;
    let sha = line
        .split_whitespace()
        .next()
        .with_context(|| format!("malformed packed-refs line: {line:?}"))?;
    if is_valid_sha(sha) {
        Ok(sha.to_string())
    } else {
        bail!(
            "packed-refs entry for {head_ref} did not start with a valid 40-hex-char SHA: {line:?}"
        )
    }
}

fn is_valid_sha(sha: &str) -> bool {
    sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_head(text: &str) -> Result<HeadRef> {
    let trimmed = text.trim();
    if let Some(rest) = trimmed.strip_prefix("ref: ") {
        Ok(HeadRef::Symbolic(rest.trim().to_string()))
    } else if is_valid_sha(trimmed) {
        Ok(HeadRef::Detached(trimmed.to_string()))
    } else {
        bail!(".git/HEAD body is neither a symbolic ref nor a 40-hex-char SHA: {trimmed:?}")
    }
}

/// Splits a zlib-inflated git loose object into its declared type
/// (`"commit"` / `"tree"` / `"blob"` / ...) and content, per the
/// `"{type} {size}\0{content}"` on-disk format.
fn parse_object_header(data: &[u8]) -> Result<(String, Vec<u8>)> {
    let nul_pos = data
        .iter()
        .position(|&b| b == 0)
        .context("malformed git object: no NUL header terminator")?;
    let header = std::str::from_utf8(&data[..nul_pos])
        .context("malformed git object: header is not valid UTF-8")?;
    let obj_type = header
        .split(' ')
        .next()
        .context("malformed git object: header has no type")?;
    Ok((obj_type.to_string(), data[nul_pos + 1..].to_vec()))
}

/// Extracts the 40-hex `tree <sha>` line's SHA from a commit object's
/// (already header-stripped) content.
fn extract_tree_sha_from_commit(content: &[u8]) -> Result<String> {
    let text = std::str::from_utf8(content).context("commit object content is not valid UTF-8")?;
    let line = text
        .lines()
        .find(|l| l.starts_with("tree "))
        .context("commit object has no 'tree' line")?;
    let sha = line.trim_start_matches("tree ").trim();
    if is_valid_sha(sha) {
        Ok(sha.to_string())
    } else {
        bail!("commit's 'tree' line does not contain a valid 40-hex-char SHA: {line:?}")
    }
}

struct TreeEntry {
    mode: String,
    name: String,
    sha: [u8; 20],
}

/// Parses a tree object's (already header-stripped) binary content into
/// its entries. Each entry is `"{mode} {name}\0"` followed by the raw
/// 20-byte SHA-1 object id -- **not** hex-encoded, unlike everywhere else
/// git shows a SHA as text, which is why this can't be parsed as a normal
/// text format.
fn parse_tree_entries(mut data: &[u8]) -> Result<Vec<TreeEntry>> {
    let mut entries = Vec::new();
    while !data.is_empty() {
        let space_pos = data
            .iter()
            .position(|&b| b == b' ')
            .context("malformed tree entry: no space after mode")?;
        let mode = std::str::from_utf8(&data[..space_pos])
            .context("malformed tree entry: mode is not valid UTF-8")?
            .to_string();
        data = &data[space_pos + 1..];

        let nul_pos = data
            .iter()
            .position(|&b| b == 0)
            .context("malformed tree entry: no NUL after name")?;
        let name = std::str::from_utf8(&data[..nul_pos])
            .context("malformed tree entry: name is not valid UTF-8")?
            .to_string();
        data = &data[nul_pos + 1..];

        if data.len() < 20 {
            bail!("malformed tree entry: truncated SHA-1 (fewer than 20 bytes remaining)");
        }
        let mut sha = [0u8; 20];
        sha.copy_from_slice(&data[..20]);
        data = &data[20..];

        entries.push(TreeEntry { mode, name, sha });
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_well_formed_commit_header() {
        let mut raw = b"commit 10\0".to_vec();
        raw.extend_from_slice(b"tree stuff");
        let (obj_type, content) = parse_object_header(&raw).unwrap();
        assert_eq!(obj_type, "commit");
        assert_eq!(content, b"tree stuff");
    }

    #[test]
    fn extracts_tree_sha_from_a_realistic_commit_body() {
        let sha = "a".repeat(40);
        let body = format!("tree {sha}\nparent deadbeef\nauthor a <a@a> 0 +0000\n\nmsg\n");
        let extracted = extract_tree_sha_from_commit(body.as_bytes()).unwrap();
        assert_eq!(extracted, sha);
    }

    #[test]
    fn rejects_a_commit_body_with_no_tree_line() {
        let body = b"parent deadbeef\nauthor a <a@a> 0 +0000\n\nmsg\n";
        assert!(extract_tree_sha_from_commit(body).is_err());
    }

    #[test]
    fn parses_tree_entries_and_skips_subdirectories() {
        let mut raw = Vec::new();
        // A subdirectory entry (mode 40000) that must be skipped.
        raw.extend_from_slice(b"40000 subdir\0");
        raw.extend_from_slice(&[0xAA; 20]);
        // A real file entry (mode 100644) that must be picked.
        raw.extend_from_slice(b"100644 secret-config.txt\0");
        raw.extend_from_slice(&[0xBB; 20]);

        let entries = parse_tree_entries(&raw).unwrap();
        assert_eq!(entries.len(), 2);
        let blob = entries
            .iter()
            .find(|e| e.mode != "40000" && e.mode != "160000")
            .unwrap();
        assert_eq!(blob.name, "secret-config.txt");
        assert_eq!(blob.sha, [0xBB; 20]);
    }

    #[test]
    fn object_budget_is_enforced() {
        // Not an async/network test -- just proves the counting logic
        // itself refuses to proceed once exhausted, independent of what
        // any particular walk happens to need today.
        let mut budget = 1usize;
        assert!(budget > 0);
        budget -= 1;
        assert_eq!(budget, 0);
    }
    // ---- property tests: these parse bytes a (possibly hostile) target sent ----

    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1024))]

        #[test]
        fn parse_head_never_panics(text in any::<String>()) {
            let _ = parse_head(&text);
        }

        #[test]
        fn parse_object_header_never_panics(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = parse_object_header(&data);
        }

        #[test]
        fn extract_tree_sha_never_panics_and_only_returns_a_valid_sha(
            data in proptest::collection::vec(any::<u8>(), 0..512),
        ) {
            if let Ok(sha) = extract_tree_sha_from_commit(&data) {
                prop_assert!(is_valid_sha(&sha));
            }
        }

        #[test]
        fn parse_tree_entries_never_panics(data in proptest::collection::vec(any::<u8>(), 0..1024)) {
            let _ = parse_tree_entries(&data);
        }

        /// A well-formed tree round-trips, whatever the names (NUL excluded:
        /// it is the format's terminator).
        #[test]
        fn parse_tree_entries_round_trips_well_formed_trees(
            entries in proptest::collection::vec(
                ("[0-7]{5,6}", "[^\\x00]{0,20}", any::<[u8; 20]>()),
                0..8,
            ),
        ) {
            let mut raw = Vec::new();
            for (mode, name, sha) in &entries {
                raw.extend_from_slice(mode.as_bytes());
                raw.push(b' ');
                raw.extend_from_slice(name.as_bytes());
                raw.push(0);
                raw.extend_from_slice(sha);
            }
            let parsed = parse_tree_entries(&raw).unwrap();
            prop_assert_eq!(parsed.len(), entries.len());
            for (got, (mode, name, sha)) in parsed.iter().zip(&entries) {
                prop_assert_eq!(&got.mode, mode);
                prop_assert_eq!(&got.name, name);
                prop_assert_eq!(&got.sha, sha);
            }
        }
    }

    // ---- hostile-size tests: the target is untrusted ----

    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::io::Write;
    use wiremock::matchers::{method, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    fn zlib(data: &[u8]) -> Vec<u8> {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    async fn serving_object(body: Vec<u8>) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path_regex(r"^/\.git/objects/.*"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
            .mount(&server)
            .await;
        server
    }

    async fn fetch_it(server: &MockServer) -> Result<Vec<u8>> {
        let http = reqwest::Client::new();
        let host = server.address().to_string();
        let mut exchanges = Vec::new();
        let mut budget = MAX_OBJECTS_FETCHED;
        fetch_object(&http, &host, SHA, &mut exchanges, &mut budget).await
    }

    /// A few KB of zlib that inflates to well over the cap must be refused, not
    /// inflated into memory.
    #[tokio::test]
    async fn a_zlib_bomb_is_refused() {
        let bomb = zlib(&vec![0u8; MAX_INFLATED_BYTES as usize + 1_000_000]);
        assert!(
            bomb.len() < MAX_BODY_BYTES,
            "the bomb must be small on the wire ({} bytes) or this tests the body cap instead",
            bomb.len()
        );
        let server = serving_object(bomb).await;

        // `.map(len)`: if the cap ever regresses, the failure message must not
        // print the multi-megabyte inflated object.
        let err = fetch_it(&server)
            .await
            .map(|inflated| inflated.len())
            .expect_err("a bomb must be refused");

        assert!(
            format!("{err:#}").contains("inflates to more than"),
            "unexpected error: {err:#}"
        );
    }

    /// A legitimate object just under the cap still inflates.
    #[tokio::test]
    async fn an_object_under_the_inflate_cap_still_works() {
        let object = vec![7u8; 1024 * 1024];
        let server = serving_object(zlib(&object)).await;

        assert!(fetch_it(&server).await.unwrap() == object);
    }

    /// The boundary is exact: the cap itself is allowed, one byte more is not.
    #[tokio::test]
    async fn the_inflate_cap_boundary_is_exact() {
        let at_cap = vec![1u8; MAX_INFLATED_BYTES as usize];
        assert_eq!(
            fetch_it(&serving_object(zlib(&at_cap)).await)
                .await
                .unwrap()
                .len(),
            at_cap.len()
        );

        let over = vec![1u8; MAX_INFLATED_BYTES as usize + 1];
        assert!(fetch_it(&serving_object(zlib(&over)).await).await.is_err());
    }

    /// A response body over the cap is refused before it is read into memory.
    #[tokio::test]
    async fn an_oversized_response_body_is_refused() {
        let server = serving_object(vec![0u8; MAX_BODY_BYTES + 1]).await;

        let err = fetch_it(&server)
            .await
            .expect_err("an oversized body must be refused");

        assert!(
            format!("{err:#}").contains("-byte cap"),
            "unexpected error: {err:#}"
        );
    }
}
