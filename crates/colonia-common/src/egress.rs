//! Egress control for data sent to a third-party triage model
//! (threat model T-22, O-07).
//!
//! # The rule
//! **A secret value never leaves the machine.** A [`TriageContext`] holds
//! scraped target content, and for an exposed `.env` that content *is* the
//! secret. Before anything is sent to the triage model the context goes
//! through [`EgressContext::from_context`], which replaces every value that
//! looks like a secret with an opaque marker and describes it in a separate,
//! Colonia-authored list: its length, which curated provider prefix it
//! starts with, which character classes it uses, and which placeholder words
//! it contains. The model decides on that description, not on the value.
//!
//! # Enforced by the type system
//! [`crate::triage_contract::build_triage_user_prompt`] takes an
//! [`EgressContext`], and an `EgressContext` can only be made by
//! [`EgressContext::from_context`]. There is no path from a raw
//! [`TriageContext`] to an outgoing message that skips redaction.
//!
//! # What the descriptions can and cannot contain
//! Every field of a [`RedactedValue`] is a number, an enum, or a `&'static
//! str` taken from this module's curated lists, never a byte of target data,
//! so a hostile target cannot use a description to talk to the model. The
//! markers carry the per-call random suffix that also frames the snippet, so
//! text in the target that merely looks like a marker is not one.
//!
//! # What this does not do
//! Detection is pattern based: assignments whose key names a secret, known
//! provider token formats, JWTs, private-key blocks, `Bearer`/`Basic`
//! credentials, URL passwords, and long high-entropy words. A secret in none
//! of those shapes, and personal data that is not a secret (names, e-mail
//! addresses), are not recognised and go out as they are. The excerpt itself
//! is bounded ([`MAX_SNIPPET_CHARS`]). `--triage` is the operator's consent
//! to that residual, and `docs/THREAT_MODEL.md` T-22 states it.
//!
//! A value Colonia describes by name, such as an exact `password`, is
//! disclosed by that description. Those are the universal documentation
//! defaults ([`PLACEHOLDER_LITERALS`]), chosen so the model can tell a
//! placeholder from a credential; they are not a place for real secrets.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;

use crate::finding::VulnClass;
use crate::triage_contract::{TriageContext, fresh_snippet_suffix};

/// Upper bound on the snippet that is sent, in characters, **after**
/// redaction (redaction first, so a cut can never split a secret in half).
pub const MAX_SNIPPET_CHARS: usize = 4_000;

/// A secret-shaped word shorter than this is not treated as high entropy.
const MIN_ENTROPY_WORD: usize = 32;
/// Shannon entropy, in bits per character, from which a long word is a secret.
const MIN_ENTROPY_BITS: f64 = 3.5;
/// Characters that must follow a provider prefix for it to count as a token.
const MIN_PROVIDER_BODY: usize = 8;

/// Case-insensitive substrings that mark a value as documentation filler.
/// Kept equal to `colonia_validator::DOTENV_PLACEHOLDER_NEEDLES` (a test in
/// that crate fails if they drift apart).
pub const PLACEHOLDER_NEEDLES: &[&str] = &[
    "your-",
    "your_",
    "changeme",
    "change_me",
    "xxx",
    "example",
    "sample",
    "placeholder",
    "insert_",
    "replace_me",
    "todo",
];

/// Whole values that are placeholders by convention. Reported by name.
pub const PLACEHOLDER_LITERALS: &[&str] = &["password", "passwd", "secret"];

/// Provider token prefixes (public formats). Longer prefixes first.
pub const PROVIDER_PREFIXES: &[&str] = &[
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "pk_live_",
    "pk_test_",
    "whsec_",
    "github_pat_",
    "sk-ant-",
    "sk-proj-",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xoxs-",
    "shpat_",
    "shpss_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "npm_",
    "ya29.",
    "AKIA",
    "ASIA",
    "AIza",
    "SG.",
    "hf_",
    "sk-",
];

/// Why a value was taken out of the snippet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionKind {
    /// The value of a `key = value` / `"key": "value"` whose key names a secret.
    AssignedSecret,
    /// A word that starts with a known provider token prefix.
    ProviderToken,
    /// The credential after `Bearer` / `Basic`.
    BearerCredential,
    /// The password in `scheme://user:password@host`.
    UrlCredential,
    /// A JSON Web Token.
    Jwt,
    /// A PEM private-key block.
    PrivateKeyBlock,
    /// A long word with the entropy of a random token.
    HighEntropy,
}

impl RedactionKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::AssignedSecret => "assigned_secret",
            Self::ProviderToken => "provider_token",
            Self::BearerCredential => "bearer_credential",
            Self::UrlCredential => "url_credential",
            Self::Jwt => "jwt",
            Self::PrivateKeyBlock => "private_key_block",
            Self::HighEntropy => "high_entropy",
        }
    }
}

/// What Colonia tells the model about one value it removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RedactedValue {
    /// The text that stands for the value in the snippet.
    pub marker: String,
    pub kind: RedactionKind,
    /// Length of the removed value in characters.
    pub len: usize,
    /// The curated provider prefix the value starts with, if any.
    pub provider_prefix: Option<&'static str>,
    /// Which of `lower`, `upper`, `digit`, `symbol` occur in the value.
    pub classes: Vec<&'static str>,
    /// Which curated placeholder words the value contains or equals.
    pub placeholder_words: Vec<&'static str>,
}

/// Counts for the log line and the egress record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EgressReport {
    /// Redactions by [`RedactionKind::name`].
    pub redactions: BTreeMap<&'static str, usize>,
    /// Characters of the snippet that were cut to stay under the cap.
    pub truncated_chars: usize,
}

/// A [`TriageContext`] that is safe to send: redacted and size-capped.
///
/// Only [`EgressContext::from_context`] constructs one.
#[derive(Debug, Clone)]
pub struct EgressContext {
    vuln_class: VulnClass,
    snippet: String,
    technical_signal: Value,
    hint: Option<String>,
    redactions: Vec<RedactedValue>,
    suffix: String,
    truncated_chars: usize,
}

impl EgressContext {
    /// Redacts and caps `ctx`. The only constructor.
    pub fn from_context(ctx: &TriageContext) -> Self {
        let suffix = fresh_snippet_suffix();
        let mut redactor = Redactor {
            suffix: suffix.clone(),
            redactions: Vec::new(),
        };
        let snippet = redactor.scrub(&ctx.untrusted_snippet);
        let technical_signal = redactor.scrub_value(&ctx.technical_signal);
        let hint = ctx.hint.as_deref().map(|h| redactor.scrub(h));

        let total = snippet.chars().count();
        let (snippet, truncated_chars) = if total > MAX_SNIPPET_CHARS {
            let kept: String = snippet.chars().take(MAX_SNIPPET_CHARS).collect();
            let cut = total - MAX_SNIPPET_CHARS;
            (
                format!("{kept}\n[snippet truncated: {cut} more characters were not sent]"),
                cut,
            )
        } else {
            (snippet, 0)
        };

        Self {
            vuln_class: ctx.vuln_class,
            snippet,
            technical_signal,
            hint,
            redactions: redactor.redactions,
            suffix,
            truncated_chars,
        }
    }

    pub fn vuln_class(&self) -> VulnClass {
        self.vuln_class
    }

    pub fn snippet(&self) -> &str {
        &self.snippet
    }

    pub fn technical_signal(&self) -> &Value {
        &self.technical_signal
    }

    pub fn hint(&self) -> Option<&str> {
        self.hint.as_deref()
    }

    pub fn redactions(&self) -> &[RedactedValue] {
        &self.redactions
    }

    /// The per-call random token that frames the snippet and tags markers.
    pub fn suffix(&self) -> &str {
        &self.suffix
    }

    pub fn report(&self) -> EgressReport {
        let mut redactions = BTreeMap::new();
        for r in &self.redactions {
            *redactions.entry(r.kind.name()).or_insert(0) += 1;
        }
        EgressReport {
            redactions,
            truncated_chars: self.truncated_chars,
        }
    }
}

struct Redactor {
    suffix: String,
    redactions: Vec<RedactedValue>,
}

struct Span {
    start: usize,
    end: usize,
    kind: RedactionKind,
}

impl Redactor {
    fn scrub_value(&mut self, value: &Value) -> Value {
        match value {
            Value::String(s) => Value::String(self.scrub(s)),
            Value::Array(items) => {
                Value::Array(items.iter().map(|v| self.scrub_value(v)).collect())
            }
            Value::Object(map) => Value::Object(
                map.iter()
                    .map(|(k, v)| (k.clone(), self.scrub_value(v)))
                    .collect(),
            ),
            other => other.clone(),
        }
    }

    fn scrub(&mut self, text: &str) -> String {
        let mut spans = find_spans(text);
        spans.sort_by(|a, b| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0;
        for span in spans {
            if span.start < cursor {
                continue; // overlaps a span that was already taken
            }
            out.push_str(&text[cursor..span.start]);
            let value = &text[span.start..span.end];
            let marker = format!("[[redacted-{}-{}]]", self.redactions.len() + 1, self.suffix);
            let (provider_prefix, classes, placeholder_words) = describe(value);
            self.redactions.push(RedactedValue {
                marker: marker.clone(),
                kind: span.kind,
                len: value.chars().count(),
                provider_prefix,
                classes,
                placeholder_words,
            });
            out.push_str(&marker);
            cursor = span.end;
        }
        out.push_str(&text[cursor..]);
        out
    }
}

fn describe(value: &str) -> (Option<&'static str>, Vec<&'static str>, Vec<&'static str>) {
    let provider_prefix = PROVIDER_PREFIXES
        .iter()
        .copied()
        .find(|p| value.starts_with(p));
    let mut classes = Vec::new();
    if value.chars().any(|c| c.is_ascii_lowercase()) {
        classes.push("lower");
    }
    if value.chars().any(|c| c.is_ascii_uppercase()) {
        classes.push("upper");
    }
    if value.chars().any(|c| c.is_ascii_digit()) {
        classes.push("digit");
    }
    if value.chars().any(|c| !c.is_ascii_alphanumeric()) {
        classes.push("symbol");
    }
    let lower = value.to_ascii_lowercase();
    let mut words: Vec<&'static str> = PLACEHOLDER_NEEDLES
        .iter()
        .copied()
        .filter(|needle| lower.contains(needle))
        .collect();
    words.extend(
        PLACEHOLDER_LITERALS
            .iter()
            .copied()
            .filter(|literal| lower == *literal),
    );
    (provider_prefix, classes, words)
}

// ---- detection -------------------------------------------------------------

fn find_spans(text: &str) -> Vec<Span> {
    let mut spans = private_key_blocks(text);
    spans.extend(assignment_values(text));
    spans.extend(url_passwords(text));

    let taken = |spans: &[Span], start: usize, end: usize| {
        spans.iter().any(|s| start < s.end && s.start < end)
    };

    let all_words = words(text);
    let mut word_spans = Vec::new();
    for (i, &(start, end)) in all_words.iter().enumerate() {
        if taken(&spans, start, end) {
            continue;
        }
        let word = &text[start..end];
        if (word.eq_ignore_ascii_case("bearer") || word.eq_ignore_ascii_case("basic"))
            && let Some(&(next_start, next_end)) = all_words.get(i + 1)
            && text[end..next_start].chars().all(|c| c == ' ' || c == '\t')
            && !text[end..next_start].is_empty()
            && text[next_start..next_end].chars().count() >= 8
        {
            word_spans.push(Span {
                start: next_start,
                end: next_end,
                kind: RedactionKind::BearerCredential,
            });
            continue;
        }
        if let Some(kind) = classify_word(word) {
            word_spans.push(Span { start, end, kind });
        }
    }
    spans.extend(word_spans);
    spans
}

fn classify_word(word: &str) -> Option<RedactionKind> {
    if is_jwt(word) {
        return Some(RedactionKind::Jwt);
    }
    if let Some(prefix) = PROVIDER_PREFIXES.iter().find(|p| word.starts_with(**p)) {
        let body = &word[prefix.len()..];
        let long_enough = body.chars().count() >= MIN_PROVIDER_BODY;
        let shape_ok = match *prefix {
            "AKIA" | "ASIA" => body
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()),
            _ => true,
        };
        if long_enough && shape_ok && !is_mask(body) {
            return Some(RedactionKind::ProviderToken);
        }
    }
    if is_high_entropy(word) {
        return Some(RedactionKind::HighEntropy);
    }
    None
}

fn is_jwt(word: &str) -> bool {
    if !word.starts_with("eyJ") {
        return false;
    }
    let parts: Vec<&str> = word.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|p| {
            p.len() >= 4
                && p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '=')
        })
}

fn is_high_entropy(word: &str) -> bool {
    if word.chars().count() < MIN_ENTROPY_WORD {
        return false;
    }
    // `.` and `~` mark file names and URL paths; secrets of this shape do not use them.
    if !word
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '_' | '=' | '-'))
    {
        return false;
    }
    let classes = [
        word.chars().any(|c| c.is_ascii_lowercase()),
        word.chars().any(|c| c.is_ascii_uppercase()),
        word.chars().any(|c| c.is_ascii_digit()),
    ]
    .iter()
    .filter(|present| **present)
    .count();
    let hex_only = word.chars().all(|c| c.is_ascii_hexdigit());
    (classes >= 2 || hex_only) && shannon_entropy(word) >= MIN_ENTROPY_BITS
}

fn shannon_entropy(word: &str) -> f64 {
    let mut counts: BTreeMap<char, usize> = BTreeMap::new();
    let mut total = 0usize;
    for c in word.chars() {
        *counts.entry(c).or_insert(0) += 1;
        total += 1;
    }
    let total = total as f64;
    counts
        .values()
        .map(|&n| {
            let p = n as f64 / total;
            -p * p.log2()
        })
        .sum()
}

fn is_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '+' | '/' | '~')
}

/// Maximal runs of word characters, as byte ranges, with sentence-ending
/// punctuation trimmed and base64 `=` padding kept.
fn words(text: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    let push = |s: usize, e: usize, out: &mut Vec<(usize, usize)>| {
        let mut end = e;
        while end > s + 1 && matches!(text.as_bytes()[end - 1], b'.' | b'-' | b'/' | b'~') {
            end -= 1;
        }
        // keep `=` padding only when whitespace or the end follows
        let mut padded = end;
        while padded < text.len() && padded - end < 2 && text.as_bytes()[padded] == b'=' {
            padded += 1;
        }
        let follows_ok = text[padded..]
            .chars()
            .next()
            .is_none_or(|c| c.is_whitespace());
        if padded > end && follows_ok {
            end = padded;
        }
        out.push((s, end));
    };
    for (i, c) in text.char_indices() {
        if is_word_char(c) {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            push(s, i, &mut out);
        }
    }
    if let Some(s) = start {
        push(s, text.len(), &mut out);
    }
    out
}

fn private_key_blocks(text: &str) -> Vec<Span> {
    const BEGIN: &str = "-----BEGIN ";
    const END: &str = "-----END ";
    const DASHES: &str = "-----";
    let mut spans = Vec::new();
    let mut from = 0;
    while let Some(rel) = text[from..].find(BEGIN) {
        let start = from + rel;
        let header_from = start + BEGIN.len();
        let Some(header_len) = text[header_from..].find(DASHES) else {
            break;
        };
        let header = &text[header_from..header_from + header_len];
        let after_header = header_from + header_len + DASHES.len();
        if !header.contains("PRIVATE KEY") {
            from = after_header;
            continue;
        }
        let end = match text[after_header..].find(END) {
            Some(e) => {
                let footer_from = after_header + e + END.len();
                match text[footer_from..].find(DASHES) {
                    Some(d) => footer_from + d + DASHES.len(),
                    None => text.len(),
                }
            }
            None => text.len(),
        };
        spans.push(Span {
            start,
            end,
            kind: RedactionKind::PrivateKeyBlock,
        });
        from = end;
    }
    spans
}

fn url_passwords(text: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    let mut from = 0;
    while let Some(rel) = text[from..].find("://") {
        let auth_start = from + rel + 3;
        let auth_len = text[auth_start..]
            .find(|c: char| {
                c == '/' || c == '?' || c == '#' || c.is_whitespace() || "\"'<>`".contains(c)
            })
            .unwrap_or(text.len() - auth_start);
        let authority = &text[auth_start..auth_start + auth_len];
        if let Some(at) = authority.rfind('@')
            && let Some(colon) = authority[..at].find(':')
            && colon + 1 < at
        {
            spans.push(Span {
                start: auth_start + colon + 1,
                end: auth_start + at,
                kind: RedactionKind::UrlCredential,
            });
        }
        from = auth_start + auth_len;
    }
    spans
}

/// Segments of a key name: split on non-alphanumerics and lower-to-upper
/// camel-case boundaries, lowercased. `apiKey` and `API_KEY` both give
/// `["api", "key"]`.
fn key_segments(key: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut prev_lower = false;
    for c in key.chars() {
        if !c.is_ascii_alphanumeric() {
            if !current.is_empty() {
                segments.push(std::mem::take(&mut current));
            }
            prev_lower = false;
            continue;
        }
        if c.is_ascii_uppercase() && prev_lower && !current.is_empty() {
            segments.push(std::mem::take(&mut current));
        }
        current.push(c.to_ascii_lowercase());
        prev_lower = c.is_ascii_lowercase();
    }
    if !current.is_empty() {
        segments.push(current);
    }
    segments
}

fn is_secret_key(key: &str) -> bool {
    const SECRET_SEGMENTS: &[&str] = &[
        "secret",
        "secrets",
        "token",
        "tokens",
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "pass",
        "key",
        "keys",
        "apikey",
        "credential",
        "credentials",
        "auth",
        "authorization",
        "bearer",
        "signature",
        "session",
        "cookie",
        "private",
    ];
    key_segments(key)
        .iter()
        .any(|s| SECRET_SEGMENTS.contains(&s.as_str()))
}

fn is_mask(body: &str) -> bool {
    body.chars().count() >= 4
        && body
            .chars()
            .all(|c| matches!(c, '*' | '•' | '●' | '·' | '#' | 'x' | 'X' | '.'))
}

fn assignment_values(text: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    let mut line_start = 0;
    for line in text.split_inclusive('\n') {
        scan_line(line, line_start, &mut spans);
        line_start += line.len();
    }
    spans
}

fn scan_line(line: &str, base: usize, spans: &mut Vec<Span>) {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let sep = bytes[i];
        if sep != b'=' && sep != b':' {
            i += 1;
            continue;
        }
        if sep == b':' && bytes.get(i + 1) == Some(&b'/') {
            i += 1;
            continue;
        }
        let Some(key) = key_before(line, i) else {
            i += 1;
            continue;
        };
        if !is_secret_key(key) {
            i += 1;
            continue;
        }
        let Some((mut vs, mut ve, quoted)) = value_after(line, i + 1) else {
            i += 1;
            continue;
        };
        let mut kind = RedactionKind::AssignedSecret;
        if !quoted {
            let first = &line[vs..ve];
            if ["bearer", "basic", "token", "digest"]
                .iter()
                .any(|s| first.eq_ignore_ascii_case(s))
                && let Some((ns, ne, _)) = value_after(line, ve)
                && ns > ve
                && line[ve..ns].chars().all(|c| c == ' ' || c == '\t')
            {
                vs = ns;
                ve = ne;
                kind = RedactionKind::BearerCredential;
            }
        }
        let value = &line[vs..ve];
        let already_marker = value.starts_with("[[redacted-");
        let body = PROVIDER_PREFIXES
            .iter()
            .find(|p| value.starts_with(**p))
            .map_or(value, |p| &value[p.len()..]);
        if !value.is_empty() && !already_marker && !is_mask(body) {
            spans.push(Span {
                start: base + vs,
                end: base + ve,
                kind,
            });
        }
        i = ve.max(i + 1);
    }
}

/// The identifier that ends right before the separator at `sep`, allowing
/// spaces and one closing quote in between (`"api_key": "..."`).
fn key_before(line: &str, sep: usize) -> Option<&str> {
    let bytes = line.as_bytes();
    let mut end = sep;
    while end > 0 && matches!(bytes[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    if end > 0 && matches!(bytes[end - 1], b'"' | b'\'' | b'`') {
        end -= 1;
    }
    let mut start = end;
    while start > 0
        && (bytes[start - 1].is_ascii_alphanumeric()
            || matches!(bytes[start - 1], b'_' | b'-' | b'.'))
    {
        start -= 1;
    }
    (start < end).then(|| &line[start..end])
}

/// The value that starts after `from`: `(start, end, was_quoted)`.
fn value_after(line: &str, from: usize) -> Option<(usize, usize, bool)> {
    let bytes = line.as_bytes();
    let mut p = from;
    while p < bytes.len() && matches!(bytes[p], b' ' | b'\t') {
        p += 1;
    }
    if p >= bytes.len() || matches!(bytes[p], b'\n' | b'\r') {
        return None;
    }
    if matches!(bytes[p], b'"' | b'\'' | b'`') {
        let quote = bytes[p];
        let start = p + 1;
        let end = bytes[start..]
            .iter()
            .position(|b| *b == quote)
            .map_or_else(|| line.trim_end().len(), |rel| start + rel);
        return (end > start).then_some((start, end, true));
    }
    let end = line[p..]
        .find(|c: char| c.is_whitespace() || ",;)}]<>\"'`".contains(c))
        .map_or(line.len(), |rel| p + rel);
    (end > p).then_some((p, end, false))
}

#[cfg(test)]
mod tests;
