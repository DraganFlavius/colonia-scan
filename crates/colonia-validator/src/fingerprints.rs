//! The takeover-fingerprint database.
//!
//! # Provenance and why this list is short
//! Provider takeover behavior changes constantly -- services get patched,
//! start requiring domain verification, or change their error pages -- so
//! blindly copying an old scanner's fingerprint list is a great way to
//! ship stale, wrong data. Every entry below (other than GitHub Pages) was
//! cross-checked live against
//! <https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/README.md>
//! (fetched 2026-09-20) and restricted to rows marked `Vulnerable` **and**
//! `Verified by CI/CD: 🟩` -- that project runs its own continuous
//! fingerprint verification against the live services, which is about as
//! much confidence as a compiled-in constant list can honestly claim.
//! Regex-based or `NXDOMAIN`-based entries from that list are excluded:
//! [`colonia_common::validator_contract::TakeoverFingerprint::body_signature`]
//! is a plain substring, not a regex, and an `NXDOMAIN` condition isn't an
//! HTTP body at all -- both are out of scope for [`super::check_takeover`]
//! as written for Milestone 1.
//!
//! # What's actually load-bearing right now
//! Only the **GitHub Pages** entry is exercised against anything live in
//! Milestone 1: `fixtures/dangling-cname-host` serves a byte-exact copy of
//! GitHub Pages' real "no site here" 404 (see
//! `fixtures/dangling-cname/github-pages-404.SOURCE.txt` for that fetch's
//! own provenance), and `colonia-validator`'s tests assert against it
//! indirectly through this fingerprint. Every other entry here is
//! groundwork for later milestones' recon targets, not something this
//! crate's tests currently prove against a live service.

use colonia_common::validator_contract::TakeoverFingerprint;

/// The default fingerprint table used to confirm subdomain-takeover
/// candidates. See the module docs above for how this list was sourced and
/// which entry is actually load-bearing today.
pub const DEFAULT_FINGERPRINTS: &[TakeoverFingerprint] = &[
    // Load-bearing: matches `fixtures/dangling-cname-host` byte-for-byte.
    // Real status per can-i-take-over-xyz is "Edge case" (GitHub added
    // domain-verification friction since this was first "Vulnerable"), but
    // the 404 body text itself is still exactly this, confirmed by a live
    // fetch recorded in fixtures/dangling-cname/github-pages-404.SOURCE.txt.
    TakeoverFingerprint {
        cname_suffix: "github.io",
        service_name: "GitHub Pages",
        http_status: Some(404),
        body_signature: "There isn't a GitHub Pages site here.",
    },
    // Groundwork below -- Vulnerable + CI-verified-green as of 2026-09-20.
    TakeoverFingerprint {
        cname_suffix: "s3.amazonaws.com",
        service_name: "AWS S3",
        http_status: None,
        body_signature: "The specified bucket does not exist",
    },
    TakeoverFingerprint {
        cname_suffix: "bitbucket.io",
        service_name: "Bitbucket Pages",
        http_status: None,
        body_signature: "Repository not found",
    },
    TakeoverFingerprint {
        cname_suffix: "hatenablog.com",
        service_name: "Hatena Blog",
        http_status: None,
        body_signature: "404 Blog is not found",
    },
    TakeoverFingerprint {
        cname_suffix: "helpjuice.com",
        service_name: "Help Juice",
        http_status: None,
        body_signature: "We could not find what you're looking for.",
    },
    TakeoverFingerprint {
        cname_suffix: "helpscoutdocs.com",
        service_name: "Help Scout Docs",
        http_status: None,
        body_signature: "No settings were found for this company:",
    },
    TakeoverFingerprint {
        cname_suffix: "s.strikinglydns.com",
        service_name: "Strikingly",
        http_status: None,
        body_signature: "PAGE NOT FOUND.",
    },
    TakeoverFingerprint {
        cname_suffix: "surveysparrow.com",
        service_name: "SurveySparrow",
        http_status: None,
        body_signature: "Account not found.",
    },
];

/// Emptied by accident → compile failure, not a delayed test failure.
const _: () = assert!(!DEFAULT_FINGERPRINTS.is_empty());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn github_pages_entry_matches_the_fixtures_real_404_body() {
        // This is the one entry Milestone 1 actually depends on -- keep it
        // byte-for-byte in sync with fixtures/dangling-cname/github-pages-404.html.
        let github = DEFAULT_FINGERPRINTS
            .iter()
            .find(|fp| fp.service_name == "GitHub Pages")
            .expect("GitHub Pages fingerprint must be present");
        assert_eq!(github.cname_suffix, "github.io");
        assert_eq!(github.http_status, Some(404));
        assert!(
            include_str!("../../../fixtures/dangling-cname/github-pages-404.html")
                .contains(github.body_signature),
            "fixture body no longer contains the configured signature -- did the fixture change?"
        );
    }

    #[test]
    fn no_two_entries_share_a_cname_suffix() {
        let mut suffixes: Vec<&str> = DEFAULT_FINGERPRINTS
            .iter()
            .map(|fp| fp.cname_suffix)
            .collect();
        let before = suffixes.len();
        suffixes.sort_unstable();
        suffixes.dedup();
        assert_eq!(
            suffixes.len(),
            before,
            "duplicate cname_suffix entries in the fingerprint table"
        );
    }
}
