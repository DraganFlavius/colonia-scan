//! An HTTP client whose redirects can never leave the [`ScopeToken`].
//!
//! # The hole this closes
//! Every probe calls [`colonia_common::scope::assert_in_scope`] on the host it
//! is about to contact. That check runs **once, before the first request**. A
//! plain `reqwest::Client` then follows up to ten redirects on its own, so an
//! in-scope host that answers `302 Location: http://other-host/` made the
//! scanner send a request to `other-host`, which no scope check ever saw. The
//! target decides where the scanner connects: an out-of-scope third party, or
//! an internal address reachable from the tester's machine.
//!
//! [`scoped_client`] builds the client the CLI hands to every target-facing
//! probe. Each redirect hop is checked against the same token (signature,
//! expiry and `host[:port]` match, exactly as for the first request). A hop that
//! is not covered is **not followed**: the client returns the 3xx response
//! itself, so the probe sees an honest "this host redirects elsewhere" instead
//! of an error that would abort the whole check.
//!
//! This is for talking to scan targets. Fixed third-party services (crt.sh, the
//! OpenAI API) are not targets and should use an ordinary client.

use std::time::Duration;

use colonia_common::guarded_net::guarded_client_builder;
use colonia_common::scope::{ScopeToken, assert_url_authority_in_scope};
use reqwest::redirect::{Action, Attempt, Policy};

/// Most redirect hops followed for one request (reqwest's own default).
pub const MAX_REDIRECTS: usize = 10;

/// A redirect policy that follows a hop only if its destination is covered by
/// `token`, and stops after [`MAX_REDIRECTS`] hops.
pub fn scoped_redirect_policy(token: ScopeToken) -> Policy {
    Policy::custom(move |attempt| decide(&token, attempt))
}

fn decide(token: &ScopeToken, attempt: Attempt<'_>) -> Action {
    // `previous()` holds every URL requested so far, the initial one included,
    // so `previous().len() == n` means `n - 1` hops have been followed. This is
    // the same comparison reqwest's own `Policy::limited(MAX_REDIRECTS)` makes.
    if attempt.previous().len() > MAX_REDIRECTS {
        return attempt.error("too many redirects");
    }
    let url = attempt.url();
    let covered = url
        .host_str()
        .is_some_and(|host| assert_url_authority_in_scope(token, host, url.port()).is_ok());
    if covered {
        attempt.follow()
    } else {
        tracing::warn!(
            destination = %url,
            "redirect to a host outside the scope token was not followed"
        );
        attempt.stop()
    }
}

/// Builds the client used for every request that targets a scanned host.
///
/// Two controls are built in. Redirect hops are held to `token`'s scope (this
/// module). Names resolve through the address policy of `token`
/// ([`colonia_common::guarded_net`]), so neither the first request nor any hop
/// can connect to a loopback, private, link-local or cloud-metadata address
/// unless the operator opted in, and system proxies are ignored because a
/// proxy would resolve names itself.
pub fn scoped_client(token: &ScopeToken, timeout: Duration) -> reqwest::Result<reqwest::Client> {
    guarded_client_builder(token.address_policy())
        .timeout(timeout)
        .redirect(scoped_redirect_policy(token.clone()))
        .build()
}
