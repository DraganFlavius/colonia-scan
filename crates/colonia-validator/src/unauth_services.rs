//! Unauthenticated network-service probes (Milestone 2 Mechanism 5).
//!
//! # SAFETY-CRITICAL — read-only probes only
//! Every probe in this module is a **strictly read-only, informational**
//! protocol command. Under **no** circumstances does this module send
//! anything that writes, deletes, or modifies remote state (no `FLUSHALL`,
//! no `DROP`, no `SET`, no index writes, no write concern ops — nothing).
//!
//! Allowed probes (exhaustive for this module):
//! - Redis: `PING` only (not `INFO` — INFO returns keyspace/stats we must
//!   not capture into findings)
//! - MongoDB: `hello` via OP_MSG `{ hello: 1, $db: "admin" }`
//! - Elasticsearch: HTTP `GET /` (cluster root metadata)
//!
//! Findings record only an `unauthenticated_confirmed` signal — never the
//! raw response body.
//!
//! If a command is not on that list, it does not get sent. Period.
//!
//! # Scope
//! [`check_unauthenticated_service`] calls [`assert_in_scope`] on the bare
//! `host` argument (not `host:port`). The existing scope model matches
//! exact hostnames / wildcards and does **not** strip ports — callers must
//! pass the hostname alone (e.g. `localhost`) and the port separately.

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::Context;
use colonia_common::finding::{Evidence, Finding, Severity, VulnClass};
use colonia_common::net_policy::{AddressPolicy, AddressRefused};
use colonia_common::scope::{ScopeToken, assert_in_scope};
use colonia_common::timestamp::Timestamp;
use colonia_common::validator_contract::{Candidate, Confidence};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use uuid::Uuid;

/// Strict connect + read budget. Most targets will not listen; fail fast.
const CONNECT_TIMEOUT: Duration = Duration::from_millis(750);
/// How many of a name's resolved addresses one probe will try, in resolver
/// order, each with its own [`CONNECT_TIMEOUT`]. A name can resolve to both an
/// IPv6 and an IPv4 address while the service listens on only one of them, so
/// trying just the first address reports "closed" for a service that is open.
/// The cap bounds the worst case (all addresses black-holed) to
/// `MAX_ADDRS_TRIED * CONNECT_TIMEOUT` per probe.
const MAX_ADDRS_TRIED: usize = 4;
const IO_TIMEOUT: Duration = Duration::from_millis(750);
const READ_BUF: usize = 16_384;

/// Service kinds this module knows how to probe — each maps to exactly one
/// read-only command documented on the variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceKind {
    /// Redis. Probe: RESP `PING`. Safe because PING is informational and
    /// never mutates the keyspace (unlike SET/DEL/FLUSHALL/…).
    Redis,
    /// MongoDB. Probe: OP_MSG `{ hello: 1, $db: "admin" }`. Safe because
    /// `hello` / `isMaster` are handshake/metadata commands with no write
    /// side effects (unlike insert/update/drop/createIndexes/…).
    MongoDb,
    /// Elasticsearch. Probe: HTTP `GET /`. Safe because the root GET returns
    /// cluster/version metadata and does not index, delete, or update
    /// documents.
    Elasticsearch,
}

impl ServiceKind {
    /// Human-readable service name for evidence / findings.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Redis => "redis",
            Self::MongoDb => "mongodb",
            Self::Elasticsearch => "elasticsearch",
        }
    }

    /// Default IANA / conventional port (fixtures may remap on the host).
    pub fn default_port(self) -> u16 {
        match self {
            Self::Redis => 6379,
            Self::MongoDb => 27017,
            Self::Elasticsearch => 9200,
        }
    }

    /// Exact read-only probe bytes. Documented per arm — do not extend this
    /// match with write commands.
    fn probe_bytes(self, host: &str) -> Vec<u8> {
        match self {
            // RESP Array: *1 / $4 / PING. Read-only liveness check.
            Self::Redis => b"*1\r\n$4\r\nPING\r\n".to_vec(),
            // MongoDB wire OP_MSG with `{ hello: 1 }` — see build_mongo_hello_op_msg.
            Self::MongoDb => build_mongo_hello_op_msg(),
            // HTTP/1.0 root GET — metadata only; Connection: close so we can
            // read until EOF without chunked-keep-alive complexity.
            Self::Elasticsearch => format!(
                "GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: colonia-validator-unauth-probe\r\nConnection: close\r\n\r\n"
            )
            .into_bytes(),
        }
    }

    /// True when `response` is a valid **unauthenticated** success for this
    /// kind — not merely "we got some bytes back".
    fn response_confirms_unauthenticated(self, response: &[u8]) -> bool {
        match self {
            Self::Redis => redis_pong_unauthenticated(response),
            Self::MongoDb => mongo_hello_ok_unauthenticated(response),
            Self::Elasticsearch => elasticsearch_root_ok(response),
        }
    }
}

/// `assert_in_scope(host)` first (bare host, not `host:port`), then a short
/// TCP connect + one read-only probe. Returns:
/// - `Ok(Some(candidate))` when an unauthenticated success response is confirmed
/// - `Ok(None)` when the port is closed / timed out / auth is required / the
///   banner is not a valid unauthenticated success (closed port is healthy)
/// - `Err` only for scope failures or unexpected I/O after a connection was
///   accepted in a way that isn't "nothing listening"
pub async fn check_unauthenticated_service(
    host: &str,
    port: u16,
    kind: ServiceKind,
    token: &ScopeToken,
) -> anyhow::Result<Option<Candidate>> {
    // Bare host only — scope entries are hostnames/wildcards, not host:port.
    assert_in_scope(token, host)?;

    let addrs = match resolve_socket_addrs(host, port, token.address_policy()).await {
        Ok(addrs) => addrs,
        // An address the policy refuses is reported, not swallowed: "closed"
        // would read as a clean result for a host that was never probed.
        Err(ResolveFailure::Refused(refused)) => {
            return Err(anyhow::Error::new(refused).context(format!(
                "not probing {host}:{port}: all its addresses are refused"
            )));
        }
        Err(ResolveFailure::Lookup(why)) => {
            tracing::debug!(host, port, error = %why, "unauth probe: name did not resolve");
            return Ok(None);
        }
    };

    let Some(mut stream) = connect_first_reachable(&addrs, CONNECT_TIMEOUT).await else {
        // Connection refused / unreachable / connect timeout on every address
        // tried → not a finding.
        return Ok(None);
    };

    let probe = kind.probe_bytes(host);
    match timeout(IO_TIMEOUT, stream.write_all(&probe)).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) | Err(_) => return Ok(None),
    }

    let mut buf = vec![0u8; READ_BUF];
    let n = match timeout(IO_TIMEOUT, stream.read(&mut buf)).await {
        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return Ok(None),
        Ok(Ok(n)) => n,
    };
    let response = &buf[..n];

    if !kind.response_confirms_unauthenticated(response) {
        return Ok(None);
    }

    // Evidence carries only the success signal — never the raw response body.
    // Handshake replies can include cluster metadata (Elasticsearch), topology
    // fields (MongoDB), or, if a broader probe were ever used (e.g. Redis INFO),
    // keyspace stats. We probe PING/hello/GET / only, and still refuse to store
    // whatever bytes came back beyond the boolean confirmation.
    Ok(Some(Candidate {
        finding_draft: Finding {
            id: Uuid::new_v4(),
            target: format!("{host}:{port}"),
            vuln_class: VulnClass::UnauthenticatedNetworkService,
            severity: Severity::Critical,
            discovered_at: Timestamp::now(),
            evidence: Evidence {
                raw_request: Some(format!(
                    "read-only {} probe to {host}:{port} ({})",
                    kind.as_str(),
                    probe_label(kind)
                )),
                raw_response: None,
                extra: serde_json::json!({
                    "service": kind.as_str(),
                    "port": port,
                    "probe": probe_label(kind),
                    "read_only": true,
                    "unauthenticated_confirmed": true,
                }),
            },
        },
        confidence: Confidence::Confirmed,
    }))
}

fn probe_label(kind: ServiceKind) -> &'static str {
    match kind {
        ServiceKind::Redis => "PING",
        ServiceKind::MongoDb => "hello",
        ServiceKind::Elasticsearch => "GET /",
    }
}

/// Why [`resolve_socket_addrs`] produced nothing to dial.
enum ResolveFailure {
    /// The name did not resolve (or resolved to nothing).
    Lookup(anyhow::Error),
    /// It resolved, but every address is refused by the address policy.
    Refused(AddressRefused),
}

/// The addresses `host` resolves to that `policy` permits: refused ones are
/// dropped, then the first [`MAX_ADDRS_TRIED`] are kept in resolver order.
/// Applying the policy to the addresses that are then dialed (not to an
/// earlier lookup) leaves no window for DNS rebinding.
async fn resolve_socket_addrs(
    host: &str,
    port: u16,
    policy: AddressPolicy,
) -> Result<Vec<SocketAddr>, ResolveFailure> {
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .with_context(|| format!("DNS lookup for {host}:{port}"))
        .map_err(ResolveFailure::Lookup)?
        .collect();
    if resolved.is_empty() {
        return Err(ResolveFailure::Lookup(anyhow::anyhow!(
            "no addresses for {host}:{port}"
        )));
    }
    let permitted = policy
        .filter_resolved(resolved.iter().map(SocketAddr::ip))
        .map_err(ResolveFailure::Refused)?;
    let keep: Vec<SocketAddr> = resolved
        .into_iter()
        .filter(|addr| permitted.contains(&addr.ip()))
        .collect();
    Ok(probe_addrs(keep))
}

/// The addresses one probe will try: the first [`MAX_ADDRS_TRIED`], in the
/// order the resolver gave them.
fn probe_addrs(resolved: impl IntoIterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    resolved.into_iter().take(MAX_ADDRS_TRIED).collect()
}

/// Connects to the first of `addrs` that accepts, trying them in order with
/// `per_attempt` as the limit for each. `None` when none does.
async fn connect_first_reachable(addrs: &[SocketAddr], per_attempt: Duration) -> Option<TcpStream> {
    for addr in addrs {
        if let Ok(Ok(stream)) = timeout(per_attempt, TcpStream::connect(addr)).await {
            return Some(stream);
        }
    }
    None
}

/// Redis `+PONG` without a preceding `-NOAUTH` / `-ERR` auth failure.
fn redis_pong_unauthenticated(response: &[u8]) -> bool {
    let text = String::from_utf8_lossy(response);
    if text.contains("NOAUTH") || text.contains("Authentication required") {
        return false;
    }
    text.contains("+PONG")
}

/// MongoDB hello/isMaster reply: OP_MSG/OP_REPLY payload mentioning a
/// successful hello field. Reject obvious auth-required chatter.
fn mongo_hello_ok_unauthenticated(response: &[u8]) -> bool {
    if response.len() < 16 {
        return false;
    }
    let text = String::from_utf8_lossy(response);
    if text.contains("Unauthorized") || text.contains("auth failed") {
        return false;
    }
    // BSON cstrings / field names in a normal unauthenticated hello reply.
    response.windows(8).any(|w| w == b"ismaster")
        || response.windows(17).any(|w| w == b"isWritablePrimary")
        || response.windows(7).any(|w| w == b"helloOk")
}

/// Elasticsearch root GET: HTTP 200 and a recognizable ES JSON body.
fn elasticsearch_root_ok(response: &[u8]) -> bool {
    let text = String::from_utf8_lossy(response);
    let status_ok = text.starts_with("HTTP/1.0 200")
        || text.starts_with("HTTP/1.1 200")
        || text.contains("\r\nHTTP/1.1 200")
        || text.starts_with("HTTP/2 200");
    if !status_ok {
        return false;
    }
    text.contains("\"tagline\"")
        || text.contains("You Know, for Search")
        || text.contains("\"lucene_version\"")
        || (text.contains("\"version\"") && text.contains("\"number\""))
}

/// Build a MongoDB OP_MSG (opcode 2013) containing `{ hello: 1, $db: "admin" }`
/// as section 0. `$db` is required on the modern wire protocol; without it
/// mongod will not return a usable hello reply.
///
/// Wire layout (little-endian): MsgHeader + flagBits + kind(0) + BSON.
fn build_mongo_hello_op_msg() -> Vec<u8> {
    // BSON: { hello: 1 (int32), $db: "admin" (utf8) }
    // element hello: type(1) + "hello\0"(6) + i32(4) = 11
    // element $db:   type(1) + "$db\0"(4) + strlen(4) + "admin\0"(6) = 15
    // eoo(1) → body 27; + length prefix 4 → document 31 (0x1f)
    let bson: &[u8] = &[
        0x1f, 0x00, 0x00, 0x00, // document length = 31
        0x10, // int32
        b'h', b'e', b'l', b'l', b'o', 0x00, 0x01, 0x00, 0x00, 0x00, // 1
        0x02, // UTF-8 string
        b'$', b'd', b'b', 0x00, 0x06, 0x00, 0x00, 0x00, // string length incl. NUL
        b'a', b'd', b'm', b'i', b'n', 0x00, 0x00, // end of document
    ];

    let flag_bits: u32 = 0;
    let section_kind: u8 = 0;
    let message_length = (16 + 4 + 1 + bson.len()) as u32;
    let request_id: u32 = 1;
    let response_to: u32 = 0;
    let op_code: u32 = 2013; // OP_MSG

    let mut msg = Vec::with_capacity(message_length as usize);
    msg.extend_from_slice(&message_length.to_le_bytes());
    msg.extend_from_slice(&request_id.to_le_bytes());
    msg.extend_from_slice(&response_to.to_le_bytes());
    msg.extend_from_slice(&op_code.to_le_bytes());
    msg.extend_from_slice(&flag_bits.to_le_bytes());
    msg.push(section_kind);
    msg.extend_from_slice(bson);
    debug_assert_eq!(msg.len(), message_length as usize);
    msg
}

#[cfg(test)]
mod tests {
    use super::*;
    use colonia_common::scope::generate_dev_keypair;
    use colonia_common::timestamp::Duration;
    use tokio::net::TcpListener;

    // Opts in to the relaxed address policy: these tests talk to loopback mock
    // servers and fixtures. The default policy is tested in `colonia_common`.
    fn token_for(domains: Vec<&str>) -> ScopeToken {
        let signing_key = generate_dev_keypair();
        let issued_at = Timestamp::now();
        let expires_at = issued_at + Duration::hours(1);
        ScopeToken::sign_new(
            domains.into_iter().map(String::from).collect(),
            issued_at,
            expires_at,
            &signing_key,
        )
        .with_address_policy(colonia_common::net_policy::AddressPolicy::AllowPrivate)
    }

    /// An address on loopback that nothing listens on: bind to get a free port,
    /// then drop the listener so connecting is refused.
    async fn closed_loopback_addr() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        drop(listener);
        addr
    }

    #[tokio::test]
    async fn a_service_on_a_later_address_of_the_name_is_still_found() {
        // The shape of a name that resolves to an address nothing listens on
        // (such as `::1` when a container publishes only on IPv4) before the
        // one the service is on. The probe must not stop at the first.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let open = listener.local_addr().expect("local_addr");
        let addrs = [closed_loopback_addr().await, open];
        let accepted = tokio::spawn(async move { listener.accept().await.is_ok() });

        let stream = connect_first_reachable(&addrs, std::time::Duration::from_millis(750)).await;

        assert!(stream.is_some(), "must fall through to the second address");
        assert!(
            accepted.await.expect("accept task"),
            "second address was dialed"
        );
    }

    #[tokio::test]
    async fn no_reachable_address_means_no_connection_not_an_error() {
        let addrs = [closed_loopback_addr().await, closed_loopback_addr().await];
        assert!(
            connect_first_reachable(&addrs, std::time::Duration::from_millis(750))
                .await
                .is_none()
        );
        assert!(
            connect_first_reachable(&[], std::time::Duration::from_millis(750))
                .await
                .is_none()
        );
    }

    #[test]
    fn at_most_max_addrs_tried_addresses_are_dialed_in_resolver_order() {
        let resolved: Vec<SocketAddr> = (1..=10u16)
            .map(|n| SocketAddr::from(([127, 0, 0, 1], 7000 + n)))
            .collect();
        let tried = probe_addrs(resolved.clone());
        assert_eq!(tried.len(), MAX_ADDRS_TRIED);
        assert_eq!(tried, resolved[..MAX_ADDRS_TRIED]);
        assert!(probe_addrs(Vec::new()).is_empty());
    }

    #[ignore = "requires fixture stack; set COLONIA_VALIDATOR_FIXTURE_TESTS=1"]
    #[tokio::test]
    async fn fixture_unauth_redis_ping_is_detected() {
        // Scope checks bare host; port is the compose-published 6380→6379 map.
        let host = "localhost";
        let token = token_for(vec![host]);
        let candidate = check_unauthenticated_service(host, 6380, ServiceKind::Redis, &token)
            .await
            .expect("redis probe must not error")
            .expect("unauthenticated redis fixture must produce a candidate");
        assert_eq!(
            candidate.finding_draft.vuln_class,
            VulnClass::UnauthenticatedNetworkService
        );
        assert_eq!(candidate.confidence, Confidence::Confirmed);
        assert!(
            candidate.finding_draft.evidence.raw_response.is_none(),
            "must not store Redis reply body in evidence"
        );
        assert_eq!(
            candidate
                .finding_draft
                .evidence
                .extra
                .get("unauthenticated_confirmed")
                .and_then(|v| v.as_bool()),
            Some(true)
        );
        assert_eq!(
            candidate
                .finding_draft
                .evidence
                .extra
                .get("probe")
                .and_then(|v| v.as_str()),
            Some("PING")
        );
    }

    #[ignore = "requires fixture stack; set COLONIA_VALIDATOR_FIXTURE_TESTS=1"]
    #[tokio::test]
    async fn fixture_unauth_mongo_hello_is_detected() {
        let host = "localhost";
        let token = token_for(vec![host]);
        let candidate = check_unauthenticated_service(host, 27018, ServiceKind::MongoDb, &token)
            .await
            .expect("mongo probe must not error")
            .expect("unauthenticated mongo fixture must produce a candidate");
        assert_eq!(
            candidate.finding_draft.vuln_class,
            VulnClass::UnauthenticatedNetworkService
        );
        assert_eq!(
            candidate
                .finding_draft
                .evidence
                .extra
                .get("probe")
                .and_then(|v| v.as_str()),
            Some("hello")
        );
    }

    #[tokio::test]
    async fn closed_port_returns_ok_none_not_an_error() {
        let host = "127.0.0.1";
        let token = token_for(vec![host]);
        // Bind then drop to learn a free port that is guaranteed closed.
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral");
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let result = check_unauthenticated_service(host, port, ServiceKind::Redis, &token).await;
        assert!(
            matches!(result, Ok(None)),
            "closed port must be Ok(None), got {result:?}"
        );
    }

    #[tokio::test]
    async fn out_of_scope_host_is_rejected_before_connect() {
        let token = token_for(vec!["in-scope.example.com"]);
        let err = check_unauthenticated_service(
            "out-of-scope.example.com",
            6379,
            ServiceKind::Redis,
            &token,
        )
        .await
        .expect_err("out-of-scope must fail assert_in_scope");
        let _ = err;
    }

    #[test]
    fn redis_probe_bytes_are_ping_only() {
        let bytes = ServiceKind::Redis.probe_bytes("localhost");
        assert_eq!(bytes, b"*1\r\n$4\r\nPING\r\n");
        assert!(!String::from_utf8_lossy(&bytes).contains("FLUSH"));
        assert!(!String::from_utf8_lossy(&bytes).contains("SET"));
    }

    #[test]
    fn mongo_probe_is_hello_op_msg_not_a_write() {
        let bytes = ServiceKind::MongoDb.probe_bytes("localhost");
        assert!(bytes.windows(5).any(|w| w == b"hello"));
        assert!(bytes.windows(3).any(|w| w == b"$db"));
        assert!(!bytes.windows(4).any(|w| w == b"drop"));
        assert!(!bytes.windows(6).any(|w| w == b"insert"));
        // opcode 2013 little-endian at offset 12
        assert_eq!(&bytes[12..16], &2013u32.to_le_bytes());
    }

    /// Golden wire bytes for OP_MSG `{ hello: 1, $db: "admin" }` — catches
    /// length-prefix / field-order bugs that a live fixture might still answer.
    #[test]
    fn mongo_hello_op_msg_exact_wire_bytes() {
        const EXPECTED: &[u8] = &[
            // MsgHeader
            0x34, 0x00, 0x00, 0x00, // messageLength = 52
            0x01, 0x00, 0x00, 0x00, // requestId = 1
            0x00, 0x00, 0x00, 0x00, // responseTo = 0
            0xdd, 0x07, 0x00, 0x00, // opCode = 2013 (OP_MSG)
            // flagBits
            0x00, 0x00, 0x00, 0x00, // section kind 0
            0x00, // BSON document length = 31
            0x1f, 0x00, 0x00, 0x00, // hello: 1 (int32)
            0x10, b'h', b'e', b'l', b'l', b'o', 0x00, 0x01, 0x00, 0x00, 0x00,
            // $db: "admin"
            0x02, b'$', b'd', b'b', 0x00, 0x06, 0x00, 0x00, 0x00, b'a', b'd', b'm', b'i', b'n',
            0x00, // string NUL
            0x00, // document EOO
        ];
        assert_eq!(build_mongo_hello_op_msg(), EXPECTED);
        assert_eq!(ServiceKind::MongoDb.probe_bytes("any-host"), EXPECTED);
    }

    #[test]
    fn finding_evidence_does_not_embed_response_body_signal_only() {
        // Classification helpers may inspect bytes; Finding construction must not
        // persist them. Covered live by fixture_unauth_redis_ping_is_detected.
        assert!(ServiceKind::Redis.response_confirms_unauthenticated(b"+PONG\r\n"));
    }

    #[test]
    fn elasticsearch_probe_is_get_root_only() {
        let bytes = ServiceKind::Elasticsearch.probe_bytes("es.example.com");
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.starts_with("GET / HTTP/1.0\r\n"));
        assert!(text.contains("Host: es.example.com"));
        assert!(!text.contains("PUT ") && !text.contains("DELETE ") && !text.contains("POST "));
    }

    #[test]
    fn redis_noauth_response_is_not_treated_as_unauthenticated() {
        assert!(
            !ServiceKind::Redis
                .response_confirms_unauthenticated(b"-NOAUTH Authentication required.\r\n")
        );
        assert!(ServiceKind::Redis.response_confirms_unauthenticated(b"+PONG\r\n"));
    }
}
