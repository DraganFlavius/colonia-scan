//! Bounded reads of HTTP response bodies.
//!
//! Every byte a scan target (or a third-party service) sends us is untrusted.
//! `reqwest::Response::text`, `bytes` and `json` buffer the whole body, so a
//! hostile or merely broken server can stream until the scanner runs out of
//! memory; the client timeout bounds how long that takes, not how much
//! arrives. Every call site in the workspace that reads a body goes through
//! this module instead, so the limit is stated once and enforced the same way
//! everywhere.
//!
//! # Behavior
//! - A declared `Content-Length` over the cap is refused before a single byte
//!   is read.
//! - A body with no length, or one that lies about it, is read in chunks and
//!   refused the moment it passes the cap. The cap is checked before each
//!   chunk is appended, so memory use is bounded by the cap plus one chunk.
//! - **Refused, never truncated.** A truncated body looks like a complete one
//!   to the caller and would be recorded in evidence or matched against a
//!   fingerprint as if it were whole. Every caller turns a refusal into "not
//!   confirmed" or an error, never into a finding.
//! - The cap applies to the bytes `reqwest` hands over. The workspace does not
//!   enable `reqwest`'s `gzip`, `brotli` or `deflate` features, so nothing is
//!   decompressed at the HTTP layer; if one is ever enabled the cap still
//!   applies to the decoded bytes, because that is what `chunk` yields.
//!
//! Text is decoded as lossy UTF-8, which is what `reqwest` does without its
//! `charset` feature (not enabled here), so switching to this module does not
//! change what a caller sees.

use serde::de::DeserializeOwned;

/// Most bytes accepted from a scan target in one response (8 MiB). Large
/// enough for any ordinary page, an SPA bundle or a directory listing; far
/// below what is needed to hurt the scanner.
pub const MAX_TARGET_BODY_BYTES: usize = 8 * 1024 * 1024;

/// Most bytes accepted from a third-party data service in one response
/// (64 MiB), for the few that legitimately return a lot: the certificate
/// transparency log lookup for a large domain, and the NVD CVE API.
pub const MAX_SERVICE_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Initial buffer size. Deliberately not taken from `Content-Length`, which
/// the sender controls.
const INITIAL_CAPACITY: usize = 8 * 1024;

/// Why a body could not be read.
#[derive(Debug, thiserror::Error)]
pub enum BodyError {
    /// The body is larger than the cap. `declared` is the `Content-Length`
    /// when the refusal came from it, and `None` when the body was cut off
    /// while streaming.
    #[error("{}", too_large_message(*.cap, *.declared))]
    TooLarge { cap: usize, declared: Option<u64> },
    /// The connection failed or timed out while the body was being read.
    #[error("failed to read response body: {0}")]
    Read(#[from] reqwest::Error),
    /// [`read_json`] only: the body was within the cap but is not the JSON
    /// the caller expected.
    #[error("response body was not the expected JSON: {0}")]
    Json(#[from] serde_json::Error),
}

fn too_large_message(cap: usize, declared: Option<u64>) -> String {
    match declared {
        Some(declared) => {
            format!("declared response body of {declared} bytes exceeds the {cap}-byte cap")
        }
        None => format!("response body exceeds the {cap}-byte cap"),
    }
}

/// Reads the whole body, refusing anything over `cap` bytes.
pub async fn read_bytes(mut response: reqwest::Response, cap: usize) -> Result<Vec<u8>, BodyError> {
    if let Some(declared) = response.content_length()
        && declared > cap as u64
    {
        return Err(BodyError::TooLarge {
            cap,
            declared: Some(declared),
        });
    }
    let mut body = Vec::with_capacity(INITIAL_CAPACITY.min(cap));
    while let Some(chunk) = response.chunk().await? {
        if body.len().saturating_add(chunk.len()) > cap {
            return Err(BodyError::TooLarge {
                cap,
                declared: None,
            });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// [`read_bytes`], decoded as lossy UTF-8.
pub async fn read_text(response: reqwest::Response, cap: usize) -> Result<String, BodyError> {
    let bytes = read_bytes(response, cap).await?;
    Ok(match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
    })
}

/// [`read_bytes`], parsed as JSON.
pub async fn read_json<T: DeserializeOwned>(
    response: reqwest::Response,
    cap: usize,
) -> Result<T, BodyError> {
    let bytes = read_bytes(response, cap).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn serve(body: Vec<u8>) -> (MockServer, reqwest::Response) {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
            .mount(&server)
            .await;
        let response = reqwest::get(server.uri()).await.unwrap();
        (server, response)
    }

    /// Deliberately never prints the `Ok` value: on a regression it is the
    /// oversized body itself, and a failure message must not be megabytes.
    fn assert_too_large<T>(result: Result<T, BodyError>, cap: usize) {
        match result {
            Err(BodyError::TooLarge { cap: got, .. }) => assert_eq!(got, cap),
            Err(other) => panic!("expected TooLarge, got {other:?}"),
            Ok(_) => panic!("expected TooLarge, but the body was accepted"),
        }
    }

    #[tokio::test]
    async fn a_body_under_the_cap_is_returned_whole() {
        let (_server, response) = serve(b"hello".to_vec()).await;
        assert_eq!(read_bytes(response, 1024).await.unwrap(), b"hello");
    }

    #[tokio::test]
    async fn a_body_of_exactly_the_cap_is_accepted_and_one_more_byte_is_refused() {
        let (_s1, at_cap) = serve(vec![b'a'; 4096]).await;
        assert_eq!(read_bytes(at_cap, 4096).await.unwrap().len(), 4096);

        let (_s2, over_cap) = serve(vec![b'a'; 4097]).await;
        assert_too_large(read_bytes(over_cap, 4096).await, 4096);
    }

    #[tokio::test]
    async fn a_declared_length_over_the_cap_is_refused_from_the_header_alone() {
        let (_server, response) = serve(vec![0u8; 10_000]).await;
        match read_bytes(response, 100).await {
            Err(BodyError::TooLarge {
                cap: 100,
                declared: Some(10_000),
            }) => {}
            other => panic!("expected a refusal from Content-Length, got {other:?}"),
        }
    }

    /// The case `Content-Length` cannot protect: no length at all, and a
    /// sender that never stops. The scanner must stop reading at the cap and
    /// return, not buffer until memory runs out.
    #[tokio::test]
    async fn a_body_with_no_length_that_never_ends_is_cut_off_at_the_cap() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let sender = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 1024];
            let _ = socket.read(&mut request).await;
            // No Content-Length, no chunked encoding: the body runs until the
            // connection closes, and this server never closes it.
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let block = vec![b'x'; 64 * 1024];
            // Ends on its own once the client drops the connection; bounded
            // anyway so a regression cannot hang the suite.
            for _ in 0..16 * 1024 {
                if socket.write_all(&block).await.is_err() {
                    break;
                }
            }
        });

        let response = reqwest::get(format!("http://{addr}/")).await.unwrap();
        assert!(response.content_length().is_none());
        let result =
            tokio::time::timeout(Duration::from_secs(10), read_bytes(response, 1024 * 1024))
                .await
                .expect("the read must stop at the cap instead of running on");
        assert_too_large(result, 1024 * 1024);
        sender.abort();
    }

    /// One response with no `Content-Length` whose body is exactly `len`
    /// bytes, ended by closing the connection. This is the streaming path;
    /// the `MockServer` tests above always send a length and so only reach
    /// the header check.
    async fn serve_without_length(len: usize) -> reqwest::Response {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 1024];
            let _ = socket.read(&mut request).await;
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let _ = socket.write_all(&vec![b'y'; len]).await;
            let _ = socket.shutdown().await;
        });
        let response = reqwest::get(format!("http://{addr}/")).await.unwrap();
        assert!(response.content_length().is_none());
        response
    }

    #[tokio::test]
    async fn the_streaming_cap_is_exact_at_the_boundary() {
        let cap = 100 * 1024;
        let at_cap = read_bytes(serve_without_length(cap).await, cap).await;
        assert_eq!(at_cap.unwrap().len(), cap);

        assert_too_large(
            read_bytes(serve_without_length(cap + 1).await, cap).await,
            cap,
        );
    }

    #[tokio::test]
    async fn text_is_lossy_utf8_and_never_an_error_for_bad_bytes() {
        let (_server, response) = serve(vec![b'o', b'k', 0xff, 0xfe]).await;
        let text = read_text(response, 1024).await.unwrap();
        assert!(text.starts_with("ok"));
        assert!(text.contains('\u{fffd}'));
    }

    #[tokio::test]
    async fn text_over_the_cap_is_refused() {
        let (_server, response) = serve(vec![b'a'; 2000]).await;
        assert_too_large(read_text(response, 1000).await, 1000);
    }

    #[tokio::test]
    async fn json_is_parsed_within_the_cap_and_refused_over_it() {
        let (_s1, ok) = serve(br#"{"a": 1}"#.to_vec()).await;
        let value: serde_json::Value = read_json(ok, 1024).await.unwrap();
        assert_eq!(value["a"], 1);

        let (_s2, big) = serve(format!(r#"{{"a": "{}"}}"#, "x".repeat(5000)).into_bytes()).await;
        assert_too_large(read_json::<serde_json::Value>(big, 1000).await, 1000);

        let (_s3, bad) = serve(b"not json".to_vec()).await;
        assert!(matches!(
            read_json::<serde_json::Value>(bad, 1024).await,
            Err(BodyError::Json(_))
        ));
    }
}
