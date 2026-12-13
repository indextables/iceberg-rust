// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements.  See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership.  The ASF licenses this file
// to you under the Apache License, Version 2.0 (the
// "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

use std::collections::HashMap;
use std::fmt::{Debug, Formatter};
use std::sync::Arc;

use iceberg::{Error, ErrorKind, Result};
use reqwest::header::{HeaderMap, LOCATION};
use reqwest::redirect::Policy;
use reqwest::{Client, IntoUrl, Method, Request, RequestBuilder, StatusCode};
use serde::de::DeserializeOwned;

use crate::RestCatalogConfig;
use crate::auth::AuthSession;
use crate::request::{HttpRequest, RequestDispatchObserver, RequestKind};
use crate::response::{HttpResponse, ResponseInspector};
use crate::types::ErrorResponse;

tokio::task_local! {
    static STOP_MUTATION_REDIRECTS: ();
}

pub(crate) fn client_without_mutation_redirects() -> Client {
    let default = Policy::default();
    Client::builder()
        .redirect(Policy::custom(move |attempt| {
            if STOP_MUTATION_REDIRECTS.try_with(|()| ()).is_ok() {
                attempt.stop()
            } else {
                default.redirect(attempt)
            }
        }))
        .build()
        .expect("failed to initialize default HTTP client")
}

/// The response to a mutation whose redirect was stopped.
#[derive(Debug)]
pub struct MutationRedirect {
    status: StatusCode,
    location: Option<String>,
}

impl MutationRedirect {
    /// The status of the redirect response.
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// The bounded diagnostic for the Location header, when present.
    pub fn location(&self) -> Option<&str> {
        self.location.as_deref()
    }
}

impl std::fmt::Display for MutationRedirect {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "REST mutation returned redirect {}", self.status)?;
        if let Some(location) = &self.location {
            write!(f, " with Location {location}")?;
        }
        Ok(())
    }
}

impl std::error::Error for MutationRedirect {}

fn location_diagnostic(bytes: &[u8]) -> String {
    const MAX_BYTES: usize = 256;
    let prefix = &bytes[..bytes.len().min(MAX_BYTES)];
    let prefix = match std::str::from_utf8(prefix) {
        Ok(text) => text,
        Err(error) => std::str::from_utf8(&prefix[..error.valid_up_to()])
            .expect("valid_up_to identifies a valid UTF-8 prefix"),
    };
    if prefix.len() == bytes.len() {
        prefix.to_string()
    } else {
        format!("{prefix}… ({} bytes)", bytes.len())
    }
}

/// The catalog's HTTP client, handed to an [`AuthManager`] so its own
/// requests share the catalog's connection pool and configuration.
///
/// [`AuthManager`]: crate::auth::AuthManager
#[derive(Clone)]
pub struct HttpClient {
    client: Client,

    /// Extra headers to be added to each request.
    extra_headers: HeaderMap,
    /// Whether to disable header redaction in error logs (defaults to false for security).
    disable_header_redaction: bool,
    /// The most bytes a response body may hold (`rest.response-max-bytes`); a longer body fails
    /// before it is buffered beyond this many bytes.
    response_max_bytes: Option<u64>,
    /// Inspects each buffered response before it is decoded.
    response_inspector: Option<Arc<dyn ResponseInspector>>,
    dispatch_observer: Option<Arc<dyn RequestDispatchObserver>>,
    stop_mutation_redirects: bool,
}

impl Debug for HttpClient {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        // The inner client is omitted: an injected one may carry secrets in
        // its default headers.
        f.debug_struct("HttpClient")
            .field(
                // `header.*` values may hold secrets (e.g. `authorization`).
                "extra_headers",
                &format_headers_redacted(&self.extra_headers, self.disable_header_redaction),
            )
            .finish_non_exhaustive()
    }
}

impl HttpClient {
    /// Sends an unauthenticated form-encoded POST and returns the response,
    /// which is what an [`AuthManager`] needs to exchange a credential for a
    /// token.
    ///
    /// Only `headers` are sent: neither the catalog's extra headers nor
    /// any session's authentication is applied, so a token request carries
    /// exactly the credentials its caller puts into `headers` or `form`.
    ///
    /// [`AuthManager`]: crate::auth::AuthManager
    pub async fn post_form(
        &self,
        url: &str,
        headers: &HeaderMap,
        form: &HashMap<&str, &str>,
    ) -> Result<HttpResponse> {
        let mut request = HttpRequest::build(
            self.client
                .request(Method::POST, url)
                .headers(headers.clone())
                .form(form),
        )?;
        // `headers` may carry a `content-type: application/json` that `form`
        // leaves in place.
        request.headers_mut().insert(
            reqwest::header::CONTENT_TYPE,
            reqwest::header::HeaderValue::from_static("application/x-www-form-urlencoded"),
        );

        self.dispatch(request.into_inner(), RequestKind::Token)
            .await
    }

    /// Buffers `response` to a `method` request for `url` under the response
    /// limit, then hands it to the response inspector, if any.
    async fn read(
        &self,
        method: &Method,
        url: &reqwest::Url,
        response: reqwest::Response,
    ) -> Result<HttpResponse> {
        let response = HttpResponse::read(response, self.response_max_bytes).await?;
        if let Some(inspector) = &self.response_inspector {
            inspector.inspect(method, url, &response).await?;
        }
        Ok(response)
    }

    /// Create a new http client.
    pub(crate) fn new(cfg: &RestCatalogConfig) -> Result<Self> {
        Ok(HttpClient {
            client: cfg.client(),
            extra_headers: cfg.extra_headers()?,
            disable_header_redaction: cfg.disable_header_redaction(),
            response_max_bytes: cfg.response_max_bytes()?,
            response_inspector: cfg.response_inspector(),
            dispatch_observer: cfg.dispatch_observer(),
            stop_mutation_redirects: cfg.stop_mutation_redirects(),
        })
    }

    /// Update the http client with new configuration.
    ///
    /// If cfg carries new value, we will use cfg instead.
    /// Otherwise, we will keep the old value. The response limit
    /// (`rest.response-max-bytes`) is the exception: the new configuration
    /// can lower it but never raise or remove it.
    pub(crate) fn update_with(self, cfg: &RestCatalogConfig) -> Result<Self> {
        let extra_headers = (!cfg.extra_headers()?.is_empty())
            .then(|| cfg.extra_headers())
            .transpose()?
            .unwrap_or(self.extra_headers);
        Ok(HttpClient {
            // `cfg.client()` returns the same shared client.
            client: cfg.client(),
            extra_headers,
            disable_header_redaction: cfg.disable_header_redaction(),
            // The user's limit is a ceiling the server's configuration can only lower.
            response_max_bytes: match (self.response_max_bytes, cfg.response_max_bytes()?) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            },
            // Set by the caller only, never by the server's configuration.
            response_inspector: self.response_inspector,
            dispatch_observer: self.dispatch_observer,
            stop_mutation_redirects: self.stop_mutation_redirects,
        })
    }

    /// Testing only: the bearer token `session` would attach.
    ///
    /// Authenticates a throwaway request (never sent) and reads the header
    /// back, so it works for any [`AuthSession`].
    #[cfg(test)]
    pub(crate) async fn token(&self, auth_session: &dyn AuthSession) -> Option<String> {
        let mut request = HttpRequest::build(
            self.client
                .request(Method::GET, "http://localhost/token-probe"),
        )
        .ok()?;
        auth_session.authenticate(&mut request).await.ok()?;
        let request = request.into_inner();
        request
            .headers()
            .get(reqwest::header::AUTHORIZATION)?
            .to_str()
            .ok()?
            .strip_prefix("Bearer ")
            .map(str::to_string)
    }

    #[inline]
    pub(crate) fn request<U: IntoUrl>(&self, method: Method, url: U) -> RequestBuilder {
        self.client
            .request(method, url)
            .headers(self.extra_headers.clone())
    }

    /// Sends `request` to the Iceberg REST catalog, authenticated by this
    /// client's session.
    pub(crate) async fn query_catalog(
        &self,
        auth_session: &dyn AuthSession,
        mut request: HttpRequest,
        kind: RequestKind,
    ) -> Result<HttpResponse> {
        // Authenticate first, then apply extra headers, so a configured
        // `header.authorization` keeps overriding a token (unchanged behavior).
        auth_session.authenticate(&mut request).await?;

        let mut request = request.into_inner();
        request.headers_mut().extend(self.extra_headers.clone());
        self.dispatch(request, kind).await
    }

    async fn dispatch(&self, request: Request, kind: RequestKind) -> Result<HttpResponse> {
        let (method, url) = (request.method().clone(), request.url().clone());
        let stop_redirects = self.stop_mutation_redirects && kind.is_mutation();
        if let Some(observer) = &self.dispatch_observer {
            observer.on_dispatch(&method, url.path(), kind);
        }
        let request = self.client.execute(request);
        let response = if stop_redirects {
            // Per-request policy on the shared client keeps reads and mutations in one pool.
            STOP_MUTATION_REDIRECTS.scope((), request).await?
        } else {
            request.await?
        };
        if stop_redirects && response.status().is_redirection() {
            let redirect = MutationRedirect {
                status: response.status(),
                location: response
                    .headers()
                    .get(LOCATION)
                    .map(|value| location_diagnostic(value.as_bytes())),
            };
            return Err(
                Error::new(ErrorKind::Unexpected, "REST mutation redirect stopped")
                    .with_source(redirect),
            );
        }
        self.read(&method, &url, response).await
    }

    /// Testing only: whether a response inspector is set.
    #[cfg(test)]
    pub(crate) fn has_response_inspector(&self) -> bool {
        self.response_inspector.is_some()
    }

    /// Returns whether header redaction is disabled for this client.
    pub(crate) fn disable_header_redaction(&self) -> bool {
        self.disable_header_redaction
    }
}

/// Deserializes a catalog response into the given [`DeserializeOwned`] type.
///
/// Returns an error if unable to parse the response bytes.
pub(crate) fn deserialize_catalog_response<R: DeserializeOwned>(
    response: HttpResponse,
) -> Result<R> {
    let bytes = response.body();

    serde_json::from_slice::<R>(bytes).map_err(|e| {
        Error::new(
            ErrorKind::Unexpected,
            "Failed to parse response from rest catalog server",
        )
        .with_context("json", String::from_utf8_lossy(bytes))
        .with_source(e)
    })
}

/// Returns true if the header may carry a secret (matched by substring, so
/// e.g. `x-client-secret` is covered along with `authorization`).
fn is_sensitive_header(name: &str) -> bool {
    let name_lower = name.to_lowercase();
    [
        "auth",
        "token",
        "secret",
        "key",
        "password",
        "cookie",
        "credential",
    ]
    .iter()
    .any(|pattern| name_lower.contains(pattern))
}

/// Redacts sensitive headers and returns a debug-formatted string.
///
/// If `disable_redaction` is true, returns all headers without redaction.
/// Otherwise, replaces sensitive header values with `[REDACTED]`.
pub(crate) fn format_headers_redacted(headers: &HeaderMap, disable_redaction: bool) -> String {
    if disable_redaction {
        // Return all headers as-is without redaction
        let all: HashMap<&str, &str> = headers
            .iter()
            .filter_map(|(name, value)| value.to_str().ok().map(|v| (name.as_str(), v)))
            .collect();
        return format!("{all:?}");
    }

    // Redact sensitive headers by replacing their values with "[REDACTED]"
    let redacted: HashMap<&str, &str> = headers
        .iter()
        .filter_map(|(name, value)| {
            if is_sensitive_header(name.as_str()) {
                Some((name.as_str(), "[REDACTED]"))
            } else {
                value.to_str().ok().map(|v| (name.as_str(), v))
            }
        })
        .collect();
    format!("{redacted:?}")
}

/// Deserializes a unexpected catalog response into an error.
pub(crate) fn deserialize_unexpected_catalog_error(
    response: HttpResponse,
    disable_header_redaction: bool,
) -> Error {
    unexpected_catalog_error(
        response,
        disable_header_redaction,
        "Received response with unexpected status code",
    )
}

/// Whether a 409 response carries the REST error response with code 409, the
/// only form in which the catalog itself states the conflict. A 409 in any
/// other form (an empty or HTML body from a proxy, or a JSON error stating
/// another code) does not say whether the request took effect.
pub(crate) fn is_catalog_conflict(response: &HttpResponse) -> bool {
    serde_json::from_slice::<ErrorResponse>(response.body())
        .is_ok_and(|error_response| error_response.code() == 409)
}

/// An `Unexpected` error with `message`, carrying the response's status,
/// headers and body as context.
pub(crate) fn unexpected_catalog_error(
    response: HttpResponse,
    disable_header_redaction: bool,
    message: &str,
) -> Error {
    let err = Error::new(ErrorKind::Unexpected, message.to_string())
        .with_context("status", response.status().to_string())
        .with_context(
            "headers",
            format_headers_redacted(response.headers(), disable_header_redaction),
        );

    let bytes = response.body();
    if bytes.is_empty() {
        return err;
    }
    err.with_context("json", String::from_utf8_lossy(bytes))
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;
    use std::sync::Mutex;

    use mockito::Server;

    use super::*;

    #[derive(Default)]
    struct Dispatches(Mutex<Vec<(Method, String, RequestKind)>>);

    impl RequestDispatchObserver for Dispatches {
        fn on_dispatch(&self, method: &Method, path: &str, kind: RequestKind) {
            self.0
                .lock()
                .unwrap()
                .push((method.clone(), path.to_owned(), kind));
        }
    }

    #[tokio::test]
    async fn mutation_redirects_stop_and_read_redirects_follow() {
        let mut server = Server::new_async().await;
        let target = "/target";
        let read = server
            .mock("GET", "/read")
            .with_status(307)
            .with_header("Location", target)
            .create_async()
            .await;
        let read_target = server
            .mock("GET", target)
            .with_status(200)
            .create_async()
            .await;
        let mutation_target = server.mock("POST", target).expect(0).create_async().await;

        let dispatches = Arc::new(Dispatches::default());
        let config = RestCatalogConfig::builder()
            .uri(server.url())
            .stop_mutation_redirects(true)
            .dispatch_observer(Some(
                Arc::clone(&dispatches) as Arc<dyn RequestDispatchObserver>
            ))
            .build();
        let client = HttpClient::new(&config).unwrap();
        let response = client
            .dispatch(
                client
                    .request(Method::GET, format!("{}/read", server.url()))
                    .build()
                    .unwrap(),
                RequestKind::LoadTable,
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let mut expected = vec![(Method::GET, "/read".to_string(), RequestKind::LoadTable)];
        for (path, kind) in [
            ("/create", RequestKind::CreateTable),
            ("/commit", RequestKind::CommitTable),
            ("/namespace", RequestKind::NamespaceMutation),
        ] {
            let request = server
                .mock("POST", path)
                .with_status(307)
                .with_header("Location", target)
                .create_async()
                .await;
            let error = client
                .dispatch(
                    client
                        .request(Method::POST, format!("{}{path}", server.url()))
                        .build()
                        .unwrap(),
                    kind,
                )
                .await
                .unwrap_err();
            let redirect = error
                .source()
                .and_then(|source| source.downcast_ref::<MutationRedirect>())
                .unwrap();
            assert_eq!(
                (redirect.status(), redirect.location()),
                (StatusCode::TEMPORARY_REDIRECT, Some(target))
            );
            expected.push((Method::POST, path.to_string(), kind));
            request.assert_async().await;
        }
        assert_eq!(*dispatches.0.lock().unwrap(), expected);
        read.assert_async().await;
        read_target.assert_async().await;
        mutation_target.assert_async().await;
    }

    #[test]
    fn redirect_location_is_bounded_at_a_utf8_boundary() {
        let full = "x".repeat(254) + "é";
        assert_eq!(location_diagnostic(full.as_bytes()), full);

        let prefix = "x".repeat(255);
        let long = prefix.clone() + "éy";
        assert_eq!(
            location_diagnostic(long.as_bytes()),
            prefix + "… (258 bytes)"
        );
    }

    #[test]
    fn test_update_with_never_raises_the_response_limit() {
        let user = RestCatalogConfig::builder()
            .uri("http://localhost".to_string())
            .props(HashMap::from([(
                crate::REST_CATALOG_PROP_RESPONSE_MAX_BYTES.to_string(),
                "100".to_string(),
            )]))
            .build();
        let client = HttpClient::new(&user).unwrap();
        let raised = RestCatalogConfig::builder()
            .uri("http://localhost".to_string())
            .props(HashMap::from([(
                crate::REST_CATALOG_PROP_RESPONSE_MAX_BYTES.to_string(),
                "1000000".to_string(),
            )]))
            .build();
        let client = client.update_with(&raised).unwrap();
        assert_eq!(client.response_max_bytes, Some(100));
        let none = RestCatalogConfig::builder()
            .uri("http://localhost".to_string())
            .build();
        let client = client.update_with(&none).unwrap();
        assert_eq!(client.response_max_bytes, Some(100));
        let lowered = RestCatalogConfig::builder()
            .uri("http://localhost".to_string())
            .props(HashMap::from([(
                crate::REST_CATALOG_PROP_RESPONSE_MAX_BYTES.to_string(),
                "10".to_string(),
            )]))
            .build();
        assert_eq!(
            client.update_with(&lowered).unwrap().response_max_bytes,
            Some(10)
        );
    }

    #[tokio::test]
    async fn test_a_truncated_body_error_names_the_url() {
        // `bytes()` builds its error without a URL, so `read` attaches the one
        // the response came from; otherwise a failure can't be attributed to a
        // catalog. Needs a raw socket: the body has to be cut short.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = std::io::Read::read(&mut stream, &mut buf);
            // Promise more than is sent, then hang up.
            let _ = std::io::Write::write_all(
                &mut stream,
                b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort",
            );
        });

        let url = format!("http://{addr}/token");
        let err = HttpClient::new(&RestCatalogConfig::builder().uri(url.clone()).build())
            .unwrap()
            .post_form(&url, &HeaderMap::new(), &HashMap::new())
            .await
            .unwrap_err();

        assert!(format!("{err:?}").contains(&url), "{err:?}");
    }

    #[tokio::test]
    async fn test_reading_a_response_keeps_status_headers_and_body() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("POST", "/token")
            .with_status(418)
            .with_header("x-request-id", "abc123")
            .with_body("brewing")
            .create_async()
            .await;

        let response = HttpClient::new(&RestCatalogConfig::builder().uri(server.url()).build())
            .unwrap()
            .post_form(
                &format!("{}/token", server.url()),
                &HeaderMap::new(),
                &HashMap::new(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), 418);
        assert_eq!(response.headers().get("x-request-id").unwrap(), "abc123");
        assert_eq!(response.body(), b"brewing");
        mock.assert_async().await;
    }

    #[test]
    fn test_unexpected_error_carries_status_headers_and_body() {
        // Everything a user needs to diagnose an unexpected status, with the
        // sensitive headers held back.
        let mut headers = HeaderMap::new();
        headers.insert("authorization", "Bearer leaked".parse().unwrap());
        headers.insert("x-request-id", "abc123".parse().unwrap());
        let response = HttpResponse::new(
            http::StatusCode::IM_A_TEAPOT,
            headers,
            br#"{"error": "nope"}"#.to_vec(),
        );

        let err = format!(
            "{:?}",
            deserialize_unexpected_catalog_error(response, false)
        );

        assert!(err.contains("418"), "{err}");
        assert!(err.contains("x-request-id"), "{err}");
        assert!(err.contains("abc123"), "{err}");
        assert!(err.contains("nope"), "{err}");
        assert!(!err.contains("leaked"), "{err}");
    }

    #[tokio::test]
    async fn test_post_form_is_never_authenticated() {
        // A token request carries no authentication, not even a
        // user-configured `header.authorization` meant for the catalog.
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("POST", "/token")
            .match_header("authorization", mockito::Matcher::Missing)
            .with_status(200)
            .create_async()
            .await;

        HttpClient::new(
            &RestCatalogConfig::builder()
                .uri(server.url())
                .props(HashMap::from([(
                    "header.authorization".to_string(),
                    "Basic xyz".to_string(),
                )]))
                .build(),
        )
        .unwrap()
        .post_form(
            &format!("{}/token", server.url()),
            &HeaderMap::new(),
            &HashMap::new(),
        )
        .await
        .unwrap();

        mock.assert_async().await;
    }

    #[test]
    fn test_format_headers_redacted_empty() {
        let headers = HeaderMap::new();
        let result = format_headers_redacted(&headers, false);
        assert_eq!(result, "{}");
    }

    #[test]
    fn test_format_headers_redacted_non_sensitive() {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", "application/json".parse().unwrap());
        headers.insert("x-request-id", "abc123".parse().unwrap());

        let result = format_headers_redacted(&headers, false);

        assert!(result.contains("content-type"));
        assert!(result.contains("application/json"));
        assert!(result.contains("x-request-id"));
        assert!(result.contains("abc123"));
    }

    #[tokio::test]
    async fn test_http_client_debug_redacts_headers() {
        let config = RestCatalogConfig::builder()
            .uri("http://localhost".to_string())
            .props(HashMap::from([
                ("header.authorization".to_string(), "Basic xyz".to_string()),
                (
                    "header.x-client-secret".to_string(),
                    "shh-secret".to_string(),
                ),
                (
                    "header.x-client-credential".to_string(),
                    "cred-value".to_string(),
                ),
            ]))
            .build();
        let client = HttpClient::new(&config).unwrap();

        let out = format!("{client:?}");
        assert!(!out.contains("Basic xyz"));
        assert!(!out.contains("shh-secret"));
        assert!(!out.contains("cred-value"));
        assert!(out.contains("[REDACTED]"));
    }

    #[test]
    fn test_format_headers_redacted_filters_sensitive() {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", "Bearer secret-token".parse().unwrap());
        headers.insert("content-type", "application/json".parse().unwrap());

        let result = format_headers_redacted(&headers, false);

        // Sensitive header should be present but with redacted value
        assert!(result.contains("authorization"));
        assert!(result.contains("[REDACTED]"));
        // Sensitive value should NOT be present
        assert!(!result.contains("secret-token"));
        // Non-sensitive header should be present with actual value
        assert!(result.contains("content-type"));
        assert!(result.contains("application/json"));
    }

    #[test]
    fn test_format_headers_redacted_filters_set_cookie() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "set-cookie",
            "CF_Authorization=sensitive-session-token; Path=/; Secure;"
                .parse()
                .unwrap(),
        );
        headers.insert("server", "cloudflare".parse().unwrap());

        let result = format_headers_redacted(&headers, false);

        // Sensitive header should be present but with redacted value
        assert!(result.contains("set-cookie"));
        assert!(result.contains("[REDACTED]"));
        // Sensitive value should NOT be present
        assert!(!result.contains("sensitive-session-token"));
        // Non-sensitive header should be present with actual value
        assert!(result.contains("server"));
        assert!(result.contains("cloudflare"));
    }

    #[test]
    fn test_format_headers_redacted_filters_all_sensitive() {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", "Bearer token".parse().unwrap());
        headers.insert("proxy-authorization", "Basic creds".parse().unwrap());
        headers.insert("set-cookie", "session=abc".parse().unwrap());
        headers.insert("cookie", "session=abc".parse().unwrap());
        headers.insert("x-api-key", "api-key-123".parse().unwrap());
        headers.insert("x-auth-token", "auth-token-456".parse().unwrap());
        headers.insert("x-request-id", "req-123".parse().unwrap());

        let result = format_headers_redacted(&headers, false);

        // All sensitive headers should be present but with redacted values
        assert!(result.contains("authorization"));
        assert!(result.contains("proxy-authorization"));
        assert!(result.contains("set-cookie"));
        assert!(result.contains("cookie"));
        assert!(result.contains("x-api-key"));
        assert!(result.contains("x-auth-token"));
        assert!(result.contains("[REDACTED]"));

        // Ensure no sensitive values leaked
        assert!(!result.contains("Bearer token"));
        assert!(!result.contains("Basic creds"));
        assert!(!result.contains("session=abc"));
        assert!(!result.contains("api-key-123"));
        assert!(!result.contains("auth-token-456"));

        // Non-sensitive header should be present with actual value
        assert!(result.contains("x-request-id"));
        assert!(result.contains("req-123"));
    }

    #[test]
    fn test_format_headers_with_redaction_disabled() {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", "Bearer secret-token".parse().unwrap());
        headers.insert("x-api-key", "api-key-123".parse().unwrap());
        headers.insert("content-type", "application/json".parse().unwrap());

        let result = format_headers_redacted(&headers, true);

        // When redaction is disabled, all headers and values should be present
        assert!(result.contains("authorization"));
        assert!(result.contains("Bearer secret-token"));
        assert!(result.contains("x-api-key"));
        assert!(result.contains("api-key-123"));
        assert!(result.contains("content-type"));
        assert!(result.contains("application/json"));
        // [REDACTED] should NOT be present when redaction is disabled
        assert!(!result.contains("[REDACTED]"));
    }
}
