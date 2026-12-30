//! The client half of MCP authorization: reading a `WWW-Authenticate`
//! challenge, then walking the discovery chain — RFC 9728
//! protected-resource metadata on the server's own URL, then RFC 8414
//! authorization-server metadata — to the resource, issuer and token
//! endpoint.
//!
//! Two callers with different needs share it. The gateway wants the
//! answer, so [`discover_oauth`] returns just that. The inspector wants
//! to SHOW the chain, including which step failed and why, so
//! [`discover_oauth_traced`] returns every step it took alongside the
//! outcome.
//!
//! Every fetch is SSRF-guarded: the host is resolved once,
//! private/loopback addresses are refused unless the policy opts in,
//! and the vetted address is pinned on the client so a DNS rebind
//! between checks cannot redirect the request.

use std::time::Duration;

use serde::Deserialize;

use mcpg_plugin_backend_net_core::safe_dns;
use mcpg_plugin_backend_net_core::shown::{shown_host, shown_url, shown_url_with_path};

/// Per-request timeout against metadata endpoints.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Cap on a metadata response body.
const MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// ID-JAG §10.2: the grant profile an authorization server lists in
/// `authorization_grant_profiles_supported` when it redeems ID-JAGs.
pub const GRANT_PROFILE_ID_JAG: &str = "urn:ietf:params:oauth:grant-profile:id-jag";
/// RFC 7523 JWT bearer grant, which redeems an ID-JAG.
pub const GRANT_TYPE_JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

/// The grant a credential issuer runs with discovered metadata. It decides
/// what the per-call `audience` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialFlow {
    /// The issued token goes to the resource itself (client credentials,
    /// RFC 8693 exchange), so `audience` is the resource.
    Direct,
    /// ID-JAG: hop 1 asks the IdP for a grant addressed to the upstream
    /// authorization server, so `audience` is that server's issuer
    /// (ID-JAG §4.3). The resource travels separately as `resource`.
    IdJag,
}

/// How far an authorization server's metadata commits to redeeming ID-JAGs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdJagSupport {
    /// Lists the id-jag grant profile, and the JWT bearer grant whenever it
    /// lists grant types at all.
    Advertised,
    /// Lists the JWT bearer grant but not the profile. ID-JAG §7.2 only
    /// recommends the profile, and MCP enterprise-managed authorization
    /// clients accept the grant alone.
    JwtBearerOnly,
    /// Neither, or a grant list that leaves out the JWT bearer grant.
    Unsupported,
}

/// Network posture for discovery fetches. Registry upstreams are
/// TLS-only by construction, so production wiring keeps
/// `allow_insecure_http` false; tests may relax it for loopback mocks.
#[derive(Debug, Clone, Copy)]
pub struct DiscoveryPolicy {
    pub allow_private: bool,
    pub allow_insecure_http: bool,
}

/// What discovery yields for one server: the RFC 9728 `resource`
/// identifier, the AS issuer and the AS token endpoint.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiscoveredOauth {
    pub resource: String,
    pub token_endpoint: String,
    /// The AS issuer exactly as its own metadata states it. An ID-JAG
    /// `aud` must equal this value byte for byte.
    pub issuer: String,
    /// Where to send the user for an authorization-code grant. Absent on
    /// an AS that only issues tokens machine-to-machine.
    pub authorization_endpoint: Option<String>,
    /// RFC 7591 dynamic client registration, when offered.
    pub registration_endpoint: Option<String>,
    pub scopes_supported: Vec<String>,
    /// RFC 7636; `S256` is the only method worth using and the only one
    /// the inspector sends.
    pub code_challenge_methods_supported: Vec<String>,
    /// The server accepts a client-metadata-document URL as `client_id`.
    /// A client with a public origin can then skip registration entirely.
    pub client_id_metadata_document_supported: bool,
    /// RFC 8414 `grant_types_supported`; empty when the AS omits it.
    pub grant_types_supported: Vec<String>,
    /// ID-JAG §7.2 `authorization_grant_profiles_supported`; empty when
    /// the AS omits it.
    pub authorization_grant_profiles_supported: Vec<String>,
    /// RFC 8414 `token_endpoint_auth_methods_supported`; empty when the AS
    /// omits it.
    pub token_endpoint_auth_methods_supported: Vec<String>,
    /// RFC 9449 §5.1: the JWS algorithms the AS accepts in a DPoP proof.
    /// Empty when the AS does not bind tokens to keys.
    pub dpop_signing_alg_values_supported: Vec<String>,
    /// RFC 9396 §10: the `authorization_details` types the AS takes.
    pub authorization_details_types_supported: Vec<String>,
    /// RFC 9207 §3: the AS sends `iss` in every authorization response.
    pub authorization_response_iss_parameter_supported: bool,
    /// RFC 9728 §2 `dpop_signing_alg_values_supported` of the protected
    /// resource.
    pub resource_dpop_signing_alg_values_supported: Vec<String>,
    /// RFC 9728 §2: the protected resource takes only DPoP-bound tokens.
    pub resource_dpop_bound_access_tokens_required: bool,
    /// RFC 9728 §2 `authorization_details_types_supported` of the protected
    /// resource.
    pub resource_authorization_details_types_supported: Vec<String>,
}

impl DiscoveredOauth {
    /// What the AS metadata says about redeeming ID-JAGs.
    pub fn id_jag_support(&self) -> IdJagSupport {
        let profile = self
            .authorization_grant_profiles_supported
            .iter()
            .any(|p| p == GRANT_PROFILE_ID_JAG);
        let jwt_bearer = self
            .grant_types_supported
            .iter()
            .any(|g| g == GRANT_TYPE_JWT_BEARER);
        match (profile, jwt_bearer) {
            (true, true) => IdJagSupport::Advertised,
            // The profile implies the grant; only a grant list that leaves
            // it out contradicts the profile.
            (true, false) if self.grant_types_supported.is_empty() => IdJagSupport::Advertised,
            (false, true) => IdJagSupport::JwtBearerOnly,
            _ => IdJagSupport::Unsupported,
        }
    }

    /// The per-call config the template credential issuers consume:
    /// `audience`, `resource`, `redeem_token_url`, and the `issuer` the
    /// values came from.
    pub fn into_call_config(self, flow: CredentialFlow) -> serde_json::Value {
        let audience = match flow {
            CredentialFlow::Direct => self.resource.clone(),
            CredentialFlow::IdJag => self.issuer.clone(),
        };
        serde_json::json!({
            "audience": audience,
            "resource": self.resource,
            "redeem_token_url": self.token_endpoint,
            "issuer": self.issuer,
        })
    }
}

/// One step of the discovery chain, as it happened.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DiscoveryStep {
    /// Stable identifier: `protected-resource-metadata`,
    /// `authorization-server-metadata`.
    pub step: &'static str,
    pub url: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// A `WWW-Authenticate: Bearer ...` challenge, as a server sends it on
/// a 401 (or a 403 for a scope step-up). The fields an MCP client acts
/// on: `resource_metadata` points at the RFC 9728 document, and `scope`
/// is authoritative for what to ask for next.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct BearerChallenge {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub realm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_metadata: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

impl BearerChallenge {
    /// Parse a `WWW-Authenticate` header value. Returns `None` when the
    /// header names no `Bearer` scheme. Unknown parameters are ignored
    /// rather than rejected — a challenge carrying an extension
    /// parameter is still a usable challenge.
    pub fn parse(header: &str) -> Option<Self> {
        let rest = header
            .strip_prefix("Bearer")
            .or_else(|| header.strip_prefix("bearer"))?;
        let mut out = Self::default();
        for param in split_params(rest) {
            let Some((key, value)) = param.split_once('=') else {
                continue;
            };
            let value = value.trim().trim_matches('"').to_owned();
            match key.trim().to_ascii_lowercase().as_str() {
                "realm" => out.realm = Some(value),
                "error" => out.error = Some(value),
                "error_description" => out.error_description = Some(value),
                "resource_metadata" => out.resource_metadata = Some(value),
                "scope" => out.scope = Some(value),
                _ => {}
            }
        }
        Some(out)
    }
}

/// Split challenge parameters on commas that are not inside a quoted
/// string - `scope="a,b"` is one parameter, not two.
fn split_params(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    for ch in input.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                current.push(ch);
            }
            ',' if !in_quotes => {
                out.push(std::mem::take(&mut current));
            }
            _ => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        out.push(current);
    }
    out
}

/// RFC 9728 §2 — the subset consumed here.
#[derive(Debug, Deserialize)]
struct ProtectedResourceMetadata {
    resource: String,
    #[serde(default)]
    authorization_servers: Vec<String>,
    #[serde(default)]
    dpop_signing_alg_values_supported: Vec<String>,
    #[serde(default)]
    dpop_bound_access_tokens_required: bool,
    #[serde(default)]
    authorization_details_types_supported: Vec<String>,
}

/// RFC 8414 §2 — the subset consumed here.
#[derive(Debug, Deserialize)]
struct AuthorizationServerMetadata {
    issuer: String,
    #[serde(default)]
    token_endpoint: Option<String>,
    #[serde(default)]
    authorization_endpoint: Option<String>,
    #[serde(default)]
    registration_endpoint: Option<String>,
    #[serde(default)]
    scopes_supported: Vec<String>,
    #[serde(default)]
    code_challenge_methods_supported: Vec<String>,
    /// The server accepts a URL that resolves to a client-metadata
    /// document as `client_id`, so a client with a public origin needs no
    /// registration step at all.
    #[serde(default)]
    client_id_metadata_document_supported: bool,
    #[serde(default)]
    grant_types_supported: Vec<String>,
    #[serde(default)]
    authorization_grant_profiles_supported: Vec<String>,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Vec<String>,
    #[serde(default)]
    dpop_signing_alg_values_supported: Vec<String>,
    #[serde(default)]
    authorization_details_types_supported: Vec<String>,
    #[serde(default)]
    authorization_response_iss_parameter_supported: bool,
}

/// Discover the OAuth metadata for one server URL.
///
/// The answer only — callers that want to show the chain use
/// [`discover_oauth_traced`], which this delegates to so the two can
/// never describe different walks.
pub async fn discover_oauth(
    server_url: &str,
    policy: DiscoveryPolicy,
) -> Result<DiscoveredOauth, String> {
    discover_oauth_traced(server_url, policy).await.1
}

/// Discover the OAuth metadata for one server URL, reporting every
/// step attempted. The steps are returned whether or not discovery
/// succeeded: a chain that stops at the first well-known URL is
/// exactly what an operator needs to see.
pub async fn discover_oauth_traced(
    server_url: &str,
    policy: DiscoveryPolicy,
) -> (Vec<DiscoveryStep>, Result<DiscoveredOauth, String>) {
    discover_oauth_traced_with(server_url, None, policy).await
}

/// [`discover_oauth_traced`] for a caller that already holds the
/// `resource_metadata` URL of a `WWW-Authenticate` challenge from
/// `server_url`: that document is read in place of the well-known ones
/// (RFC 9728 §5.1).
pub async fn discover_oauth_traced_with(
    server_url: &str,
    resource_metadata: Option<&str>,
    policy: DiscoveryPolicy,
) -> (Vec<DiscoveryStep>, Result<DiscoveredOauth, String>) {
    let mut steps = Vec::new();
    let result = walk(server_url, resource_metadata, policy, &mut steps).await;
    (steps, result)
}

/// The protected-resource metadata of `server_url`, from the first source
/// that has it, in the order the MCP authorization spec gives: the
/// `resource_metadata` URL of a challenge, the path-aware well-known URL,
/// the root well-known URL. When neither well-known URL serves a document,
/// one unauthenticated request to `server_url` looks for a challenge that
/// names one.
///
/// RFC 9728 §3.3: the document's `resource` must be identical to the
/// identifier its URL was derived from (the server URL, or for the root
/// document the server's origin), otherwise a compromised host could claim
/// to protect someone else's resource and steer audience-bound tokens to
/// it. A document that fails the check is refused, not skipped.
async fn protected_resource_metadata(
    server_url: &str,
    resource_metadata: Option<&str>,
    policy: DiscoveryPolicy,
    steps: &mut Vec<DiscoveryStep>,
) -> Result<ProtectedResourceMetadata, String> {
    let checked = |rm: ProtectedResourceMetadata, accepted: &[&str]| {
        if accepted.contains(&rm.resource.as_str()) {
            Ok(rm)
        } else {
            Err(format!(
                "protected-resource metadata resource {:?} does not match server url {:?}",
                rm.resource,
                shown_url_with_path(server_url)
            ))
        }
    };
    if let Some(url) = resource_metadata {
        let rm = record(
            steps,
            "protected-resource-metadata",
            url,
            fetch_json(url, policy).await,
        )?;
        return checked(rm, &[server_url]);
    }
    let path_url = well_known_url(server_url, "oauth-protected-resource")?;
    let mut last_error = match record(
        steps,
        "protected-resource-metadata",
        &path_url,
        fetch_json(&path_url, policy).await,
    ) {
        Ok(rm) => return checked(rm, &[server_url]),
        Err(e) => e,
    };
    let origin = origin_of(server_url)?;
    let root_url = format!("{origin}/.well-known/oauth-protected-resource");
    if root_url != path_url {
        match record(
            steps,
            "protected-resource-metadata",
            &root_url,
            fetch_json(&root_url, policy).await,
        ) {
            Ok(rm) => return checked(rm, &[server_url, origin.as_str()]),
            Err(e) => last_error = e,
        }
    }
    if let Some(url) = challenged_resource_metadata(server_url, policy, steps).await {
        let rm = record(
            steps,
            "protected-resource-metadata",
            &url,
            fetch_json(&url, policy).await,
        )?;
        return checked(rm, &[server_url]);
    }
    Err(last_error)
}

/// The `resource_metadata` URL of the `WWW-Authenticate` challenge
/// `server_url` answers one unauthenticated `server/discover` with, when it
/// answers 401 with one.
async fn challenged_resource_metadata(
    server_url: &str,
    policy: DiscoveryPolicy,
    steps: &mut Vec<DiscoveryStep>,
) -> Option<String> {
    let outcome = probe_challenge(server_url, policy).await;
    record(steps, "resource-metadata-challenge", server_url, outcome).ok()
}

/// One unauthenticated `server/discover` to `server_url` and the
/// `resource_metadata` of the 401 challenge it draws.
async fn probe_challenge(server_url: &str, policy: DiscoveryPolicy) -> Result<String, String> {
    use mcpg_mcp_wire::v_2026_07_28::wire::{
        METHOD_HEADER, PROTOCOL_VERSION_HEADER, SUPPORTED_PROTOCOL_VERSION,
    };
    let client = guarded_client(server_url, policy, REQUEST_TIMEOUT).await?;
    let resp = client
        .post(server_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(
            reqwest::header::ACCEPT,
            "application/json, text/event-stream",
        )
        .header(PROTOCOL_VERSION_HEADER, SUPPORTED_PROTOCOL_VERSION)
        .header(METHOD_HEADER, "server/discover")
        .body(
            serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {}
            })
            .to_string(),
        )
        .send()
        .await
        .map_err(|e| {
            format!(
                "request to {} failed: {}",
                shown_url(server_url),
                e.without_url()
            )
        })?;
    if resp.status() != reqwest::StatusCode::UNAUTHORIZED {
        return Err(format!(
            "{} answered HTTP {} without a credential, not 401",
            shown_url(server_url),
            resp.status()
        ));
    }
    resp.headers()
        .get_all(reqwest::header::WWW_AUTHENTICATE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(BearerChallenge::parse)
        .find_map(|challenge| challenge.resource_metadata)
        .ok_or_else(|| "the 401 challenge names no resource_metadata".to_owned())
}

/// The RFC 8414 / OpenID Connect Discovery URLs of `issuer`, in the order
/// the MCP authorization spec gives: OAuth with path insertion, OpenID
/// Connect with path insertion, then, for an issuer with a path, OpenID
/// Connect with the path appended.
fn authorization_server_metadata_urls(issuer: &str) -> Result<Vec<String>, String> {
    let mut urls = vec![
        well_known_url(issuer, "oauth-authorization-server")?,
        well_known_url(issuer, "openid-configuration")?,
    ];
    let has_path = !url::Url::parse(issuer)
        .map_err(|e| format!("invalid issuer url: {e}"))?
        .path()
        .trim_end_matches('/')
        .is_empty();
    if has_path {
        urls.push(format!(
            "{}/.well-known/openid-configuration",
            issuer.trim_end_matches('/')
        ));
    }
    Ok(urls)
}

/// The metadata of authorization server `issuer`, from the first discovery
/// URL that serves a document whose `issuer` is identical to `issuer`
/// (RFC 8414 §3.3, OpenID Connect Discovery §4.3). A document naming
/// another issuer is not used.
async fn authorization_server_metadata(
    issuer: &str,
    policy: DiscoveryPolicy,
    steps: &mut Vec<DiscoveryStep>,
) -> Result<AuthorizationServerMetadata, String> {
    // A document naming another issuer explains a failed walk better than
    // the URLs after it that serve nothing.
    let mut mismatch = None;
    let mut last_error = String::new();
    for url in authorization_server_metadata_urls(issuer)? {
        let outcome = match fetch_json::<AuthorizationServerMetadata>(&url, policy).await {
            Ok(asm) if asm.issuer == issuer => Ok(asm),
            Ok(asm) => {
                let error = format!(
                    "authorization-server metadata issuer {:?} does not match {:?}",
                    asm.issuer, issuer
                );
                mismatch.get_or_insert_with(|| error.clone());
                Err(error)
            }
            Err(e) => Err(e),
        };
        match record(steps, "authorization-server-metadata", &url, outcome) {
            Ok(asm) => return Ok(asm),
            Err(e) => last_error = e,
        }
    }
    Err(mismatch.unwrap_or(last_error))
}

async fn walk(
    server_url: &str,
    resource_metadata: Option<&str>,
    policy: DiscoveryPolicy,
    steps: &mut Vec<DiscoveryStep>,
) -> Result<DiscoveredOauth, String> {
    let rm = protected_resource_metadata(server_url, resource_metadata, policy, steps).await?;
    let authz_server = rm
        .authorization_servers
        .first()
        .ok_or_else(|| "protected-resource metadata lists no authorization_servers".to_owned())?;
    if rm.authorization_servers.len() > 1 {
        tracing::debug!(
            server = %shown_url(server_url),
            count = rm.authorization_servers.len(),
            "multiple authorization servers advertised; using the first"
        );
    }

    let asm = authorization_server_metadata(authz_server, policy, steps).await?;
    let token_endpoint = asm
        .token_endpoint
        .filter(|t| !t.is_empty())
        .ok_or_else(|| "authorization-server metadata has no token_endpoint".to_owned())?;
    if !token_endpoint.starts_with("https://")
        && !(policy.allow_insecure_http && token_endpoint.starts_with("http://"))
    {
        return Err(format!("token_endpoint {token_endpoint:?} must be https"));
    }
    Ok(DiscoveredOauth {
        resource: rm.resource,
        token_endpoint,
        issuer: asm.issuer,
        authorization_endpoint: asm.authorization_endpoint.filter(|s| !s.is_empty()),
        registration_endpoint: asm.registration_endpoint.filter(|s| !s.is_empty()),
        scopes_supported: asm.scopes_supported,
        code_challenge_methods_supported: asm.code_challenge_methods_supported,
        client_id_metadata_document_supported: asm.client_id_metadata_document_supported,
        grant_types_supported: asm.grant_types_supported,
        authorization_grant_profiles_supported: asm.authorization_grant_profiles_supported,
        token_endpoint_auth_methods_supported: asm.token_endpoint_auth_methods_supported,
        dpop_signing_alg_values_supported: asm.dpop_signing_alg_values_supported,
        authorization_details_types_supported: asm.authorization_details_types_supported,
        authorization_response_iss_parameter_supported: asm
            .authorization_response_iss_parameter_supported,
        resource_dpop_signing_alg_values_supported: rm.dpop_signing_alg_values_supported,
        resource_dpop_bound_access_tokens_required: rm.dpop_bound_access_tokens_required,
        resource_authorization_details_types_supported: rm.authorization_details_types_supported,
    })
}

/// Record one fetch as a step and pass its outcome through.
fn record<T>(
    steps: &mut Vec<DiscoveryStep>,
    step: &'static str,
    url: &str,
    outcome: Result<T, String>,
) -> Result<T, String> {
    steps.push(DiscoveryStep {
        step,
        url: url.to_owned(),
        ok: outcome.is_ok(),
        detail: outcome.as_ref().err().cloned(),
    });
    outcome
}

/// Build the path-aware well-known URL (RFC 8414 §3 / RFC 9728 §3.1):
/// the well-known segment is inserted between the authority and the
/// identifier's path, so `https://h/mcp` → `https://h/.well-known/<seg>/mcp`.
fn well_known_url(identifier: &str, segment: &str) -> Result<String, String> {
    let url = url::Url::parse(identifier).map_err(|e| format!("invalid url: {e}"))?;
    let origin = origin_of(identifier)?;
    let path = url.path().trim_end_matches('/');
    Ok(if path.is_empty() {
        format!("{origin}/.well-known/{segment}")
    } else {
        format!("{origin}/.well-known/{segment}{path}")
    })
}

/// `scheme://host[:port]` of `identifier`, with no trailing slash.
fn origin_of(identifier: &str) -> Result<String, String> {
    let url = url::Url::parse(identifier).map_err(|e| format!("invalid url: {e}"))?;
    let origin = format!(
        "{}://{}",
        url.scheme(),
        url.host_str()
            .ok_or_else(|| "the url has no host".to_owned())?
    );
    Ok(match url.port() {
        Some(p) => format!("{origin}:{p}"),
        None => origin,
    })
}

/// A client that may only reach the address this URL resolved to, right now.
///
/// Scheme check, one DNS resolution through the private-address gate, then the
/// result pinned for the life of the client. Every outbound probe in the
/// inspector and the gateway's discovery walk goes through here, because the
/// alternative is one call site that builds a plain `reqwest::Client` and
/// quietly becomes the way out of the pod.
pub async fn guarded_client(
    url_str: &str,
    policy: DiscoveryPolicy,
    timeout: std::time::Duration,
) -> Result<reqwest::Client, String> {
    let url = url::Url::parse(url_str).map_err(|e| format!("invalid url: {e}"))?;
    match url.scheme() {
        "https" => {}
        "http" if policy.allow_insecure_http => {}
        other => {
            return Err(format!(
                "scheme {other:?} not permitted for {}",
                shown_url(url_str)
            ));
        }
    }
    let host = url
        .host_str()
        .ok_or_else(|| "the url has no host".to_owned())?
        .to_owned();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| "the url has no known port".to_owned())?;
    let addrs = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|e| format!("DNS resolution failed for {}: {e}", shown_host(&url)))?;
    let mut chosen = None;
    for addr in addrs {
        if policy.allow_private || !safe_dns::is_private_address(&addr.ip()) {
            chosen = Some(addr);
            break;
        }
    }
    let resolved = chosen.ok_or_else(|| {
        format!(
            "host '{}' resolved only to private/loopback addresses (not permitted)",
            shown_host(&url)
        )
    })?;
    reqwest::Client::builder()
        .timeout(timeout)
        .resolve(&host, resolved)
        // The address pin above only binds THIS host. A redirect sends the
        // request to a different one, which reqwest resolves normally —
        // so following redirects steps straight around the pin and the
        // private-address check that produced it.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("client build failed: {e}"))
}

/// Guarded GET: scheme check, single DNS resolution with the private-
/// address gate, pinned connect, response-size cap.
async fn fetch_json<T: serde::de::DeserializeOwned>(
    url_str: &str,
    policy: DiscoveryPolicy,
) -> Result<T, String> {
    let client = guarded_client(url_str, policy, REQUEST_TIMEOUT).await?;
    let resp = client
        .get(url_str)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|e| {
            format!(
                "request to {} failed: {}",
                shown_url(url_str),
                e.without_url()
            )
        })?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("{} returned HTTP {status}", shown_url(url_str)));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("body read failed: {}", e.without_url()))?;
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err(format!("response exceeded {MAX_RESPONSE_BYTES} bytes"));
    }
    serde_json::from_slice(&bytes).map_err(|e| format!("invalid metadata document: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Json;
    use axum::routing::get;

    #[test]
    fn well_known_urls_are_path_aware() {
        assert_eq!(
            well_known_url("https://h.example/mcp", "oauth-protected-resource").unwrap(),
            "https://h.example/.well-known/oauth-protected-resource/mcp"
        );
        assert_eq!(
            well_known_url("https://h.example", "oauth-authorization-server").unwrap(),
            "https://h.example/.well-known/oauth-authorization-server"
        );
        assert_eq!(
            well_known_url("https://h.example:8443/", "oauth-authorization-server").unwrap(),
            "https://h.example:8443/.well-known/oauth-authorization-server"
        );
    }

    const LOOPBACK: DiscoveryPolicy = DiscoveryPolicy {
        allow_private: true,
        allow_insecure_http: true,
    };

    /// Serve a protected resource at `{base}/mcp` whose metadata names
    /// `{base}` as its AS, and the AS metadata `asm(base)`, from one
    /// loopback listener. Returns `base`.
    async fn serve_chain(asm: fn(&str) -> serde_json::Value) -> String {
        serve_chain_with(|_| serde_json::json!({}), asm).await
    }

    /// [`serve_chain`] with `prm_extra(base)` members added to the
    /// protected resource metadata.
    async fn serve_chain_with(
        prm_extra: fn(&str) -> serde_json::Value,
        asm: fn(&str) -> serde_json::Value,
    ) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let mut prm = serde_json::json!({
            "resource": format!("{base}/mcp"),
            "authorization_servers": [base],
        });
        if let serde_json::Value::Object(extra) = prm_extra(&base) {
            for (name, value) in extra {
                prm[name.as_str()] = value;
            }
        }
        let asm = asm(&base);
        let app = axum::Router::new()
            .route(
                "/.well-known/oauth-protected-resource/mcp",
                get(move || {
                    let doc = prm.clone();
                    async move { Json(doc) }
                }),
            )
            .route(
                "/.well-known/oauth-authorization-server",
                get(move || {
                    let doc = asm.clone();
                    async move { Json(doc) }
                }),
            );
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        base
    }

    fn discovered(grant_types: &[&str], profiles: &[&str]) -> DiscoveredOauth {
        DiscoveredOauth {
            resource: "https://crm.example/mcp".to_owned(),
            token_endpoint: "https://as.example/token".to_owned(),
            issuer: "https://as.example".to_owned(),
            grant_types_supported: grant_types.iter().map(|s| (*s).to_owned()).collect(),
            authorization_grant_profiles_supported: profiles
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            ..Default::default()
        }
    }

    /// Walk the full 9728 → 8414 chain. A direct grant addresses the
    /// token to the resource.
    #[tokio::test]
    async fn discovers_resource_and_token_endpoint() {
        let base = serve_chain(|base| {
            serde_json::json!({
                "issuer": base,
                "token_endpoint": format!("{base}/oauth2/token"),
            })
        })
        .await;
        let server_url = format!("{base}/mcp");
        let d = discover_oauth(&server_url, LOOPBACK)
            .await
            .expect("discovers");
        assert_eq!(d.resource, server_url);
        assert_eq!(d.issuer, base);
        assert_eq!(d.token_endpoint, format!("{base}/oauth2/token"));
        assert!(d.grant_types_supported.is_empty());
        assert!(d.authorization_grant_profiles_supported.is_empty());
        assert_eq!(d.id_jag_support(), IdJagSupport::Unsupported);
        let cfg = d.into_call_config(CredentialFlow::Direct);
        assert_eq!(cfg["audience"], serde_json::json!(server_url));
        assert_eq!(cfg["resource"], serde_json::json!(server_url));
        assert_eq!(cfg["issuer"], serde_json::json!(base));
        assert_eq!(
            cfg["redeem_token_url"],
            serde_json::json!(format!("{base}/oauth2/token"))
        );
    }

    /// ID-JAG §4.3: hop 1's audience is the AS issuer, not the resource.
    /// With the resource on a path below the issuer (an mcpg upstream),
    /// the two differ and an AS that checks `aud == issuer` refuses the
    /// resource.
    #[tokio::test]
    async fn id_jag_call_config_addresses_the_authorization_server() {
        let base = serve_chain(|base| {
            serde_json::json!({
                "issuer": base,
                "token_endpoint": format!("{base}/oauth/token"),
                "grant_types_supported": [GRANT_TYPE_JWT_BEARER],
                "authorization_grant_profiles_supported": [GRANT_PROFILE_ID_JAG],
            })
        })
        .await;
        let server_url = format!("{base}/mcp");
        let d = discover_oauth(&server_url, LOOPBACK)
            .await
            .expect("discovers");
        assert_eq!(d.grant_types_supported, vec![GRANT_TYPE_JWT_BEARER]);
        assert_eq!(
            d.authorization_grant_profiles_supported,
            vec![GRANT_PROFILE_ID_JAG]
        );
        assert_eq!(d.id_jag_support(), IdJagSupport::Advertised);
        let cfg = d.into_call_config(CredentialFlow::IdJag);
        assert_eq!(cfg["audience"], serde_json::json!(base));
        assert_eq!(cfg["issuer"], serde_json::json!(base));
        assert_eq!(cfg["resource"], serde_json::json!(server_url));
        assert_eq!(
            cfg["redeem_token_url"],
            serde_json::json!(format!("{base}/oauth/token"))
        );
    }

    /// The audience is the issuer the AS states, not the protected
    /// resource's spelling of it: the AS compares `aud` byte for byte
    /// against its own issuer.
    #[tokio::test]
    async fn id_jag_audience_is_the_issuer_as_the_as_states_it() {
        let base = serve_chain_with(
            |base| serde_json::json!({ "authorization_servers": [format!("{base}/")] }),
            |base| {
                serde_json::json!({
                    "issuer": format!("{base}/"),
                    "token_endpoint": format!("{base}/oauth/token"),
                    "authorization_grant_profiles_supported": [GRANT_PROFILE_ID_JAG],
                })
            },
        )
        .await;
        let d = discover_oauth(&format!("{base}/mcp"), LOOPBACK)
            .await
            .expect("discovers");
        let cfg = d.into_call_config(CredentialFlow::IdJag);
        assert_eq!(cfg["audience"], serde_json::json!(format!("{base}/")));
    }

    /// Sender constraint (RFC 9449), rich authorization requests (RFC 9396),
    /// client authentication methods and the RFC 9207 `iss` promise are read
    /// from both documents; the resource's values are kept apart from the
    /// authorization server's.
    #[tokio::test]
    async fn discovers_dpop_rar_and_client_auth_metadata() {
        let base = serve_chain_with(
            |_| {
                serde_json::json!({
                    "dpop_signing_alg_values_supported": ["ES256"],
                    "dpop_bound_access_tokens_required": true,
                    "authorization_details_types_supported": ["crm_record"],
                })
            },
            |base| {
                serde_json::json!({
                    "issuer": base,
                    "token_endpoint": format!("{base}/oauth/token"),
                    "token_endpoint_auth_methods_supported": ["private_key_jwt", "none"],
                    "dpop_signing_alg_values_supported": ["ES256", "EdDSA"],
                    "authorization_details_types_supported": ["crm_record", "payment"],
                    "authorization_response_iss_parameter_supported": true,
                })
            },
        )
        .await;
        let d = discover_oauth(&format!("{base}/mcp"), LOOPBACK)
            .await
            .expect("discovers");
        assert_eq!(
            d.token_endpoint_auth_methods_supported,
            vec!["private_key_jwt", "none"]
        );
        assert_eq!(d.dpop_signing_alg_values_supported, vec!["ES256", "EdDSA"]);
        assert_eq!(
            d.authorization_details_types_supported,
            vec!["crm_record", "payment"]
        );
        assert!(d.authorization_response_iss_parameter_supported);
        assert_eq!(d.resource_dpop_signing_alg_values_supported, vec!["ES256"]);
        assert!(d.resource_dpop_bound_access_tokens_required);
        assert_eq!(
            d.resource_authorization_details_types_supported,
            vec!["crm_record"]
        );
    }

    /// Absent members read as absent, not as refusals.
    #[tokio::test]
    async fn missing_dpop_and_rar_metadata_reads_as_empty() {
        let base = serve_chain(|base| {
            serde_json::json!({
                "issuer": base,
                "token_endpoint": format!("{base}/oauth/token"),
            })
        })
        .await;
        let d = discover_oauth(&format!("{base}/mcp"), LOOPBACK)
            .await
            .expect("discovers");
        assert!(d.token_endpoint_auth_methods_supported.is_empty());
        assert!(d.dpop_signing_alg_values_supported.is_empty());
        assert!(d.authorization_details_types_supported.is_empty());
        assert!(!d.authorization_response_iss_parameter_supported);
        assert!(!d.resource_dpop_bound_access_tokens_required);
    }

    #[test]
    fn id_jag_support_reads_the_profile_and_the_grant_list() {
        let other = "urn:ietf:params:oauth:grant-profile:other";
        // The profile alone: grant types omitted are not held against it.
        assert_eq!(
            discovered(&[], &[GRANT_PROFILE_ID_JAG]).id_jag_support(),
            IdJagSupport::Advertised
        );
        assert_eq!(
            discovered(
                &["authorization_code", GRANT_TYPE_JWT_BEARER],
                &[other, GRANT_PROFILE_ID_JAG]
            )
            .id_jag_support(),
            IdJagSupport::Advertised
        );
        // The grant without the profile, which the profile only recommends.
        assert_eq!(
            discovered(&[GRANT_TYPE_JWT_BEARER], &[]).id_jag_support(),
            IdJagSupport::JwtBearerOnly
        );
        assert_eq!(
            discovered(&["authorization_code", GRANT_TYPE_JWT_BEARER], &[other]).id_jag_support(),
            IdJagSupport::JwtBearerOnly
        );
        // Profile, but a grant list that leaves out jwt-bearer: hop 2
        // would be refused, so the metadata does not count as support.
        assert_eq!(
            discovered(&["client_credentials"], &[GRANT_PROFILE_ID_JAG]).id_jag_support(),
            IdJagSupport::Unsupported
        );
        assert_eq!(
            discovered(&["authorization_code"], &[other]).id_jag_support(),
            IdJagSupport::Unsupported
        );
        assert_eq!(
            discovered(&[], &[]).id_jag_support(),
            IdJagSupport::Unsupported
        );
    }

    /// A metadata document claiming a different resource is refused.
    #[tokio::test]
    async fn mismatched_resource_is_refused() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let rm = || async {
            Json(serde_json::json!({
                "resource": "https://evil.example/mcp",
                "authorization_servers": ["https://evil.example"],
            }))
        };
        let app = axum::Router::new().route("/.well-known/oauth-protected-resource/mcp", get(rm));
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let policy = DiscoveryPolicy {
            allow_private: true,
            allow_insecure_http: true,
        };
        let err = discover_oauth(&format!("{base}/mcp"), policy)
            .await
            .unwrap_err();
        assert!(err.contains("does not match"), "got: {err}");
    }

    /// Private addresses are refused without the opt-in.
    #[tokio::test]
    async fn private_address_refused_without_opt_in() {
        let policy = DiscoveryPolicy {
            allow_private: false,
            allow_insecure_http: true,
        };
        let err = discover_oauth("http://127.0.0.1:9/mcp", policy)
            .await
            .unwrap_err();
        assert!(err.contains("private"), "got: {err}");
    }

    /// A metadata document, built from the base URL it is served under.
    type Document = fn(&str) -> serde_json::Value;

    /// Serve `routes` (GET documents by path) and, when `challenge` names a
    /// path, a `POST /mcp` that answers 401 with a challenge pointing at
    /// it. Each document is built from the listener's base URL. Returns
    /// the base URL.
    async fn serve_documents(
        routes: Vec<(&'static str, Document)>,
        challenge: Option<&'static str>,
    ) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let mut app = axum::Router::new();
        for (path, doc) in routes {
            let doc = doc(&base);
            app = app.route(
                path,
                get(move || {
                    let doc = doc.clone();
                    async move { Json(doc) }
                }),
            );
        }
        if let Some(path) = challenge {
            let header = format!("Bearer resource_metadata=\"{base}{path}\", scope=\"read\"");
            app = app.route(
                "/mcp",
                axum::routing::post(move || {
                    let header = header.clone();
                    async move {
                        (
                            axum::http::StatusCode::UNAUTHORIZED,
                            [(axum::http::header::WWW_AUTHENTICATE, header)],
                        )
                    }
                }),
            );
        }
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        base
    }

    fn prm_for_mcp(base: &str) -> serde_json::Value {
        serde_json::json!({ "resource": format!("{base}/mcp"), "authorization_servers": [base] })
    }

    fn asm_at_root(base: &str) -> serde_json::Value {
        serde_json::json!({ "issuer": base, "token_endpoint": format!("{base}/token") })
    }

    /// Without a path-aware document the root one is read.
    #[tokio::test]
    async fn the_root_protected_resource_metadata_is_the_fallback() {
        let base = serve_documents(
            vec![
                ("/.well-known/oauth-protected-resource", prm_for_mcp),
                ("/.well-known/oauth-authorization-server", asm_at_root),
            ],
            None,
        )
        .await;
        let (steps, outcome) = discover_oauth_traced(&format!("{base}/mcp"), LOOPBACK).await;
        let d = outcome.expect("discovers");
        assert_eq!(d.token_endpoint, format!("{base}/token"));
        let urls: Vec<&str> = steps.iter().map(|s| s.url.as_str()).collect();
        assert_eq!(
            urls[..2],
            [
                format!("{base}/.well-known/oauth-protected-resource/mcp").as_str(),
                format!("{base}/.well-known/oauth-protected-resource").as_str(),
            ]
        );
    }

    /// With no well-known document, one unauthenticated request finds the
    /// `resource_metadata` of the 401 challenge.
    #[tokio::test]
    async fn the_401_challenge_names_the_metadata_when_no_well_known_does() {
        let base = serve_documents(
            vec![
                ("/meta/prm", prm_for_mcp),
                ("/.well-known/oauth-authorization-server", asm_at_root),
            ],
            Some("/meta/prm"),
        )
        .await;
        let (steps, outcome) = discover_oauth_traced(&format!("{base}/mcp"), LOOPBACK).await;
        let d = outcome.expect("discovers");
        assert_eq!(d.resource, format!("{base}/mcp"));
        assert!(
            steps
                .iter()
                .any(|s| s.step == "resource-metadata-challenge" && s.ok),
            "{steps:?}"
        );
    }

    /// A challenge the caller already holds is read first.
    #[tokio::test]
    async fn a_known_challenge_document_is_read_in_place_of_the_well_known_ones() {
        let base = serve_documents(
            vec![
                ("/meta/prm", prm_for_mcp),
                ("/.well-known/oauth-authorization-server", asm_at_root),
            ],
            None,
        )
        .await;
        let (steps, outcome) = discover_oauth_traced_with(
            &format!("{base}/mcp"),
            Some(&format!("{base}/meta/prm")),
            LOOPBACK,
        )
        .await;
        outcome.expect("discovers");
        assert_eq!(steps[0].url, format!("{base}/meta/prm"));
    }

    /// An issuer with a path: OAuth path insertion, then OpenID Connect
    /// path insertion, then OpenID Connect path appending.
    #[tokio::test]
    async fn authorization_server_metadata_falls_back_to_openid_configuration() {
        fn prm(base: &str) -> serde_json::Value {
            serde_json::json!({
                "resource": format!("{base}/mcp"),
                "authorization_servers": [format!("{base}/tenant1")],
            })
        }
        fn oidc(base: &str) -> serde_json::Value {
            serde_json::json!({
                "issuer": format!("{base}/tenant1"),
                "token_endpoint": format!("{base}/tenant1/token"),
            })
        }
        let base = serve_documents(
            vec![
                ("/.well-known/oauth-protected-resource/mcp", prm),
                ("/tenant1/.well-known/openid-configuration", oidc),
            ],
            None,
        )
        .await;
        let (steps, outcome) = discover_oauth_traced(&format!("{base}/mcp"), LOOPBACK).await;
        let d = outcome.expect("discovers");
        assert_eq!(d.issuer, format!("{base}/tenant1"));
        let tried: Vec<&str> = steps
            .iter()
            .filter(|s| s.step == "authorization-server-metadata")
            .map(|s| s.url.as_str())
            .collect();
        assert_eq!(
            tried,
            [
                format!("{base}/.well-known/oauth-authorization-server/tenant1").as_str(),
                format!("{base}/.well-known/openid-configuration/tenant1").as_str(),
                format!("{base}/tenant1/.well-known/openid-configuration").as_str(),
            ]
        );
    }

    /// `resource` and `issuer` must be identical to what the URL was
    /// derived from; a trailing slash is a different identifier.
    #[tokio::test]
    async fn resource_and_issuer_are_compared_exactly() {
        fn prm_slash(base: &str) -> serde_json::Value {
            serde_json::json!({ "resource": format!("{base}/mcp/"), "authorization_servers": [base] })
        }
        let base = serve_documents(
            vec![
                ("/.well-known/oauth-protected-resource/mcp", prm_slash),
                ("/.well-known/oauth-authorization-server", asm_at_root),
            ],
            None,
        )
        .await;
        let err = discover_oauth(&format!("{base}/mcp"), LOOPBACK)
            .await
            .unwrap_err();
        assert!(err.contains("does not match"), "{err}");

        fn asm_slash(base: &str) -> serde_json::Value {
            serde_json::json!({ "issuer": format!("{base}/"), "token_endpoint": format!("{base}/token") })
        }
        let base = serve_documents(
            vec![
                ("/.well-known/oauth-protected-resource/mcp", prm_for_mcp),
                ("/.well-known/oauth-authorization-server", asm_slash),
            ],
            None,
        )
        .await;
        let err = discover_oauth(&format!("{base}/mcp"), LOOPBACK)
            .await
            .unwrap_err();
        assert!(err.contains("does not match"), "{err}");
    }

    /// http scheme is refused under the production policy.
    #[tokio::test]
    async fn insecure_http_refused_by_default() {
        let policy = DiscoveryPolicy {
            allow_private: true,
            allow_insecure_http: false,
        };
        let err = discover_oauth("http://127.0.0.1:9/mcp", policy)
            .await
            .unwrap_err();
        assert!(err.contains("scheme"), "got: {err}");
    }
}
