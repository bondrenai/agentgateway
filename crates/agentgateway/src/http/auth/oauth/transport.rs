use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ::http::StatusCode;
use ::http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use anyhow::anyhow;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use tracing::{debug, warn};
use url::form_urlencoded;

use super::{
	ChainedExchange, ExchangeRequest, OAuthClientAuth, OAuthClientAuthMethod, OAuthGrantType,
	OAuthTokenExchangeAuth, OAuthTokenType, TokenRequestEncoding, sign_client_assertion,
};
use crate::http::auth::BackendAuthError;
use crate::http::filters::BackendRequestTimeout;
use crate::http::oauth::{
	CLIENT_ASSERTION_TYPE_JWT_BEARER, GRANT_TYPE_JWT_BEARER, GRANT_TYPE_TOKEN_EXCHANGE,
	encode_client_secret_basic, format_token_endpoint_error_body,
};
use crate::http::{self, Body};
use crate::json;
use crate::proxy::httpproxy::PolicyClient;
use crate::proxy::{ProxyError, dtrace};
use crate::telemetry::metrics::{OutboundCallKind, OutboundCallSubtype};
use crate::types::agent::{BackendTrafficPolicy, SimpleBackendReference};

/// Default token-endpoint timeout, overridable by backend request-timeout policy
const DEFAULT_TOKEN_ENDPOINT_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) struct TokenEndpointResponse {
	pub(super) access_token: SecretString,
	pub(super) expires_in: Option<u64>,
}

/// Classifies token failures by the party responsible for correcting them.
#[derive(Debug, thiserror::Error)]
pub(in crate::http::auth) enum FetchError {
	#[error("{source}")]
	Client {
		status: ::http::StatusCode,
		#[source]
		source: anyhow::Error,
	},
	#[error(transparent)]
	Backend(#[from] BackendAuthError),
}

impl FetchError {
	pub(in crate::http::auth) fn into_proxy_error(self) -> ProxyError {
		match self {
			FetchError::Client { status, source } => {
				// The authorization server rejected the request/subject token; surface
				// as a client error (4xx), not a gateway fault
				debug!(%status, error = %source, "oauth token exchange rejected by authorization server");
				ProxyError::InvalidRequest
			},
			FetchError::Backend(error) => ProxyError::BackendAuthenticationFailed(error),
		}
	}

	pub(super) fn chained_exchange(self) -> Self {
		match self {
			FetchError::Client { status, source } => {
				debug!(%status, error = %source, "chained oauth token exchange rejected by authorization server");
				BackendAuthError::credential_provider(anyhow!(
					"chained token exchange returned status {status}"
				))
				.into()
			},
			err => err,
		}
	}
}

/// Upper bound for a plausible `expires_at` in epoch seconds; larger values are
/// milliseconds or garbage.
const MAX_EPOCH_SECONDS: u64 = 100_000_000_000;

#[derive(Debug, Deserialize)]
struct TokenResponse {
	access_token: SecretString,
	// Optional for RFC 7523 jwt-bearer responses
	#[serde(default)]
	issued_token_type: Option<String>,
	#[serde(default)]
	token_type: Option<String>,
	#[serde(default)]
	expires_in: Option<u64>,
	/// Absolute expiry some providers return beside `expires_in`. Kept untyped so
	/// an unexpected shape cannot fail exchanges that never read it.
	#[serde(default)]
	expires_at: Option<serde_json::Value>,
}

impl TokenResponse {
	fn into_token(
		self,
		expected_issued_token_type: Option<OAuthTokenType>,
		honor_expires_at: bool,
	) -> Result<TokenEndpointResponse, FetchError> {
		if expected_issued_token_type == Some(OAuthTokenType::IdJag) {
			let issued = self.issued_token_type.as_deref().ok_or_else(|| {
				BackendAuthError::credential_provider(anyhow!(
					"token exchange response missing issued_token_type"
				))
			})?;
			let issued = OAuthTokenType::from_urn(issued).ok_or_else(|| {
				BackendAuthError::credential_provider(anyhow!(
					"token exchange returned an unusable issued_token_type"
				))
			})?;
			if issued != OAuthTokenType::IdJag {
				return Err(
					BackendAuthError::credential_provider(anyhow!(
						"token exchange returned an issued_token_type other than the expected {}",
						OAuthTokenType::IdJag.as_str()
					))
					.into(),
				);
			}
			if let Some(token_type) = self.token_type.as_deref()
				&& !token_type.eq_ignore_ascii_case("N_A")
			{
				return Err(
					BackendAuthError::credential_provider(anyhow!(
						"token exchange returned an unsupported token_type for id-jag",
					))
					.into(),
				);
			}
		} else {
			// Only bearer-style tokens are forwarded
			let Some(token_type) = self.token_type.as_deref() else {
				return Err(
					BackendAuthError::credential_provider(anyhow!(
						"token exchange response missing token_type"
					))
					.into(),
				);
			};
			if !token_type.eq_ignore_ascii_case("Bearer") {
				return Err(
					BackendAuthError::credential_provider(anyhow!(
						"token exchange returned an unsupported token_type",
					))
					.into(),
				);
			}

			if let (Some(expected), Some(issued)) = (expected_issued_token_type, &self.issued_token_type)
			{
				let issued = OAuthTokenType::from_urn(issued).ok_or_else(|| {
					BackendAuthError::credential_provider(anyhow!(
						"token exchange returned an unusable issued_token_type"
					))
				})?;
				// Requested token types must match the response
				if issued != expected {
					return Err(
						BackendAuthError::credential_provider(anyhow!(
							"token exchange returned an issued_token_type other than the expected {}",
							expected.as_str()
						))
						.into(),
					);
				}
			}
		}

		if self.access_token.expose_secret().is_empty() {
			return Err(
				BackendAuthError::credential_provider(anyhow!(
					"token exchange response contained an empty access_token"
				))
				.into(),
			);
		}

		let mut expires_in = self.expires_in;
		if honor_expires_at && let Some(expires_at) = self.expires_at {
			// Seconds since the epoch only. Anything else (a string, a float, a
			// millisecond value) is not a usable expiry and fails closed.
			let expires_at = expires_at
				.as_u64()
				.filter(|at| *at < MAX_EPOCH_SECONDS)
				.ok_or_else(|| {
					BackendAuthError::credential_provider(anyhow!(
						"token exchange returned an unusable expires_at"
					))
				})?;
			let now = SystemTime::now()
				.duration_since(UNIX_EPOCH)
				.map_err(BackendAuthError::credential_provider)?
				.as_secs();
			let remaining = expires_at
				.checked_sub(now)
				.filter(|remaining| *remaining > 0)
				.ok_or_else(|| {
					BackendAuthError::credential_provider(anyhow!("token exchange returned an expired token"))
				})?;
			expires_in = Some(expires_in.map_or(remaining, |ttl| ttl.min(remaining)));
		}
		Ok(TokenEndpointResponse {
			access_token: self.access_token,
			expires_in,
		})
	}
}

pub(super) struct TokenRequestSpec<'a> {
	target: &'a SimpleBackendReference,
	policies: &'a [BackendTrafficPolicy],
	path: &'a str,
	grant_type: OAuthGrantType,
	encoding: TokenRequestEncoding,
	require_expiry: bool,
	client_auth: Option<&'a OAuthClientAuth>,
	audiences: &'a [String],
	scopes: &'a [String],
	resources: &'a [String],
	requested_token_type: Option<OAuthTokenType>,
	expected_issued_token_type: Option<OAuthTokenType>,
}

impl<'a> From<&'a OAuthTokenExchangeAuth> for TokenRequestSpec<'a> {
	fn from(auth: &'a OAuthTokenExchangeAuth) -> Self {
		Self {
			target: auth.target.target.as_ref(),
			policies: &auth.target.policies,
			path: &auth.path,
			grant_type: auth.grant_type,
			encoding: auth.request_encoding,
			require_expiry: auth.is_deployment_identity(),
			client_auth: auth.client_auth.as_ref(),
			audiences: &auth.audiences,
			scopes: &auth.scopes,
			resources: &auth.resources,
			requested_token_type: auth.requested_token_type_param(),
			expected_issued_token_type: auth.expected_issued_token_type(),
		}
	}
}

impl<'a> From<&'a ChainedExchange> for TokenRequestSpec<'a> {
	fn from(auth: &'a ChainedExchange) -> Self {
		Self {
			target: auth.target.target.as_ref(),
			policies: &auth.target.policies,
			path: &auth.path,
			grant_type: OAuthGrantType::JwtBearer,
			encoding: TokenRequestEncoding::Form,
			require_expiry: false,
			client_auth: auth.client_auth.as_ref(),
			audiences: &auth.audiences,
			scopes: &auth.scopes,
			resources: &auth.resources,
			requested_token_type: None,
			expected_issued_token_type: None,
		}
	}
}

pub(super) async fn request_token(
	client: &PolicyClient,
	spec: &TokenRequestSpec<'_>,
	req: &ExchangeRequest,
) -> Result<TokenEndpointResponse, FetchError> {
	let mut req = build_token_request(spec, req)?;
	// Default timeout, overridable by backend request-timeout policy
	req
		.extensions_mut()
		.insert(BackendRequestTimeout(DEFAULT_TOKEN_ENDPOINT_TIMEOUT));

	let started = Instant::now();
	// The exchange's bodies hold the subject token and the issued credential, so the call is
	// kept out of any debug trace; the trace records only that it happened and its status.
	let resp = dtrace::untraced(
		client
			.with_outbound(OutboundCallKind::Policy, OutboundCallSubtype::Oidc)
			.call_reference_with_policies(req, spec.target, spec.policies),
	)
	.await;
	dtrace::trace(|trace| {
		let (severity, details) = match &resp {
			Ok(resp) if resp.status().is_success() => (
				dtrace::Severity::Info,
				format!("token endpoint answered {}", resp.status()),
			),
			Ok(resp) => (
				dtrace::Severity::Warn,
				format!("token endpoint answered {}", resp.status()),
			),
			Err(_) => (
				dtrace::Severity::Error,
				"token endpoint call failed".to_string(),
			),
		};
		trace.policy_event(severity, "oauth_token_exchange", details)
	});
	let resp = resp.map_err(classify_token_endpoint_call_error)?;

	let status = resp.status();
	let limit = http::response_buffer_limit(&resp);
	if !status.is_success() {
		let body = http::read_body_with_limit(resp.into_body(), limit)
			.await
			.unwrap_or_default();
		// WIF error responses can echo identity assertions. Never place JSON
		// exchange bodies in logs or errors, even on provider rejection.
		let body = if spec.require_expiry || spec.encoding == TokenRequestEncoding::Json {
			"[redacted]".to_string()
		} else {
			format_token_endpoint_error_body(&body, 256)
		};
		return Err(classify_token_endpoint_error(
			status,
			body,
			spec.require_expiry,
		));
	}

	let mut token = json::from_body_with_limit::<TokenResponse>(resp.into_body(), limit)
		.await
		.map_err(|e| {
			// A decode error quotes the value it could not decode.
			if spec.require_expiry || spec.encoding == TokenRequestEncoding::Json {
				BackendAuthError::credential_provider(anyhow!("token exchange response decode failed"))
			} else {
				BackendAuthError::credential_provider(anyhow!("token exchange response decode failed: {e}"))
			}
		})?
		.into_token(spec.expected_issued_token_type.clone(), spec.require_expiry)?;
	if !spec.require_expiry {
		// Exchanges of the caller's own credential keep the standard handling:
		// the cache applies its own default and safety margin.
		return Ok(token);
	}
	// A deployment identity token must carry a usable lifetime. It begins at
	// issuance, not at receipt, so subtract the exchange duration.
	let elapsed = started.elapsed().as_secs().saturating_add(1);
	let remaining = token
		.expires_in
		.map(|ttl| ttl.saturating_sub(elapsed))
		.filter(|ttl| *ttl > 0)
		.ok_or_else(|| {
			BackendAuthError::credential_provider(anyhow!(
				"workload identity exchange returned a token without a usable expiry"
			))
		})?;
	token.expires_in = Some(remaining);
	Ok(token)
}

fn classify_token_endpoint_call_error(error: ProxyError) -> FetchError {
	// The policy client resolves and prepares the configured token-endpoint backend
	// before making the outbound call. Those failures belong to gateway configuration.
	let is_local_configuration_error = matches!(
		&error,
		ProxyError::BackendDoesNotExist
			| ProxyError::ServiceNotFound
			| ProxyError::InvalidBackendType
			| ProxyError::Processing(_)
			| ProxyError::ProcessingString(_)
			| ProxyError::BackendAuthenticationFailed(BackendAuthError::Local(_))
	);
	let detail = format!("token exchange request failed: {error}");
	let source = anyhow::Error::new(error).context(detail);
	if is_local_configuration_error {
		BackendAuthError::local(source).into()
	} else {
		BackendAuthError::credential_provider(source).into()
	}
}

fn classify_token_endpoint_error(
	status: StatusCode,
	body: String,
	deployment_identity: bool,
) -> FetchError {
	let detailed = anyhow!("token exchange returned status {status}: {body}");
	// A deployment identity is presented on the deployment's behalf and its
	// request shape is fixed by configuration, so a rejection means the provider
	// does not trust that identity. Report it as such instead of as a gateway
	// fault or a malformed client request.
	if deployment_identity {
		if matches!(
			status,
			StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
		) {
			debug!(%status, "token endpoint rejected the deployment identity");
			return BackendAuthError::rejected(anyhow!(
				"token exchange rejected the deployment identity with status {status}"
			))
			.into();
		}
		// Nothing in this exchange is the caller's to correct. Any other failure,
		// such as throttling or an unknown path, is the provider's or the
		// configuration's, never an invalid client request.
		warn!(%status, "deployment identity token exchange returned non-success status");
		return BackendAuthError::credential_provider(anyhow!(
			"token exchange returned status {status}"
		))
		.into();
	}
	// 401/403 usually mean gateway client auth or token-endpoint policy failed.
	if status.is_client_error() && !matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
	{
		FetchError::Client {
			status,
			source: detailed,
		}
	} else if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
		debug!(%status, error = %detailed, "oauth token exchange rejected gateway credentials");
		BackendAuthError::local(anyhow!("token exchange returned status {status}")).into()
	} else {
		// Only authorization server failures warrant a warning.
		if status.is_server_error() {
			warn!(%status, error = %detailed, "oauth token exchange returned non-success status");
		} else {
			debug!(%status, error = %detailed, "oauth token exchange returned non-success status");
		}
		BackendAuthError::credential_provider(anyhow!("token exchange returned status {status}")).into()
	}
}

fn build_token_request(
	spec: &TokenRequestSpec<'_>,
	req: &ExchangeRequest,
) -> Result<::http::Request<Body>, FetchError> {
	let form = build_token_request_form(spec, req)?;

	let (content_type, body) = match spec.encoding {
		TokenRequestEncoding::Form => ("application/x-www-form-urlencoded", form.body.clone()),
		TokenRequestEncoding::Json => {
			let mut fields = serde_json::Map::new();
			for (key, value) in form_urlencoded::parse(form.body.as_bytes()) {
				if fields
					.insert(
						key.into_owned(),
						serde_json::Value::String(value.into_owned()),
					)
					.is_some()
				{
					return Err(
						BackendAuthError::local(anyhow!(
							"JSON token requests cannot contain repeated parameters"
						))
						.into(),
					);
				}
			}
			(
				"application/json",
				serde_json::Value::Object(fields).to_string(),
			)
		},
	};
	let builder = ::http::Request::builder()
		.method(::http::Method::POST)
		.uri(if spec.path.is_empty() { "/" } else { spec.path })
		.header(CONTENT_TYPE, content_type)
		.header(ACCEPT, "application/json");

	Ok(
		form
			.basic_auth
			.iter()
			.fold(builder, |builder, basic| {
				builder.header(AUTHORIZATION, format!("Basic {basic}"))
			})
			.body(Body::from(body.into_bytes()))
			.map_err(BackendAuthError::local)?,
	)
}

struct TokenRequestForm {
	body: String,
	basic_auth: Option<String>,
}

fn build_token_request_form(
	spec: &TokenRequestSpec<'_>,
	req: &ExchangeRequest,
) -> Result<TokenRequestForm, FetchError> {
	let mut basic_auth = None;
	let mut ser = form_urlencoded::Serializer::new(String::new());
	let subject_token = req.subject_token.expose_secret();
	match spec.grant_type {
		OAuthGrantType::TokenExchange => {
			// RFC 8693 sends the incoming credential as subject_token
			ser
				.append_pair("grant_type", GRANT_TYPE_TOKEN_EXCHANGE)
				.append_pair("subject_token", subject_token)
				.append_pair("subject_token_type", req.subject_token_type.as_str());
			if let Some((actor_token, actor_token_type)) = &req.actor {
				ser
					.append_pair("actor_token", actor_token.expose_secret())
					.append_pair("actor_token_type", actor_token_type.as_str());
			}
			if let Some(rtt) = &spec.requested_token_type {
				ser.append_pair("requested_token_type", rtt.as_str());
			}
		},
		OAuthGrantType::JwtBearer => {
			// RFC 7523 sends the incoming credential as assertion
			ser
				.append_pair("grant_type", GRANT_TYPE_JWT_BEARER)
				.append_pair("assertion", subject_token);
		},
	}
	for audience in spec.audiences {
		ser.append_pair("audience", audience);
	}
	if !spec.scopes.is_empty() {
		ser.append_pair("scope", &spec.scopes.join(" "));
	}
	for resource in spec.resources {
		ser.append_pair("resource", resource);
	}
	for (key, value) in &req.extra_params {
		ser.append_pair(key, value);
	}
	if let Some(client_auth) = spec.client_auth {
		match &client_auth.method {
			OAuthClientAuthMethod::ClientSecretBasic { client_secret } => {
				// Basic auth stays in the header, not the form body
				basic_auth = Some(encode_client_secret_basic(
					&client_auth.client_id,
					client_secret,
				));
			},
			OAuthClientAuthMethod::ClientSecretPost { client_secret } => {
				ser.append_pair("client_id", &client_auth.client_id);
				if let Some(secret) = client_secret {
					ser.append_pair("client_secret", secret.expose_secret());
				}
			},
			OAuthClientAuthMethod::PrivateKeyJwt(private_key) => {
				let assertion = sign_client_assertion(&client_auth.client_id, private_key)
					.map_err(BackendAuthError::local)?;
				// client_id is OPTIONAL per RFC 7521, but many providers require it
				// alongside the assertion; include it for interop.
				ser.append_pair("client_id", &client_auth.client_id);
				ser.append_pair("client_assertion_type", CLIENT_ASSERTION_TYPE_JWT_BEARER);
				ser.append_pair("client_assertion", &assertion);
			},
		}
	}

	Ok(TokenRequestForm {
		body: ser.finish(),
		basic_auth,
	})
}
