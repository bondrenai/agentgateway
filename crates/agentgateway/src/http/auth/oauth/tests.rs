use std::collections::HashMap;

use base64::Engine;
use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD};
use rstest::rstest;
use secrecy::{ExposeSecret, SecretString};
use serde_json::json;
use url::form_urlencoded;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::client_auth::{CertificateHeader, RawPrivateKeyJwt};
use super::cross_app_access::{
	CrossAppAccessAuthConfig, CrossAppAccessEndpoint, CrossAppAccessSubjectToken,
};
use super::*;
use crate::http::Body;
use crate::http::auth::JwtSigningAlg;
use crate::http::oauth::{
	CLIENT_ASSERTION_TYPE_JWT_BEARER, GRANT_TYPE_JWT_BEARER, GRANT_TYPE_TOKEN_EXCHANGE,
	TOKEN_TYPE_ACCESS, TOKEN_TYPE_ID, TOKEN_TYPE_ID_JAG, TOKEN_TYPE_JWT,
};
use crate::serdes::FileOrInline;
use crate::types::agent::{BackendTrafficPolicy, SimpleBackendReference, Target};

fn policy_client() -> PolicyClient {
	PolicyClient::new(
		crate::test_helpers::proxymock::setup_proxy_test("{}")
			.unwrap()
			.inputs(),
	)
}

fn token_body() -> serde_json::Value {
	json!({
		"access_token": "upstream-token",
		"token_type": "Bearer",
		"issued_token_type": TOKEN_TYPE_ACCESS,
		"expires_in": 3600,
	})
}

async fn mock_token_endpoint(body: ResponseTemplate) -> MockServer {
	let mock = MockServer::start().await;
	Mock::given(method("POST"))
		.and(path("/token"))
		.respond_with(body)
		.mount(&mock)
		.await;
	mock
}

fn endpoint(mock: &MockServer) -> Arc<SimpleBackendReference> {
	Arc::new(SimpleBackendReference::InlineBackend(Target::Address(
		*mock.address(),
	)))
}

fn base_auth(endpoint: Arc<SimpleBackendReference>) -> OAuthTokenExchangeAuth {
	OAuthTokenExchangeAuth {
		target: SimpleBackendReferenceWithPolicies {
			target: endpoint,
			policies: vec![],
		},
		path: "/token".into(),
		grant_type: OAuthGrantType::TokenExchange,
		request_encoding: super::TokenRequestEncoding::default(),
		subject_token_file: None,
		deployment_identity: false,
		subject_token: TokenSpec::default(),
		actor_token: None,
		audiences: vec![],
		scopes: vec![],
		resources: vec![],
		requested_token_type: None,
		client_auth: None,
		additional_params: BTreeMap::new(),
		chained_exchange: None,
		authorization_location: AuthorizationLocation::default(),
		cache: Some(InMemoryTokenCache::default()),
	}
}

fn auth(endpoint: Arc<SimpleBackendReference>) -> OAuthTokenExchangeAuth {
	OAuthTokenExchangeAuth {
		audiences: vec!["https://upstream.example".into()],
		..base_auth(endpoint)
	}
}

fn cross_app_access_endpoint(endpoint: Arc<SimpleBackendReference>) -> CrossAppAccessEndpoint {
	CrossAppAccessEndpoint {
		target: SimpleBackendReferenceWithPolicies {
			target: endpoint,
			policies: vec![],
		},
		path: "/token".into(),
		client_auth: OAuthClientAuth {
			client_id: "gateway-client".into(),
			method: OAuthClientAuthMethod::ClientSecretPost {
				client_secret: None,
			},
		},
	}
}

fn cross_app_access_config(
	idp: Arc<SimpleBackendReference>,
	resource_as: Arc<SimpleBackendReference>,
) -> CrossAppAccessAuthConfig {
	CrossAppAccessAuthConfig {
		identity_provider: cross_app_access_endpoint(idp),
		resource_authorization_server: cross_app_access_endpoint(resource_as),
		audience: "https://resource-as.example".into(),
		resources: vec![],
		scopes: vec!["read".into()],
		access_token_scopes: None,
		subject_token: None,
		cache: Some(InMemoryTokenCache::default()),
	}
}

fn cross_app_access(
	idp: Arc<SimpleBackendReference>,
	resource_as: Arc<SimpleBackendReference>,
) -> CrossAppAccessAuth {
	cross_app_access_config(idp, resource_as).into()
}

fn cross_app_access_with_resources(
	idp: Arc<SimpleBackendReference>,
	resource_as: Arc<SimpleBackendReference>,
	resources: Vec<String>,
) -> CrossAppAccessAuth {
	let mut config = cross_app_access_config(idp, resource_as);
	config.resources = resources;
	config.into()
}

fn exchange_req(subject: &str, token_type: &str) -> ExchangeRequest {
	ExchangeRequest {
		subject_token: subject.to_string().into(),
		subject_token_type: token_type_from_urn(token_type),
		..Default::default()
	}
}

fn token_type_from_urn(token_type: &str) -> OAuthTokenType {
	OAuthTokenType::from_urn(token_type).unwrap()
}

fn jwt_with_claims(claims: &serde_json::Value) -> String {
	let header = BASE64_URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
	let body = BASE64_URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes());
	format!("{header}.{body}.sig")
}

const TEST_EC_PRIVATE_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgltxBTVDLg7C6vE1T
7OtwJIZ/dpm8ygE2MBTjPCY3hgahRANCAARYzu50EeBrT0rELmTGroaGtn0zdjxL
1lOGr9fGw5wOGcXO0+Gn5F5sIxGyTM0FwnUHFNz2SoixZR5dtxhNc+Lo
-----END PRIVATE KEY-----
";

const TEST_EC_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBEzCBugIBATAKBggqhkjOPQQDAjAWMRQwEgYDVQQDDAt0ZXN0LWNsaWVudDAe
Fw0yNjA3MjIwNDE0NThaFw0zNjA3MTkwNDE0NThaMBYxFDASBgNVBAMMC3Rlc3Qt
Y2xpZW50MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEWM7udBHga09KxC5kxq6G
hrZ9M3Y8S9ZThq/XxsOcDhnFztPhp+RebCMRskzNBcJ1BxTc9kqIsWUeXbcYTXPi
6DAKBggqhkjOPQQDAgNIADBFAiEAgECXIs3VPrp++0UvPRk1fVXbIo+p19qOQG8e
a/ilbAkCIDgWcfFL3rujLODULW5JbYq9n2xykz5cFTkvLAoAury0
-----END CERTIFICATE-----
";

const TEST_EC_CERT_DER_BASE64: &str = "MIIBEzCBugIBATAKBggqhkjOPQQDAjAWMRQwEgYDVQQDDAt0ZXN0LWNsaWVudDAeFw0yNjA3MjIwNDE0NThaFw0zNjA3MTkwNDE0NThaMBYxFDASBgNVBAMMC3Rlc3QtY2xpZW50MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEWM7udBHga09KxC5kxq6GhrZ9M3Y8S9ZThq/XxsOcDhnFztPhp+RebCMRskzNBcJ1BxTc9kqIsWUeXbcYTXPi6DAKBggqhkjOPQQDAgNIADBFAiEAgECXIs3VPrp++0UvPRk1fVXbIo+p19qOQG8ea/ilbAkCIDgWcfFL3rujLODULW5JbYq9n2xykz5cFTkvLAoAury0";
const TEST_EC_CERT_SHA256_THUMBPRINT: &str = "LA9ZC2X4Pp6GweXI77YHyao7DPcTLuQKuNmauXVPCcs";

const TEST_MISMATCHED_CERT_PEM: &str =
	include_str!("../../../../tests/common/testdata/root-cert.pem");

const TEST_INVALID_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
bm90IGEgY2VydGlmaWNhdGU=
-----END CERTIFICATE-----
";

fn claims_with_may_act(
	subject_token: &str,
	may_act: serde_json::Value,
) -> crate::http::jwt::Claims {
	let serde_json::Value::Object(inner) = json!({"may_act": may_act}) else {
		unreachable!()
	};
	crate::http::jwt::Claims {
		inner,
		jwt: subject_token.to_string().into(),
	}
}

fn backend_info() -> crate::http::auth::BackendInfo {
	crate::http::auth::BackendInfo {
		target: crate::types::agent::BackendTarget::Invalid,
		call_target: Target::Hostname(crate::strng::new("unused"), 0),
		inputs: crate::test_helpers::proxymock::setup_proxy_test("{}")
			.unwrap()
			.inputs(),
	}
}

fn incoming_request() -> crate::http::Request {
	::http::Request::builder()
		.method(::http::Method::GET)
		.uri("http://upstream/")
		.header(::http::header::AUTHORIZATION, "Bearer subj")
		.body(Body::empty())
		.unwrap()
}

#[test]
fn missing_subject_token_is_invalid_request() {
	let auth = auth(Arc::new(SimpleBackendReference::Invalid));
	let req = ::http::Request::builder()
		.uri("http://upstream/")
		.body(Body::empty())
		.unwrap();

	assert!(matches!(
		auth.build_exchange_request(&req),
		Err(ProxyError::InvalidRequest)
	));
}

async fn sent_form_params(mock: &MockServer) -> HashMap<String, String> {
	let req = &mock.received_requests().await.unwrap()[0];
	form_urlencoded::parse(&req.body).into_owned().collect()
}

fn assert_proto_err_contains(proto: proto::OAuthTokenExchange, expected: &str) {
	let err = OAuthTokenExchangeAuth::from_proto(proto, &mut Diagnostics::default()).unwrap_err();
	assert!(
		matches!(err, ProtoError::Generic(ref m) if m.contains(expected)),
		"expected error containing {expected:?}, got {err:?}"
	);
}

#[test]
fn deserializes_minimal_config() {
	let a: OAuthTokenExchangeAuth =
		serde_json::from_str(r#"{"host": "localhost:8089", "path": "/oauth2/token"}"#).unwrap();
	assert!(matches!(
		a.target.target.as_ref(),
		SimpleBackendReference::InlineBackend(_)
	));
	assert_eq!(a.path, "/oauth2/token");
	assert!(a.cache.is_some());
}

#[test]
fn deserializes_local_cache_config() {
	let a: OAuthTokenExchangeAuth = serde_json::from_str(
		r#"{
			"host": "localhost:8089",
			"cache": {
				"defaultTtl": "42s"
			}
		}"#,
	)
	.unwrap();

	assert!(a.cache.is_some());

	let cfg: TokenCacheConfig = serde_json::from_value(json!({"defaultTtl": "42s"})).unwrap();
	assert_eq!(cfg.default_ttl, Some(Duration::from_secs(42)));
}

#[test]
fn local_cache_config_can_disable_storage() {
	let a: OAuthTokenExchangeAuth = serde_json::from_str(
		r#"{
			"host": "localhost:8089",
			"cache": {
				"maxEntries": 0
			}
		}"#,
	)
	.unwrap();

	assert!(a.cache.is_none());
}

#[test]
fn deserializes_custom_subject_token_type_uri() {
	let auth = serde_json::from_str::<OAuthTokenExchangeAuth>(
		r#"{"host": "localhost:8089", "subjectToken": {"tokenType": "urn:company:domain:human"}}"#,
	)
	.expect("custom absolute URI token type should deserialize");
	assert_eq!(
		auth.subject_token.token_type.as_str(),
		"urn:company:domain:human"
	);
}

#[tokio::test]
async fn fails_closed_on_slow_endpoint() {
	let mock = mock_token_endpoint(
		ResponseTemplate::new(200)
			.set_body_json(token_body())
			.set_delay(Duration::from_secs(2)),
	)
	.await;
	let mut a = base_auth(endpoint(&mock));
	a.target.policies = vec![BackendTrafficPolicy::HTTP(crate::types::backend::HTTP {
		request_timeout: Some(Duration::from_millis(50)),
		..Default::default()
	})];

	let err = fetch_token(
		&policy_client(),
		&a,
		exchange_req("subj", TOKEN_TYPE_ACCESS),
	)
	.await
	.unwrap_err();
	assert!(err.to_string().contains("timeout"), "got: {err}");
}

#[tokio::test]
async fn sends_form_params() {
	let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(token_body())).await;
	let a = auth(endpoint(&mock));

	let tok = fetch_token(
		&policy_client(),
		&a,
		exchange_req("subj-jwt", TOKEN_TYPE_ACCESS),
	)
	.await
	.expect("exchange succeeds");
	assert_eq!(tok.expose_secret(), "upstream-token");

	let pairs = sent_form_params(&mock).await;
	assert_eq!(pairs["grant_type"], GRANT_TYPE_TOKEN_EXCHANGE);
	assert_eq!(pairs["subject_token"], "subj-jwt");
	assert_eq!(pairs["subject_token_type"], TOKEN_TYPE_ACCESS);
	assert_eq!(pairs["audience"], "https://upstream.example");
	for k in ["scope", "resource", "client_id", "requested_token_type"] {
		assert!(!pairs.contains_key(k), "unset param {k} must not be sent");
	}
}

#[tokio::test]
async fn sends_optional_params() {
	let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(token_body())).await;
	let a = OAuthTokenExchangeAuth {
		scopes: vec!["read".into(), "write".into()],
		resources: vec!["https://upstream.example/api".into()],
		requested_token_type: Some(OAuthTokenType::AccessToken),
		client_auth: Some(OAuthClientAuth {
			client_id: "gateway-client".into(),
			method: OAuthClientAuthMethod::ClientSecretPost {
				client_secret: None,
			},
		}),
		..base_auth(endpoint(&mock))
	};

	fetch_token(&policy_client(), &a, exchange_req("subj", TOKEN_TYPE_JWT))
		.await
		.unwrap();
	let pairs = sent_form_params(&mock).await;
	assert!(!pairs.contains_key("audience"));
	assert_eq!(pairs["subject_token_type"], TOKEN_TYPE_JWT);
	assert_eq!(pairs["scope"], "read write");
	assert_eq!(pairs["resource"], "https://upstream.example/api");
	assert_eq!(pairs["requested_token_type"], TOKEN_TYPE_ACCESS);
	assert_eq!(pairs["client_id"], "gateway-client");
	assert!(
		!pairs.contains_key("client_secret"),
		"public client sends no secret"
	);
}

#[tokio::test]
async fn sends_custom_subject_token_type() {
	let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(token_body())).await;
	let a = OAuthTokenExchangeAuth {
		subject_token: TokenSpec {
			source: AuthorizationLocation::default(),
			token_type: token_type_from_urn("urn:company:domain:human"),
		},
		..base_auth(endpoint(&mock))
	};

	fetch_token(
		&policy_client(),
		&a,
		exchange_req("subj", "urn:company:domain:human"),
	)
	.await
	.unwrap();
	let pairs = sent_form_params(&mock).await;
	assert_eq!(pairs["subject_token_type"], "urn:company:domain:human");
	assert!(
		!pairs.contains_key("requested_token_type"),
		"requested_token_type must be omitted when unset"
	);
}

#[tokio::test]
async fn sends_google_sts_workload_identity_form_without_authorization_header() {
	let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(token_body())).await;
	let audience = "//iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/pool/providers/provider";
	let a = OAuthTokenExchangeAuth {
		audiences: vec![audience.into()],
		scopes: vec!["https://www.googleapis.com/auth/cloud-platform".into()],
		requested_token_type: Some(OAuthTokenType::AccessToken),
		..base_auth(endpoint(&mock))
	};

	fetch_token(
		&policy_client(),
		&a,
		exchange_req("external-id-token", TOKEN_TYPE_ID),
	)
	.await
	.unwrap();

	let req = &mock.received_requests().await.unwrap()[0];
	assert!(
		req.headers.get("authorization").is_none(),
		"Google STS requests should not send client auth when client_auth is unset"
	);
	let pairs = sent_form_params(&mock).await;
	assert_eq!(pairs["grant_type"], GRANT_TYPE_TOKEN_EXCHANGE);
	assert_eq!(pairs["audience"], audience);
	assert_eq!(
		pairs["scope"],
		"https://www.googleapis.com/auth/cloud-platform"
	);
	assert_eq!(pairs["requested_token_type"], TOKEN_TYPE_ACCESS);
	assert_eq!(pairs["subject_token"], "external-id-token");
	assert_eq!(pairs["subject_token_type"], TOKEN_TYPE_ID);
}

#[rstest]
#[case(TOKEN_TYPE_JWT, "upstream-jwt")]
#[case(TOKEN_TYPE_ID, "upstream-id-token")]
#[tokio::test]
async fn accepts_requested_response_type(
	#[case] requested_token_type: &str,
	#[case] access_token: &str,
) {
	let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(json!({
		"access_token": access_token,
		"token_type": "Bearer",
		"issued_token_type": requested_token_type,
	})))
	.await;
	let a = OAuthTokenExchangeAuth {
		requested_token_type: Some(token_type_from_urn(requested_token_type)),
		..base_auth(endpoint(&mock))
	};

	let tok = fetch_token(
		&policy_client(),
		&a,
		exchange_req("subj", TOKEN_TYPE_ACCESS),
	)
	.await
	.expect("requested response type should be accepted");
	assert_eq!(tok.expose_secret(), access_token);
}

#[tokio::test]
async fn client_secret_basic_uses_authorization_header() {
	let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(token_body())).await;
	let a = OAuthTokenExchangeAuth {
		client_auth: Some(OAuthClientAuth {
			client_id: "gw client".into(),
			method: OAuthClientAuthMethod::ClientSecretBasic {
				client_secret: "s3cr3t".into(),
			},
		}),
		..base_auth(endpoint(&mock))
	};

	fetch_token(
		&policy_client(),
		&a,
		exchange_req("subj", TOKEN_TYPE_ACCESS),
	)
	.await
	.unwrap();

	let req = &mock.received_requests().await.unwrap()[0];
	let header = req.headers["authorization"].to_str().unwrap();
	assert_eq!(
		header,
		format!("Basic {}", BASE64_STANDARD.encode("gw+client:s3cr3t"))
	);
	let pairs = sent_form_params(&mock).await;
	assert!(
		!pairs.contains_key("client_id"),
		"basic auth keeps creds out of the body"
	);
	assert!(!pairs.contains_key("client_secret"));
}

#[tokio::test]
async fn client_secret_post_uses_form_body() {
	let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(token_body())).await;
	let a = OAuthTokenExchangeAuth {
		client_auth: Some(OAuthClientAuth {
			client_id: "gateway-client".into(),
			method: OAuthClientAuthMethod::ClientSecretPost {
				client_secret: Some("s3cr3t".into()),
			},
		}),
		..base_auth(endpoint(&mock))
	};

	fetch_token(
		&policy_client(),
		&a,
		exchange_req("subj", TOKEN_TYPE_ACCESS),
	)
	.await
	.unwrap();

	let req = &mock.received_requests().await.unwrap()[0];
	assert!(req.headers.get("authorization").is_none());
	let pairs = sent_form_params(&mock).await;
	assert_eq!(pairs["client_id"], "gateway-client");
	assert_eq!(pairs["client_secret"], "s3cr3t");
}

#[tokio::test]
async fn jwt_bearer_sends_assertion() {
	// RFC 7523 response: a plain RFC 6749 body with no issued_token_type.
	let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(json!({
		"access_token": "upstream-token",
		"token_type": "Bearer",
	})))
	.await;
	let a = OAuthTokenExchangeAuth {
		grant_type: OAuthGrantType::JwtBearer,
		..base_auth(endpoint(&mock))
	};

	let tok = fetch_token(
		&policy_client(),
		&a,
		exchange_req("the-jwt", TOKEN_TYPE_ACCESS),
	)
	.await
	.expect("jwt-bearer exchange succeeds");
	assert_eq!(tok.expose_secret(), "upstream-token");

	let pairs = sent_form_params(&mock).await;
	assert_eq!(pairs["grant_type"], GRANT_TYPE_JWT_BEARER);
	assert_eq!(pairs["assertion"], "the-jwt");
	for k in [
		"subject_token",
		"subject_token_type",
		"requested_token_type",
	] {
		assert!(!pairs.contains_key(k), "jwt-bearer must not send {k}");
	}
}

#[tokio::test]
async fn id_jag_chain_exchanges_two_legs_and_caches_final_token() {
	let idp = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(json!({
		"access_token": "id-jag-assertion",
		"token_type": "N_A",
		"issued_token_type": TOKEN_TYPE_ID_JAG,
		"expires_in": 120,
	})))
	.await;
	let resource_as = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(json!({
		"access_token": "resource-access-token",
		"token_type": "Bearer",
		"expires_in": 3600,
	})))
	.await;
	let identity = cross_app_access_with_resources(
		endpoint(&idp),
		endpoint(&resource_as),
		vec!["https://api.resource-as.example/chat".into()],
	);
	let a = identity.oauth_token_exchange();

	for _ in 0..2 {
		let tok = fetch_token(&policy_client(), a, exchange_req("id-token", TOKEN_TYPE_ID))
			.await
			.expect("id-jag chain succeeds");
		assert_eq!(tok.expose_secret(), "resource-access-token");
	}

	let idp_requests = idp.received_requests().await.unwrap();
	assert_eq!(idp_requests.len(), 1, "root cache stores the final bearer");
	let idp_pairs: HashMap<String, String> = form_urlencoded::parse(&idp_requests[0].body)
		.into_owned()
		.collect();
	assert_eq!(idp_pairs["requested_token_type"], TOKEN_TYPE_ID_JAG);
	assert_eq!(idp_pairs["audience"], "https://resource-as.example");
	assert_eq!(idp_pairs["subject_token_type"], TOKEN_TYPE_ID);
	assert_eq!(idp_pairs["scope"], "read");
	assert_eq!(
		idp_pairs["resource"], "https://api.resource-as.example/chat",
		"idp ID-JAG request must carry the target resource"
	);

	let resource_requests = resource_as.received_requests().await.unwrap();
	assert_eq!(resource_requests.len(), 1);
	let resource_pairs: HashMap<String, String> = form_urlencoded::parse(&resource_requests[0].body)
		.into_owned()
		.collect();
	assert_eq!(resource_pairs["grant_type"], GRANT_TYPE_JWT_BEARER);
	assert_eq!(resource_pairs["assertion"], "id-jag-assertion");
	// The jwt-bearer leg sends `scope` to select the access-token scopes, but omits `resource`
	// (bound via the ID-JAG claims).
	assert_eq!(resource_pairs["scope"], "read");
	assert!(!resource_pairs.contains_key("resource"));
}

#[tokio::test]
async fn id_jag_chain_omits_explicitly_empty_access_token_scopes() {
	let idp = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(json!({
		"access_token": "id-jag-assertion",
		"token_type": "N_A",
		"issued_token_type": TOKEN_TYPE_ID_JAG,
	})))
	.await;
	let resource_as = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(json!({
		"access_token": "resource-access-token",
		"token_type": "Bearer",
	})))
	.await;
	let mut config = cross_app_access_config(endpoint(&idp), endpoint(&resource_as));
	config.access_token_scopes = Some(vec![]);
	let identity = CrossAppAccessAuth::from(config);

	fetch_token(
		&policy_client(),
		identity.oauth_token_exchange(),
		exchange_req("id-token", TOKEN_TYPE_ID),
	)
	.await
	.expect("id-jag chain succeeds");

	let idp_pairs = sent_form_params(&idp).await;
	assert_eq!(idp_pairs["scope"], "read");
	let resource_pairs = sent_form_params(&resource_as).await;
	assert!(
		!resource_pairs.contains_key("scope"),
		"empty accessTokenScopes must omit scope"
	);
}

#[tokio::test]
async fn id_jag_intermediate_rejects_bearer_token_type() {
	let idp = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(json!({
		"access_token": "id-jag-assertion",
		"token_type": "Bearer",
		"issued_token_type": TOKEN_TYPE_ID_JAG,
	})))
	.await;
	let resource_as =
		mock_token_endpoint(ResponseTemplate::new(200).set_body_json(token_body())).await;
	let identity = cross_app_access(endpoint(&idp), endpoint(&resource_as));
	let a = identity.oauth_token_exchange();

	let err = fetch_token(&policy_client(), a, exchange_req("subj", TOKEN_TYPE_ID))
		.await
		.unwrap_err();
	assert!(
		err
			.to_string()
			.contains("unsupported token_type for id-jag"),
		"got: {err}"
	);
	assert!(resource_as.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn id_jag_chained_exchange_client_error_is_upstream_failure() {
	let idp = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(json!({
		"access_token": "id-jag-assertion",
		"token_type": "N_A",
		"issued_token_type": TOKEN_TYPE_ID_JAG,
	})))
	.await;
	let resource_as = mock_token_endpoint(
		ResponseTemplate::new(400)
			.set_body_string(r#"{"error":"invalid_grant","error_description":"issuer not trusted"}"#),
	)
	.await;
	let identity = cross_app_access(endpoint(&idp), endpoint(&resource_as));
	let a = identity.oauth_token_exchange();

	let err = fetch_token(&policy_client(), a, exchange_req("subj", TOKEN_TYPE_ID))
		.await
		.unwrap_err();
	assert!(
		matches!(
			&err,
			FetchError::Backend(BackendAuthError::CredentialProvider(_))
		),
		"got: {err:?}"
	);
	let msg = err.to_string();
	assert!(msg.contains("chained token exchange returned status 400"));
	assert!(!msg.contains("invalid_grant"), "got: {msg}");
	assert!(!msg.contains("issuer not trusted"), "got: {msg}");
	assert_eq!(
		err
			.into_proxy_error()
			.into_response_with_grpc(false)
			.status(),
		::http::StatusCode::BAD_GATEWAY
	);
}

#[tokio::test]
async fn private_key_jwt_sends_client_assertion_form_fields() {
	let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(token_body())).await;
	let private_key = PrivateKeyJwt::try_from(RawPrivateKeyJwt {
		signing_key: SecretString::from(TEST_EC_PRIVATE_KEY_PEM),
		certificate: Some(FileOrInline::Inline(TEST_EC_CERT_PEM.to_string()).into()),
		certificate_header: Some(CertificateHeader::X5c),
		alg: JwtSigningAlg::Es256,
		kid: Some("kid-1".into()),
		assertion_audience: "https://issuer.example/token".into(),
	})
	.unwrap();
	let a = OAuthTokenExchangeAuth {
		client_auth: Some(OAuthClientAuth {
			client_id: "gateway-client".into(),
			method: OAuthClientAuthMethod::PrivateKeyJwt(private_key),
		}),
		..base_auth(endpoint(&mock))
	};

	fetch_token(
		&policy_client(),
		&a,
		exchange_req("subj", TOKEN_TYPE_ACCESS),
	)
	.await
	.unwrap();

	let req = &mock.received_requests().await.unwrap()[0];
	assert!(req.headers.get("authorization").is_none());
	let pairs = sent_form_params(&mock).await;
	assert_eq!(pairs["client_id"], "gateway-client");
	assert_eq!(
		pairs["client_assertion_type"],
		CLIENT_ASSERTION_TYPE_JWT_BEARER
	);
	#[derive(serde::Deserialize)]
	struct AssertionClaims {
		iss: String,
		sub: String,
		aud: String,
		jti: String,
		nbf: u64,
		iat: u64,
		exp: u64,
	}
	let claims: AssertionClaims = decode_unverified_jwt_claims(&pairs["client_assertion"]).unwrap();
	let header = jsonwebtoken::decode_header(&pairs["client_assertion"]).unwrap();
	assert_eq!(header.x5c, Some(vec![TEST_EC_CERT_DER_BASE64.to_string()]));
	assert_eq!(header.x5t_s256, None);
	assert_eq!(claims.iss, "gateway-client");
	assert_eq!(claims.sub, "gateway-client");
	assert_eq!(claims.aud, "https://issuer.example/token");
	assert!(!claims.jti.is_empty());
	assert_eq!(claims.nbf, claims.iat);
	assert_eq!(claims.exp - claims.iat, 310);
}

#[test]
fn private_key_jwt_debug_redacts_key_and_certificate() {
	let raw = RawPrivateKeyJwt {
		signing_key: SecretString::from(TEST_EC_PRIVATE_KEY_PEM),
		certificate: Some(FileOrInline::Inline(TEST_EC_CERT_PEM.to_string()).into()),
		certificate_header: Some(CertificateHeader::X5c),
		alg: JwtSigningAlg::Es256,
		kid: Some("kid-1".into()),
		assertion_audience: "https://issuer.example/token".into(),
	};
	let raw_debug = format!("{raw:?}");
	assert!(!raw_debug.contains(TEST_EC_PRIVATE_KEY_PEM));
	assert!(!raw_debug.contains(TEST_EC_CERT_PEM));
	assert!(raw_debug.contains("[REDACTED]"));

	let private_key = PrivateKeyJwt::try_from(raw).unwrap();
	let debug = format!("{private_key:?}");
	assert!(!debug.contains(TEST_EC_PRIVATE_KEY_PEM));
	assert!(!debug.contains(TEST_EC_CERT_DER_BASE64));
	assert!(debug.contains("x5c: Some(\"[REDACTED]\")"));
	assert!(debug.contains("alg: Es256"));
}

#[test]
fn private_key_jwt_sets_x5t_s256_header() {
	crate::crypto::jwt::init();
	let private_key = serde_json::from_value::<PrivateKeyJwt>(json!({
		"signingKey": TEST_EC_PRIVATE_KEY_PEM,
		"certificate": TEST_EC_CERT_PEM,
		"certificateHeader": "x5t#S256",
		"alg": "ES256",
		"assertionAudience": "https://issuer.example/token",
	}))
	.unwrap();

	let assertion = sign_client_assertion("gateway-client", &private_key).unwrap();
	let header = jsonwebtoken::decode_header(&assertion).unwrap();
	assert_eq!(header.x5c, None);
	assert_eq!(
		header.x5t_s256.as_deref(),
		Some(TEST_EC_CERT_SHA256_THUMBPRINT)
	);
}

#[test]
fn private_key_jwt_signs_with_ps256() {
	crate::crypto::jwt::init();
	let signing_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).unwrap();
	let public_key = signing_key.public_key_pem();
	let private_key = PrivateKeyJwt::try_from(RawPrivateKeyJwt {
		signing_key: SecretString::from(signing_key.serialize_pem()),
		certificate: None,
		certificate_header: None,
		alg: JwtSigningAlg::Ps256,
		kid: None,
		assertion_audience: "https://issuer.example/token".into(),
	})
	.unwrap();

	let assertion = sign_client_assertion("gateway-client", &private_key).unwrap();
	assert_eq!(
		jsonwebtoken::decode_header(&assertion).unwrap().alg,
		jsonwebtoken::Algorithm::PS256
	);
	let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::PS256);
	validation.set_audience(&["https://issuer.example/token"]);
	validation.set_issuer(&["gateway-client"]);
	jsonwebtoken::decode::<serde_json::Value>(
		&assertion,
		&jsonwebtoken::DecodingKey::from_rsa_pem(public_key.as_bytes()).unwrap(),
		&validation,
	)
	.unwrap();
}

#[rstest]
#[case::missing_header(true, false, "certificate_header is required when certificate is set")]
#[case::missing_certificate(false, true, "certificate is required when certificate_header is set")]
fn private_key_jwt_requires_certificate_and_header_together(
	#[case] with_certificate: bool,
	#[case] with_certificate_header: bool,
	#[case] expected: &str,
) {
	let err = PrivateKeyJwt::try_from(RawPrivateKeyJwt {
		signing_key: SecretString::from(TEST_EC_PRIVATE_KEY_PEM),
		certificate: with_certificate
			.then(|| FileOrInline::Inline(TEST_EC_CERT_PEM.to_string()))
			.map(Into::into),
		certificate_header: with_certificate_header.then_some(CertificateHeader::X5c),
		alg: JwtSigningAlg::Es256,
		kid: None,
		assertion_audience: "https://issuer.example/token".into(),
	})
	.expect_err("certificate and certificate_header must be configured together");
	assert!(err.contains(expected), "got: {err}");
}

#[test]
fn private_key_jwt_rejects_bad_key_at_deserialize_time() {
	let err = serde_json::from_str::<OAuthTokenExchangeAuth>(
		r#"{
			"host": "localhost:8089",
			"clientAuth": {
				"clientId": "gateway-client",
				"method": "privateKeyJwt",
				"signingKey": "not a key",
				"alg": "ES256",
				"assertionAudience": "https://issuer.example/token"
			}
		}"#,
	)
	.expect_err("bad key must fail during config load");
	assert!(err.to_string().contains("signing_key"), "got: {err}");
}

#[test]
fn private_key_jwt_rejects_non_certificate_pem_at_deserialize_time() {
	let config = format!(
		r#"{{
			"host": "localhost:8089",
			"clientAuth": {{
				"clientId": "gateway-client",
				"method": "privateKeyJwt",
				"signingKey": {signing_key:?},
				"certificate": {certificate:?},
				"certificateHeader": "x5c",
				"alg": "ES256",
				"assertionAudience": "https://issuer.example/token"
			}}
		}}"#,
		signing_key = TEST_EC_PRIVATE_KEY_PEM,
		certificate = TEST_EC_PRIVATE_KEY_PEM,
	);
	let err = serde_json::from_str::<OAuthTokenExchangeAuth>(&config)
		.expect_err("non-certificate PEM must fail during config load");
	assert!(
		err.to_string().contains("expected CERTIFICATE"),
		"got: {err}"
	);
}

#[test]
fn private_key_jwt_rejects_invalid_certificate_in_chain() {
	let err = PrivateKeyJwt::try_from(RawPrivateKeyJwt {
		signing_key: SecretString::from(TEST_EC_PRIVATE_KEY_PEM),
		certificate: Some(
			FileOrInline::Inline(format!("{TEST_EC_CERT_PEM}{TEST_INVALID_CERT_PEM}")).into(),
		),
		certificate_header: Some(CertificateHeader::X5c),
		alg: JwtSigningAlg::Es256,
		kid: None,
		assertion_audience: "https://issuer.example/token".into(),
	})
	.expect_err("every x5c entry must be a valid X.509 certificate");
	assert!(
		err.contains("failed to parse oauth private_key_jwt certificate"),
		"got: {err}"
	);
}

#[test]
fn private_key_jwt_warns_but_accepts_mismatched_certificate() {
	PrivateKeyJwt::try_from(RawPrivateKeyJwt {
		signing_key: SecretString::from(TEST_EC_PRIVATE_KEY_PEM),
		certificate: Some(FileOrInline::Inline(TEST_MISMATCHED_CERT_PEM.to_string()).into()),
		certificate_header: Some(CertificateHeader::X5c),
		alg: JwtSigningAlg::Es256,
		kid: None,
		assertion_audience: "https://issuer.example/token".into(),
	})
	.expect("a certificate mismatch must remain non-fatal");
}

#[test]
fn client_auth_rejects_unknown_fields() {
	let err = serde_json::from_str::<OAuthTokenExchangeAuth>(
		r#"{
			"host": "localhost:8089",
			"clientAuth": {
				"clientId": "gateway-client",
				"method": "clientSecretPost",
				"clientSecret": "secret",
				"clientSecrett": "typo"
			}
		}"#,
	)
	.expect_err("unknown clientAuth fields must fail during config load");
	assert!(
		err.to_string().contains("did not match any variant"),
		"got: {err}"
	);
}

#[test]
fn client_auth_defaults_to_basic_when_method_is_omitted() {
	let auth = serde_json::from_str::<OAuthTokenExchangeAuth>(
		r#"{
			"host": "localhost:8089",
			"clientAuth": {
				"clientId": "gateway-client",
				"clientSecret": "secret"
			}
		}"#,
	)
	.unwrap();
	let client_auth = auth.client_auth.expect("client auth");
	assert_eq!(client_auth.client_id, "gateway-client");
	assert!(matches!(
		client_auth.method,
		OAuthClientAuthMethod::ClientSecretBasic { .. }
	));
}

#[test]
fn cross_app_access_endpoint_rejects_unknown_fields() {
	let err = serde_json::from_str::<CrossAppAccessAuth>(
		r#"{
				"identityProvider": {
					"host": "idp.example.com:443",
					"clientAuth": {
						"clientId": "gateway-at-idp",
						"method": "clientSecretPost"
					}
				},
				"resourceAuthorizationServer": {
					"host": "chat.example.com:443",
					"tokenEndpointPat": "/oauth2/token",
					"clientAuth": {
						"clientId": "gateway-at-chat",
						"method": "clientSecretPost"
					}
				},
				"audience": "https://chat.example.com/"
			}"#,
	)
	.expect_err("unknown endpoint fields must fail during config load");
	assert!(err.to_string().contains("unknown field"), "got: {err}");
}

fn cross_app_access_local_config() -> CrossAppAccessAuth {
	let auth: CrossAppAccessAuth = serde_json::from_str(
		r#"{
				"identityProvider": {
					"host": "idp.example.com:443",
					"path": "/oauth2/token",
					"clientAuth": {
						"clientId": "gateway-at-idp",
						"method": "clientSecretBasic",
						"clientSecret": "mock-idp-client-secret"
					}
				},
				"resourceAuthorizationServer": {
					"host": "chat.example.com:443",
					"path": "/oauth2/token",
					"clientAuth": {
						"clientId": "gateway-at-chat",
						"method": "clientSecretBasic",
						"clientSecret": "mock-resource-authorization-server-client-secret"
					}
				},
				"audience": "https://chat.example.com/",
				"resources": ["https://api.chat.example.com/"],
				"scopes": ["chat.read", "chat.history"],
				"subjectToken": {
					"source": { "expression": "jwt.the_id_token" }
				},
				"cache": {
					"defaultTtl": "1h"
				}
			}"#,
	)
	.unwrap();
	auth.validate_load().unwrap();
	auth
}

#[test]
fn deserializes_cross_app_access_local_config_shape() {
	let auth = cross_app_access_local_config();
	let oauth = auth.oauth_token_exchange();
	assert_eq!(oauth.requested_token_type, Some(OAuthTokenType::IdJag));
	assert!(matches!(
		&oauth.subject_token.source,
		AuthorizationLocation::Expression(expression)
			if expression.original_expression == "jwt.the_id_token"
	));
	assert_eq!(oauth.subject_token.token_type, OAuthTokenType::IdToken);
	// The IdP token-exchange leg carries the configured resource (draft requires it there).
	assert_eq!(oauth.resources, ["https://api.chat.example.com/"]);
	// The jwt-bearer leg carries `scope` (selects access-token scopes) but not `resource`.
	let chained_exchange = oauth.chained_exchange.as_ref().expect("chained exchange");
	assert!(chained_exchange.resources.is_empty());
	assert_eq!(chained_exchange.scopes, ["chat.read", "chat.history"]);
}

#[rstest]
#[case::absent(None, &["read"])]
#[case::empty(Some(vec![]), &[])]
#[case::override_scopes(Some(vec!["backend.read".into()]), &["backend.read"])]
fn cross_app_access_resolves_access_token_scopes(
	#[case] access_token_scopes: Option<Vec<String>>,
	#[case] expected: &[&str],
) {
	let mut config = cross_app_access_config(
		Arc::new(SimpleBackendReference::Invalid),
		Arc::new(SimpleBackendReference::Invalid),
	);
	config.access_token_scopes = access_token_scopes;

	let auth = CrossAppAccessAuth::from(config);
	assert_eq!(
		auth
			.oauth_token_exchange()
			.chained_exchange
			.as_ref()
			.expect("chained exchange")
			.scopes,
		expected
	);
}

#[test]
fn cross_app_access_subject_token_source_override() {
	let mut config = cross_app_access_config(
		Arc::new(SimpleBackendReference::Invalid),
		Arc::new(SimpleBackendReference::Invalid),
	);

	// Unset: the id_token is read from the Authorization Bearer header.
	let auth = CrossAppAccessAuth::from(config.clone());
	let subject_token = &auth.oauth_token_exchange().subject_token;
	assert!(matches!(
		&subject_token.source,
		AuthorizationLocation::Header { name, .. } if name == ::http::header::AUTHORIZATION
	));
	assert_eq!(subject_token.token_type, OAuthTokenType::IdToken);

	// Overridden source; the exchange still declares an id_token subject.
	config.subject_token = Some(CrossAppAccessSubjectToken {
		source: serde_json::from_str(r#"{"expression": "jwt.the_id_token"}"#).unwrap(),
		..Default::default()
	});
	let auth = CrossAppAccessAuth::from(config);
	let subject_token = &auth.oauth_token_exchange().subject_token;
	let AuthorizationLocation::Expression(expr) = &subject_token.source else {
		panic!(
			"expected an expression source, got {:?}",
			subject_token.source
		);
	};
	assert_eq!(expr.original_expression, "jwt.the_id_token");
	assert_eq!(subject_token.token_type, OAuthTokenType::IdToken);
}

#[rstest]
#[case::access_token(TOKEN_TYPE_ACCESS)]
#[case::custom("urn:company:domain:human")]
fn cross_app_access_subject_token_type_override(#[case] token_type: &str) {
	let mut config = cross_app_access_config(
		Arc::new(SimpleBackendReference::Invalid),
		Arc::new(SimpleBackendReference::Invalid),
	);
	let subject_token: CrossAppAccessSubjectToken =
		serde_json::from_value(json!({ "tokenType": token_type })).unwrap();
	assert_eq!(
		serde_json::to_value(&subject_token).unwrap()["tokenType"],
		token_type
	);
	config.subject_token = Some(subject_token);

	let auth = CrossAppAccessAuth::from(config);
	assert_eq!(
		auth
			.oauth_token_exchange()
			.subject_token
			.token_type
			.as_str(),
		token_type
	);
}

#[test]
fn cross_app_access_rejects_id_jag_subject_token_type() {
	let mut config = cross_app_access_config(
		Arc::new(SimpleBackendReference::Invalid),
		Arc::new(SimpleBackendReference::Invalid),
	);
	config.subject_token = Some(CrossAppAccessSubjectToken {
		token_type: OAuthTokenType::IdJag,
		..Default::default()
	});

	let err = CrossAppAccessAuth::from(config)
		.validate_load()
		.unwrap_err();
	assert!(err.contains("subjectToken tokenType id-jag"));
}

#[test]
fn serializes_cross_app_access_local_config_shape() {
	let serialized = serde_json::to_value(cross_app_access_local_config()).unwrap();
	assert!(serialized.get("identityProvider").is_some());
	assert!(serialized.get("resourceAuthorizationServer").is_some());
	assert_eq!(serialized["audience"], "https://chat.example.com/");
	assert_eq!(
		serialized["resources"],
		json!(["https://api.chat.example.com/"])
	);
	assert_eq!(serialized["scopes"], json!(["chat.read", "chat.history"]));
	assert!(serialized.get("accessTokenScopes").is_none());
	assert_eq!(serialized["identityProvider"]["path"], "/oauth2/token");
	assert_eq!(
		serialized["subjectToken"]["source"],
		json!({ "expression": "jwt.the_id_token" })
	);
	assert_eq!(
		serialized["identityProvider"]["clientAuth"]["clientId"],
		"gateway-at-idp"
	);
	assert_eq!(
		serialized["resourceAuthorizationServer"]["clientAuth"]["clientId"],
		"gateway-at-chat"
	);
	assert!(serialized.get("oauthTokenExchange").is_none());
	assert!(serialized.get("cache").is_none());
}

#[rstest]
#[case::unset(None, None)]
#[case::matching(Some(vec!["read".into()]), None)]
#[case::empty(Some(vec![]), Some(json!([])))]
#[case::different(Some(vec!["backend.read".into()]), Some(json!(["backend.read"])))]
fn serializes_cross_app_access_scope_override(
	#[case] access_token_scopes: Option<Vec<String>>,
	#[case] expected: Option<serde_json::Value>,
) {
	let backend = || Arc::new(SimpleBackendReference::Invalid);
	let mut config = cross_app_access_config(backend(), backend());
	config.access_token_scopes = access_token_scopes;

	let serialized = serde_json::to_value(CrossAppAccessAuth::from(config)).unwrap();
	assert_eq!(serialized.get("accessTokenScopes"), expected.as_ref());
}

#[test]
fn serializes_cross_app_access_subject_token() {
	let backend = || {
		Arc::new(SimpleBackendReference::InlineBackend(Target::Hostname(
			crate::strng::new("idp.example.com"),
			443,
		)))
	};
	let mut config = cross_app_access_config(backend(), backend());

	// The default Bearer-header source is spelled out on the way back to config.
	let serialized = serde_json::to_value(CrossAppAccessAuth::from(config.clone())).unwrap();
	assert_eq!(
		serialized["subjectToken"]["source"],
		json!({ "header": { "name": "authorization", "prefix": "Bearer " } })
	);

	// A configured source is preserved on the way back to config.
	config.subject_token = Some(CrossAppAccessSubjectToken {
		source: serde_json::from_str(r#"{"expression": "jwt.the_id_token"}"#).unwrap(),
		token_type: OAuthTokenType::AccessToken,
	});
	let serialized = serde_json::to_value(CrossAppAccessAuth::from(config)).unwrap();
	assert_eq!(
		serialized["subjectToken"],
		json!({
			"source": { "expression": "jwt.the_id_token" },
			"tokenType": TOKEN_TYPE_ACCESS
		})
	);
}

#[rstest]
#[case::header(r#"{"header":{"name":"x-subject-token","prefix":"Token "}}"#)]
#[case::query_parameter(r#"{"queryParameter":{"name":"subject_token"}}"#)]
#[case::cookie(r#"{"cookie":{"name":"subject_token"}}"#)]
#[case::expression(r#"{"expression":"jwt.the_id_token"}"#)]
fn round_trips_cross_app_access_subject_token_source(#[case] source: &str) {
	let backend = || {
		Arc::new(SimpleBackendReference::InlineBackend(Target::Hostname(
			crate::strng::new("idp.example.com"),
			443,
		)))
	};
	let mut config = cross_app_access_config(backend(), backend());
	config.subject_token = Some(CrossAppAccessSubjectToken {
		source: serde_json::from_str(source).unwrap(),
		..Default::default()
	});

	let serialized = serde_json::to_value(CrossAppAccessAuth::from(config)).unwrap();
	assert_eq!(
		serialized["subjectToken"]["source"],
		serde_json::from_str::<serde_json::Value>(source).unwrap()
	);

	let mut round_trip_config = cross_app_access_config(backend(), backend());
	round_trip_config.subject_token =
		Some(serde_json::from_value(serialized["subjectToken"].clone()).unwrap());
	let round_tripped = CrossAppAccessAuth::from(round_trip_config);
	let round_tripped =
		serde_json::to_value(round_tripped).expect("round-tripped config should serialize");
	assert_eq!(
		round_tripped["subjectToken"]["source"],
		serialized["subjectToken"]["source"]
	);
}

#[test]
fn cross_app_access_validate_load_preserves_path_prefix() {
	let mut config = cross_app_access_config(
		Arc::new(SimpleBackendReference::Invalid),
		Arc::new(SimpleBackendReference::Invalid),
	);
	config.resource_authorization_server.path = "oauth2/token".into();
	let auth = CrossAppAccessAuth::from(config);

	let err = auth.validate_load().expect_err("invalid path should fail");
	assert!(
		err.contains("crossAppAccess.resourceAuthorizationServer.path"),
		"got: {err}"
	);
}

#[rstest]
#[case::default("", OAuthTokenType::IdToken)]
#[case::access_token(TOKEN_TYPE_ACCESS, OAuthTokenType::AccessToken)]
#[case::custom(
	"urn:company:domain:human",
	OAuthTokenType::Custom("urn:company:domain:human".into())
)]
fn cross_app_access_from_proto_derives_oauth_chain(
	#[case] token_type: &str,
	#[case] expected_token_type: OAuthTokenType,
) {
	let auth = CrossAppAccessAuth::from_proto(
		proto::CrossAppAccessAuth {
			identity_provider: Some(proto::cross_app_access_auth::Endpoint {
				token_endpoint: Some(proto::BackendReference {
					kind: Some(proto::backend_reference::Kind::Backend(
						"default/idp".to_string(),
					)),
					..Default::default()
				}),
				token_endpoint_path: Some("/idp/token".to_string()),
				client_auth: Some(proto::OAuthClientAuth {
					client_id: "gateway-at-idp".to_string(),
					method: proto::o_auth_client_auth::Method::ClientSecretPost as i32,
					..Default::default()
				}),
				inline_policies: vec![],
			}),
			resource_authorization_server: Some(proto::cross_app_access_auth::Endpoint {
				token_endpoint: Some(proto::BackendReference {
					kind: Some(proto::backend_reference::Kind::Backend(
						"default/resource-as".to_string(),
					)),
					..Default::default()
				}),
				token_endpoint_path: Some("/resource/token".to_string()),
				client_auth: Some(proto::OAuthClientAuth {
					client_id: "gateway-at-resource".to_string(),
					method: proto::o_auth_client_auth::Method::ClientSecretPost as i32,
					..Default::default()
				}),
				inline_policies: vec![],
			}),
			audience: "https://resource.example.com".to_string(),
			resources: vec!["https://api.example.com".to_string()],
			scopes: vec!["read".to_string()],
			access_token_scopes: None,
			subject_token: Some(proto::cross_app_access_auth::SubjectToken {
				source: Some(proto::AuthorizationLocation {
					kind: Some(proto::authorization_location::Kind::Expression(
						"jwt.the_id_token".to_string(),
					)),
				}),
				token_type: token_type.to_string(),
			}),
			cache: None,
			translation_error: None,
		},
		&mut Diagnostics::default(),
	)
	.unwrap();

	let oauth = auth.oauth_token_exchange();
	assert_eq!(oauth.requested_token_type, Some(OAuthTokenType::IdJag));
	assert_eq!(oauth.subject_token.token_type, expected_token_type);
	assert!(matches!(
		&oauth.subject_token.source,
		AuthorizationLocation::Expression(expression)
			if expression.original_expression == "jwt.the_id_token"
	));
	assert_eq!(oauth.audiences, ["https://resource.example.com"]);
	assert_eq!(oauth.resources, ["https://api.example.com"]);
	let chained_exchange = oauth.chained_exchange.as_ref().expect("chained exchange");
	assert_eq!(chained_exchange.scopes, ["read"]);
	assert!(chained_exchange.resources.is_empty());
}

#[rstest]
#[case::absent(None, &["read"])]
#[case::empty(
	Some(proto::cross_app_access_auth::ScopeOverride { values: vec![] }),
	&[]
)]
#[case::override_scopes(
	Some(proto::cross_app_access_auth::ScopeOverride {
		values: vec!["backend.read".into()],
	}),
	&["backend.read"]
)]
fn cross_app_access_from_proto_resolves_access_token_scopes(
	#[case] access_token_scopes: Option<proto::cross_app_access_auth::ScopeOverride>,
	#[case] expected: &[&str],
) {
	let auth = CrossAppAccessAuth::from_proto(
		proto::CrossAppAccessAuth {
			identity_provider: Some(proto::cross_app_access_auth::Endpoint {
				token_endpoint: Some(proto::BackendReference {
					kind: Some(proto::backend_reference::Kind::Backend(
						"default/idp".into(),
					)),
					..Default::default()
				}),
				client_auth: Some(proto::OAuthClientAuth {
					client_id: "gateway-at-idp".into(),
					method: proto::o_auth_client_auth::Method::ClientSecretPost as i32,
					..Default::default()
				}),
				..Default::default()
			}),
			resource_authorization_server: Some(proto::cross_app_access_auth::Endpoint {
				token_endpoint: Some(proto::BackendReference {
					kind: Some(proto::backend_reference::Kind::Backend(
						"default/resource-as".into(),
					)),
					..Default::default()
				}),
				client_auth: Some(proto::OAuthClientAuth {
					client_id: "gateway-at-resource".into(),
					method: proto::o_auth_client_auth::Method::ClientSecretPost as i32,
					..Default::default()
				}),
				..Default::default()
			}),
			audience: "https://resource.example.com".into(),
			scopes: vec!["read".into()],
			access_token_scopes,
			..Default::default()
		},
		&mut Diagnostics::default(),
	)
	.unwrap();

	assert_eq!(
		auth
			.oauth_token_exchange()
			.chained_exchange
			.as_ref()
			.expect("chained exchange")
			.scopes,
		expected
	);
}

#[test]
fn cross_app_access_from_proto_rejects_malformed_subject_token_type() {
	let err = CrossAppAccessAuth::from_proto(
		proto::CrossAppAccessAuth {
			subject_token: Some(proto::cross_app_access_auth::SubjectToken {
				token_type: "https://".to_string(),
				..Default::default()
			}),
			..Default::default()
		},
		&mut Diagnostics::default(),
	)
	.unwrap_err();

	assert!(
		err
			.to_string()
			.contains("crossAppAccess.subjectToken.tokenType")
	);
}

#[test]
fn cross_app_access_from_proto_requires_token_endpoint() {
	let err = CrossAppAccessAuth::from_proto(
		proto::CrossAppAccessAuth {
			identity_provider: Some(proto::cross_app_access_auth::Endpoint {
				client_auth: Some(proto::OAuthClientAuth {
					client_id: "gateway-at-idp".to_string(),
					method: proto::o_auth_client_auth::Method::ClientSecretPost as i32,
					..Default::default()
				}),
				..Default::default()
			}),
			resource_authorization_server: Some(proto::cross_app_access_auth::Endpoint {
				token_endpoint: Some(proto::BackendReference {
					kind: Some(proto::backend_reference::Kind::Backend(
						"default/resource-as".to_string(),
					)),
					..Default::default()
				}),
				client_auth: Some(proto::OAuthClientAuth {
					client_id: "gateway-at-resource".to_string(),
					method: proto::o_auth_client_auth::Method::ClientSecretPost as i32,
					..Default::default()
				}),
				..Default::default()
			}),
			..Default::default()
		},
		&mut Diagnostics::default(),
	)
	.unwrap_err();

	assert!(matches!(err, ProtoError::MissingRequiredField));
}

#[rstest]
#[case::missing_token_type(
	json!({
		"access_token": "upstream-token",
		"issued_token_type": TOKEN_TYPE_ACCESS,
		"expires_in": 3600,
	}),
	"missing token_type"
)]
#[case::empty_access_token(
	json!({
		"access_token": "",
		"token_type": "Bearer",
		"issued_token_type": TOKEN_TYPE_ACCESS,
		"expires_in": 3600,
	}),
	"empty access_token"
)]
#[tokio::test]
async fn rejects_invalid_token_response(
	#[case] response_body: serde_json::Value,
	#[case] expected: &str,
) {
	let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(response_body)).await;
	let a = auth(endpoint(&mock));

	let err = fetch_token(
		&policy_client(),
		&a,
		exchange_req("subj", TOKEN_TYPE_ACCESS),
	)
	.await
	.unwrap_err();
	assert!(err.to_string().contains(expected), "got: {err}");
	assert_eq!(
		err
			.into_proxy_error()
			.into_response_with_grpc(false)
			.status(),
		::http::StatusCode::BAD_GATEWAY
	);
}

#[rstest]
#[case::issued_type_mismatch(
	OAuthGrantType::TokenExchange,
	Some(TOKEN_TYPE_JWT),
	TOKEN_TYPE_ACCESS,
	"expected"
)]
#[case::explicit_access_mismatch(
	OAuthGrantType::TokenExchange,
	Some(TOKEN_TYPE_ACCESS),
	TOKEN_TYPE_JWT,
	"expected"
)]
#[tokio::test]
async fn rejects_mismatched_issued_token_type(
	#[case] grant_type: OAuthGrantType,
	#[case] requested_token_type: Option<&str>,
	#[case] issued_token_type: &str,
	#[case] expected_err: &str,
) {
	let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(json!({
		"access_token": "t",
		"token_type": "Bearer",
		"issued_token_type": issued_token_type,
	})))
	.await;
	let a = OAuthTokenExchangeAuth {
		grant_type,
		requested_token_type: requested_token_type.map(token_type_from_urn),
		..base_auth(endpoint(&mock))
	};

	let err = fetch_token(
		&policy_client(),
		&a,
		exchange_req("subj", TOKEN_TYPE_ACCESS),
	)
	.await
	.unwrap_err();
	assert!(err.to_string().contains(expected_err), "got: {err}");
}

#[tokio::test]
async fn unset_requested_token_type_accepts_any_issued_type() {
	let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(json!({
		"access_token": "t",
		"token_type": "Bearer",
		"issued_token_type": TOKEN_TYPE_JWT,
	})))
	.await;
	let a = OAuthTokenExchangeAuth {
		grant_type: OAuthGrantType::TokenExchange,
		requested_token_type: None,
		..base_auth(endpoint(&mock))
	};

	let token = fetch_token(
		&policy_client(),
		&a,
		exchange_req("subj", TOKEN_TYPE_ACCESS),
	)
	.await
	.expect("unset requested_token_type should not validate issued_token_type");
	assert_eq!(token.expose_secret(), "t");

	let pairs = sent_form_params(&mock).await;
	assert!(
		!pairs.contains_key("requested_token_type"),
		"requested_token_type must be omitted when unset"
	);
}

#[tokio::test]
async fn unset_requested_token_type_accepts_response_without_issued_token_type() {
	let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(json!({
		"access_token": "t",
		"token_type": "Bearer",
	})))
	.await;
	let a = OAuthTokenExchangeAuth {
		grant_type: OAuthGrantType::TokenExchange,
		requested_token_type: None,
		..base_auth(endpoint(&mock))
	};

	let token = fetch_token(
		&policy_client(),
		&a,
		exchange_req("subj", TOKEN_TYPE_ACCESS),
	)
	.await
	.expect("unset requested_token_type should accept a missing issued_token_type");
	assert_eq!(token.expose_secret(), "t");
}

#[tokio::test]
async fn jwt_bearer_ignores_unexpected_issued_token_type() {
	let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(json!({
		"access_token": "t",
		"token_type": "Bearer",
		"issued_token_type": "urn:ietf:params:oauth:token-type:saml2",
	})))
	.await;
	let a = OAuthTokenExchangeAuth {
		grant_type: OAuthGrantType::JwtBearer,
		..base_auth(endpoint(&mock))
	};

	let token = fetch_token(
		&policy_client(),
		&a,
		exchange_req("subj", TOKEN_TYPE_ACCESS),
	)
	.await
	.expect("jwt-bearer response should not validate unneeded issued_token_type");
	assert_eq!(token.expose_secret(), "t");
}

#[rstest]
#[case(400, ::http::StatusCode::BAD_REQUEST)]
#[case(401, ::http::StatusCode::INTERNAL_SERVER_ERROR)]
#[case(403, ::http::StatusCode::INTERNAL_SERVER_ERROR)]
#[case(503, ::http::StatusCode::BAD_GATEWAY)]
#[tokio::test]
async fn maps_token_endpoint_status_to_proxy_status(
	#[case] status: u16,
	#[case] expected_proxy_status: ::http::StatusCode,
) {
	let response = ResponseTemplate::new(status)
		.set_body_string(r#"{"error":"invalid_grant","error_description":"provider diagnostic"}"#);
	let mock = mock_token_endpoint(response).await;
	let a = auth(endpoint(&mock));

	let err = fetch_token(
		&policy_client(),
		&a,
		exchange_req("subj", TOKEN_TYPE_ACCESS),
	)
	.await
	.unwrap_err();
	if status != 400 {
		let msg = err.to_string();
		assert!(msg.contains(&format!("token exchange returned status {status}")));
		assert!(!msg.contains("invalid_grant"), "got: {msg}");
		assert!(!msg.contains("provider diagnostic"), "got: {msg}");
	}
	assert_eq!(
		err
			.into_proxy_error()
			.into_response_with_grpc(false)
			.status(),
		expected_proxy_status
	);
}

#[tokio::test]
async fn invalid_token_endpoint_backend_is_local_failure() {
	let a = auth(Arc::new(SimpleBackendReference::Invalid));
	let err = fetch_token(
		&policy_client(),
		&a,
		exchange_req("subj", TOKEN_TYPE_ACCESS),
	)
	.await
	.unwrap_err();
	let FetchError::Backend(BackendAuthError::Local(source)) = &err else {
		panic!("expected local failure, got: {err:?}");
	};
	assert!(source.downcast_ref::<ProxyError>().is_some());

	assert_eq!(
		err
			.into_proxy_error()
			.into_response_with_grpc(false)
			.status(),
		::http::StatusCode::INTERNAL_SERVER_ERROR
	);
}

#[tokio::test]
async fn appends_additional_params() {
	let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(token_body())).await;
	let a = auth(endpoint(&mock));
	let req = ExchangeRequest {
		subject_token: "subj".to_string().into(),
		subject_token_type: OAuthTokenType::AccessToken,
		actor: None,
		extra_params: vec![
			("vendor_id".into(), "v1".into()),
			("org".into(), "o2".into()),
		],
		chained_extra_params: vec![],
	};

	fetch_token(&policy_client(), &a, req).await.unwrap();

	let pairs = sent_form_params(&mock).await;
	assert_eq!(pairs["vendor_id"], "v1");
	assert_eq!(pairs["org"], "o2");
}

#[test]
fn evaluates_additional_params() {
	let (expr, err) = cel::Expression::new_permissive("\"static-value\"".to_string());
	assert!(err.is_none(), "{err:?}");
	let a = OAuthTokenExchangeAuth {
		additional_params: BTreeMap::from([("p".to_string(), Arc::new(expr))]),
		..base_auth(Arc::new(SimpleBackendReference::Invalid))
	};
	let req = ::http::Request::builder()
		.method(::http::Method::GET)
		.uri("http://example/")
		.body(Body::empty())
		.unwrap();

	let params = a.evaluate_additional_params(&req).unwrap();
	assert_eq!(params, vec![("p".to_string(), "static-value".to_string())]);
}

#[test]
fn rejects_reserved_additional_param() {
	let proto = proto::OAuthTokenExchange {
		additional_params: std::collections::HashMap::from([(
			"client_assertion".to_string(),
			"x".to_string(),
		)]),
		..Default::default()
	};
	let err = OAuthTokenExchangeAuth::from_proto(proto, &mut Diagnostics::default()).unwrap_err();
	assert!(
		matches!(err, ProtoError::Generic(ref m) if m.contains("reserved")),
		"got: {err:?}"
	);
}

#[test]
fn invalid_cel_additional_param_parses_permissively() {
	let proto = proto::OAuthTokenExchange {
		additional_params: HashMap::from([("p".to_string(), "((".to_string())]),
		..Default::default()
	};
	// Like the rest of the xDS path, a bad CEL expression is parsed permissively:
	// conversion succeeds and the expression fails when evaluated at request time
	// instead of rejecting the whole config push.
	let auth = OAuthTokenExchangeAuth::from_proto(proto, &mut Diagnostics::default()).unwrap();
	assert!(
		auth
			.evaluate_additional_params(&incoming_request())
			.is_err()
	);
}

fn assert_load_err(auth: OAuthTokenExchangeAuth, expected: &str) {
	let err = auth
		.validate_load()
		.expect_err("invalid local config should fail validation");
	assert!(
		err.contains(expected),
		"expected error containing {expected:?}, got {err:?}"
	);
}

#[rstest]
#[case::token_endpoint_path(
	OAuthTokenExchangeAuth {
		path: "token".into(),
		..base_auth(Arc::new(SimpleBackendReference::Invalid))
	},
	"must start with /"
)]
#[case::jwt_bearer_actor_token(
	OAuthTokenExchangeAuth {
		grant_type: OAuthGrantType::JwtBearer,
		actor_token: Some(ActorTokenSpec {
			source: AuthorizationLocation::default(),
			token_type: OAuthTokenType::default(),
			enforce_may_act: false,
		}),
		..base_auth(Arc::new(SimpleBackendReference::Invalid))
	},
	"actor_token"
)]
#[case::enforce_may_act_non_jwt_actor_token(
	OAuthTokenExchangeAuth {
		actor_token: Some(ActorTokenSpec {
			source: AuthorizationLocation::Header {
				name: ::http::HeaderName::from_static("x-actor-token"),
				prefix: None,
			},
			token_type: OAuthTokenType::AccessToken,
			enforce_may_act: true,
		}),
		..base_auth(Arc::new(SimpleBackendReference::Invalid))
	},
	"requires actor_token.token_type"
)]
#[case::basic_without_secret(
	OAuthTokenExchangeAuth {
		client_auth: Some(OAuthClientAuth {
			client_id: "gateway-client".into(),
			method: OAuthClientAuthMethod::ClientSecretBasic {
				client_secret: "".into(),
			},
		}),
		..base_auth(Arc::new(SimpleBackendReference::Invalid))
	},
	"client_secret"
)]
#[case::empty_client_id(
	OAuthTokenExchangeAuth {
		client_auth: Some(OAuthClientAuth {
			client_id: String::new(),
			method: OAuthClientAuthMethod::ClientSecretPost {
				client_secret: Some("secret".into()),
			},
		}),
		..base_auth(Arc::new(SimpleBackendReference::Invalid))
	},
	"client_id"
)]
#[case::empty_client_secret(
	OAuthTokenExchangeAuth {
		client_auth: Some(OAuthClientAuth {
			client_id: "gateway-client".into(),
			method: OAuthClientAuthMethod::ClientSecretPost {
				client_secret: Some("".into()),
			},
		}),
		..base_auth(Arc::new(SimpleBackendReference::Invalid))
	},
	"client_secret"
)]
#[case::reserved_additional_param(
	OAuthTokenExchangeAuth {
		additional_params: BTreeMap::from([(
			"scope".into(),
			Arc::new(cel::Expression::new_strict(r#""read""#).unwrap()),
		)]),
		..base_auth(Arc::new(SimpleBackendReference::Invalid))
	},
	"reserved"
)]
#[case::plain_oauth_id_jag(
	OAuthTokenExchangeAuth {
		requested_token_type: Some(OAuthTokenType::IdJag),
		audiences: vec!["https://resource-as.example".into()],
		..base_auth(Arc::new(SimpleBackendReference::Invalid))
	},
	"backendAuth.crossAppAccess"
)]
#[case::expression_output_location(
	OAuthTokenExchangeAuth {
		authorization_location: AuthorizationLocation::Expression(Arc::new(cel::Expression::new_strict(r#""token""#).unwrap())),
		..base_auth(Arc::new(SimpleBackendReference::Invalid))
	},
	"credential extraction"
)]
#[test]
fn validate_load_rejects_invalid_local_config(
	#[case] auth: OAuthTokenExchangeAuth,
	#[case] expected: &str,
) {
	assert_load_err(auth, expected);
}

#[test]
fn accepts_supported_requested_token_types_from_proto() {
	for token_type in [TOKEN_TYPE_ACCESS, TOKEN_TYPE_JWT, TOKEN_TYPE_ID] {
		let auth = OAuthTokenExchangeAuth::from_proto(
			proto::OAuthTokenExchange {
				requested_token_type: Some(token_type.to_string()),
				..Default::default()
			},
			&mut Diagnostics::default(),
		)
		.unwrap();
		assert_eq!(
			auth.requested_token_type,
			Some(token_type_from_urn(token_type))
		);
	}
}

#[test]
fn private_key_jwt_client_auth_from_proto() {
	let auth = OAuthClientAuth::try_from(proto::OAuthClientAuth {
		client_id: "gateway-client".to_string(),
		method: proto::o_auth_client_auth::Method::PrivateKeyJwt as i32,
		private_key_jwt: Some(proto::o_auth_client_auth::PrivateKeyJwt {
			signing_key: TEST_EC_PRIVATE_KEY_PEM.to_string(),
			certificate: TEST_EC_CERT_PEM.to_string(),
			certificate_header: proto::o_auth_client_auth::private_key_jwt::CertificateHeader::X5c as i32,
			alg: proto::JwtSigningAlg::Es256 as i32,
			kid: Some("kid-1".to_string()),
			assertion_audience: "https://issuer.example/token".to_string(),
		}),
		..Default::default()
	})
	.unwrap();

	assert_eq!(auth.client_id, "gateway-client");
	match auth.method {
		OAuthClientAuthMethod::PrivateKeyJwt(private_key) => {
			let serialized = serde_json::to_value(private_key).unwrap();
			assert_eq!(serialized["alg"].as_str(), Some("ES256"));
			assert_eq!(serialized["kid"].as_str(), Some("kid-1"));
			assert_eq!(serialized["x5c"], json!([TEST_EC_CERT_DER_BASE64]));
			assert_eq!(
				serialized["assertionAudience"].as_str(),
				Some("https://issuer.example/token")
			);
		},
		other => panic!("expected privateKeyJwt client auth, got {other:?}"),
	}
}

#[test]
fn private_key_jwt_serialization_omits_unset_optional_headers() {
	let private_key = PrivateKeyJwt::try_from(RawPrivateKeyJwt {
		signing_key: SecretString::from(TEST_EC_PRIVATE_KEY_PEM),
		certificate: None,
		certificate_header: None,
		alg: JwtSigningAlg::Es256,
		kid: None,
		assertion_audience: "https://issuer.example/token".into(),
	})
	.unwrap();

	let serialized = serde_json::to_value(private_key).unwrap();
	assert!(serialized.get("kid").is_none());
	assert!(serialized.get("x5c").is_none());
	assert!(serialized.get("x5t#S256").is_none());
}

#[rstest]
#[case::unsupported_requested_token_type(
	proto::OAuthTokenExchange {
		requested_token_type: Some("urn:ietf:params:oauth:token-type:saml2".to_string()),
		..Default::default()
	},
	"unsupported requested_token_type"
)]
#[case::id_jag_unsupported_over_xds(
	proto::OAuthTokenExchange {
		requested_token_type: Some(TOKEN_TYPE_ID_JAG.to_string()),
		..Default::default()
	},
	"only supported by local backendAuth.crossAppAccess"
)]
#[case::invalid_subject_token_type(
	proto::OAuthTokenExchange {
		subject_token: Some(proto::o_auth_token_exchange::TokenSpec {
			token_type: "not a uri".to_string(),
			..Default::default()
		}),
		..Default::default()
	},
	"unsupported subject_token.token_type"
)]
#[case::non_slash_token_endpoint_path(
	proto::OAuthTokenExchange {
		token_endpoint_path: Some("noslash".to_string()),
		..Default::default()
	},
	"must start with /"
)]
#[case::empty_client_id(
	proto::OAuthTokenExchange {
		client_auth: Some(proto::OAuthClientAuth {
			client_id: String::new(),
			client_secret: Some("s".to_string()),
			method: proto::o_auth_client_auth::Method::ClientSecretPost as i32,
			..Default::default()
		}),
		..Default::default()
	},
	"client_id"
)]
#[case::empty_client_secret(
	proto::OAuthTokenExchange {
		client_auth: Some(proto::OAuthClientAuth {
			client_id: "gateway-client".to_string(),
			client_secret: Some(String::new()),
			method: proto::o_auth_client_auth::Method::ClientSecretPost as i32,
			..Default::default()
		}),
		..Default::default()
	},
	"client_secret"
)]
#[case::private_key_jwt_missing_settings(
	proto::OAuthTokenExchange {
		client_auth: Some(proto::OAuthClientAuth {
			client_id: "gateway-client".to_string(),
			method: proto::o_auth_client_auth::Method::PrivateKeyJwt as i32,
			..Default::default()
		}),
		..Default::default()
	},
	"private_key_jwt settings are required"
)]
#[case::private_key_jwt_with_client_secret(
	proto::OAuthTokenExchange {
		client_auth: Some(proto::OAuthClientAuth {
			client_id: "gateway-client".to_string(),
			client_secret: Some("secret".to_string()),
			method: proto::o_auth_client_auth::Method::PrivateKeyJwt as i32,
			private_key_jwt: Some(proto::o_auth_client_auth::PrivateKeyJwt {
				signing_key: TEST_EC_PRIVATE_KEY_PEM.to_string(),
				alg: proto::JwtSigningAlg::Es256 as i32,
				assertion_audience: "https://issuer.example/token".to_string(),
				..Default::default()
			}),
		}),
		..Default::default()
	},
	"must not set client_secret"
)]
#[case::private_key_jwt_settings_with_secret_method(
	proto::OAuthTokenExchange {
		client_auth: Some(proto::OAuthClientAuth {
			client_id: "gateway-client".to_string(),
			client_secret: Some("secret".to_string()),
			method: proto::o_auth_client_auth::Method::ClientSecretPost as i32,
			private_key_jwt: Some(proto::o_auth_client_auth::PrivateKeyJwt {
				signing_key: TEST_EC_PRIVATE_KEY_PEM.to_string(),
				alg: proto::JwtSigningAlg::Es256 as i32,
				assertion_audience: "https://issuer.example/token".to_string(),
				..Default::default()
			}),
		}),
		..Default::default()
	},
	"requires the PRIVATE_KEY_JWT method"
)]
#[case::private_key_jwt_certificate_without_header(
	proto::OAuthTokenExchange {
		client_auth: Some(proto::OAuthClientAuth {
			client_id: "gateway-client".to_string(),
			method: proto::o_auth_client_auth::Method::PrivateKeyJwt as i32,
			private_key_jwt: Some(proto::o_auth_client_auth::PrivateKeyJwt {
				signing_key: TEST_EC_PRIVATE_KEY_PEM.to_string(),
				certificate: TEST_EC_CERT_PEM.to_string(),
				alg: proto::JwtSigningAlg::Es256 as i32,
				assertion_audience: "https://issuer.example/token".to_string(),
				..Default::default()
			}),
			..Default::default()
		}),
		..Default::default()
	},
	"certificate_header is required when certificate is set"
)]
#[case::jwt_bearer_actor_token(
	proto::OAuthTokenExchange {
		grant_type: proto::o_auth_token_exchange::GrantType::JwtBearer as i32,
		actor_token: Some(proto::o_auth_token_exchange::ActorToken::default()),
		..Default::default()
	},
	"actor_token"
)]
#[case::actor_token_without_source(
	proto::OAuthTokenExchange {
		actor_token: Some(proto::o_auth_token_exchange::ActorToken::default()),
		..Default::default()
	},
	"actor_token.source"
)]
#[case::enforce_may_act_non_jwt_actor_token(
	proto::OAuthTokenExchange {
		actor_token: Some(proto::o_auth_token_exchange::ActorToken {
			source: Some(proto::AuthorizationLocation {
				kind: Some(proto::authorization_location::Kind::Header(
					proto::authorization_location::Header {
						name: "x-actor-token".to_string(),
						prefix: None,
					},
				)),
			}),
			token_type: TOKEN_TYPE_ACCESS.to_string(),
			enforce_may_act: true,
		}),
		..Default::default()
	},
	"requires actor_token.token_type"
)]
#[case::expression_output_location(
	proto::OAuthTokenExchange {
		authorization_location: Some(proto::AuthorizationLocation {
			kind: Some(proto::authorization_location::Kind::Expression(
				"foo".to_string(),
			)),
		}),
		..Default::default()
	},
	"credential extraction"
)]
#[test]
fn rejects_invalid_proto_config(#[case] proto: proto::OAuthTokenExchange, #[case] expected: &str) {
	assert_proto_err_contains(proto, expected);
}

#[test]
fn disabled_cache_from_proto_disables_storage() {
	let cfg = token_cache_config_from_proto(Some(proto::o_auth_token_exchange::TokenCache {
		in_memory: Some(proto::o_auth_token_exchange::token_cache::InMemory {
			max_entries: Some(0),
			default_ttl: None,
		}),
	}))
	.unwrap();

	assert!(cfg.into_cache().is_none());

	let auth = OAuthTokenExchangeAuth::from_proto(
		proto::OAuthTokenExchange {
			cache: Some(proto::o_auth_token_exchange::TokenCache {
				in_memory: Some(proto::o_auth_token_exchange::token_cache::InMemory {
					max_entries: Some(0),
					default_ttl: None,
				}),
			}),
			..Default::default()
		},
		&mut Diagnostics::default(),
	)
	.unwrap();

	assert!(auth.cache.is_none());
}

#[test]
fn cache_from_proto_defaults_to_in_memory_cache() {
	let cfg = token_cache_config_from_proto(None).unwrap();

	assert_eq!(cfg.max_entries, None);
	assert_eq!(cfg.default_ttl, None);
}

#[test]
fn in_memory_cache_from_proto_uses_default_ttl_and_capacity_defaults() {
	let cfg = token_cache_config_from_proto(Some(proto::o_auth_token_exchange::TokenCache {
		in_memory: Some(proto::o_auth_token_exchange::token_cache::InMemory {
			max_entries: None,
			default_ttl: Some(prost_types::Duration {
				seconds: 42,
				nanos: 0,
			}),
		}),
	}))
	.unwrap();

	assert_eq!(cfg.max_entries, None);
	assert_eq!(cfg.default_ttl, Some(Duration::from_secs(42)));
}

#[test]
fn in_memory_cache_from_proto_uses_default_ttl_for_negative_default_ttl() {
	let cfg = token_cache_config_from_proto(Some(proto::o_auth_token_exchange::TokenCache {
		in_memory: Some(proto::o_auth_token_exchange::token_cache::InMemory {
			max_entries: None,
			default_ttl: Some(prost_types::Duration {
				seconds: -1,
				nanos: 0,
			}),
		}),
	}))
	.unwrap();

	assert_eq!(cfg.default_ttl, None);
}

#[test]
fn in_memory_cache_from_proto_accepts_large_default_ttl() {
	let cfg = token_cache_config_from_proto(Some(proto::o_auth_token_exchange::TokenCache {
		in_memory: Some(proto::o_auth_token_exchange::token_cache::InMemory {
			max_entries: None,
			default_ttl: Some(prost_types::Duration {
				seconds: i64::MAX,
				nanos: 999_999_999,
			}),
		}),
	}))
	.unwrap();

	assert_eq!(
		cfg.default_ttl,
		Some(Duration::from_secs(i64::MAX as u64) + Duration::from_nanos(999_999_999))
	);
}

#[rstest]
#[case(TOKEN_TYPE_ACCESS, true)]
#[case(TOKEN_TYPE_JWT, true)]
#[case(TOKEN_TYPE_ID, true)]
#[case("urn:ietf:params:oauth:token-type:saml2", true)]
#[case("urn:company:domain:human", true)]
#[case("not a uri", false)]
#[case("https://tokens.example/custom#fragment", false)]
fn oauth_token_type_from_urn_cases(#[case] token_type: &str, #[case] expected: bool) {
	assert_eq!(OAuthTokenType::from_urn(token_type).is_some(), expected);
}

#[tokio::test]
async fn sends_actor_token() {
	let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(token_body())).await;
	let a = auth(endpoint(&mock));
	let req = ExchangeRequest {
		subject_token: "subj".to_string().into(),
		subject_token_type: OAuthTokenType::AccessToken,
		actor: Some(("actor-tok".to_string().into(), OAuthTokenType::Jwt)),
		extra_params: vec![],
		chained_extra_params: vec![],
	};

	fetch_token(&policy_client(), &a, req).await.unwrap();

	let pairs = sent_form_params(&mock).await;
	assert_eq!(pairs["actor_token"], "actor-tok");
	assert_eq!(pairs["actor_token_type"], TOKEN_TYPE_JWT);
}

fn actor_token_with_header(enforce_may_act: bool) -> ActorTokenSpec {
	ActorTokenSpec {
		source: AuthorizationLocation::Header {
			name: ::http::HeaderName::from_static("x-actor-token"),
			prefix: None,
		},
		token_type: OAuthTokenType::Jwt,
		enforce_may_act,
	}
}

#[test]
fn actor_token_does_not_fallback_to_subject_claims() {
	let subject = "subject-token";
	let mut req = incoming_request();
	req
		.extensions_mut()
		.insert(claims_with_may_act(subject, json!({"sub": "actor-a"})));

	let err = actor_token_from_request(&actor_token_with_header(false), &req, subject).unwrap_err();
	assert!(matches!(err, ProxyError::InvalidRequest));
}

fn request_with_actor_header(subject: &str, actor: &str) -> crate::http::Request {
	::http::Request::builder()
		.method(::http::Method::GET)
		.uri("http://upstream/")
		.header(::http::header::AUTHORIZATION, format!("Bearer {subject}"))
		.header("x-actor-token", actor)
		.body(Body::empty())
		.unwrap()
}

fn backend_auth_requiring_may_act(mock: &MockServer) -> crate::http::auth::BackendAuth {
	let a = OAuthTokenExchangeAuth {
		actor_token: Some(actor_token_with_header(true)),
		..auth(endpoint(mock))
	};
	crate::http::auth::BackendAuth::new(crate::http::auth::BackendAuthKind::OAuthTokenExchange(
		Box::new(a),
	))
}

#[test]
fn actor_token_authorization_from_proto() {
	let proto = proto::OAuthTokenExchange {
		actor_token: Some(proto::o_auth_token_exchange::ActorToken {
			source: Some(proto::AuthorizationLocation {
				kind: Some(proto::authorization_location::Kind::Header(
					proto::authorization_location::Header {
						name: "x-actor-token".to_string(),
						prefix: None,
					},
				)),
			}),
			enforce_may_act: true,
			token_type: TOKEN_TYPE_JWT.to_string(),
		}),
		..Default::default()
	};
	let auth = OAuthTokenExchangeAuth::from_proto(proto, &mut Diagnostics::default()).unwrap();
	assert!(auth.actor_token.unwrap().enforce_may_act);
}

#[rstest]
#[case::exact_match(json!({"sub": "actor-a"}), "actor-a", true)]
#[case::actor_in_allowed_list(json!({"sub": ["actor-a", "actor-b"]}), "actor-b", true)]
#[case::actor_not_allowed(json!({"sub": "actor-a"}), "actor-b", false)]
#[case::non_object_may_act_claim(json!("actor-a"), "actor-a", false)]
#[tokio::test]
async fn enforce_may_act_checks_validated_subject_claims(
	#[case] may_act: serde_json::Value,
	#[case] actor_sub: &str,
	#[case] expect_authorized: bool,
) {
	let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(token_body())).await;
	let backend_auth = backend_auth_requiring_may_act(&mock);

	let subject = jwt_with_claims(&json!({"sub": "subject-a"}));
	let actor = jwt_with_claims(&json!({"sub": actor_sub}));
	let mut req = request_with_actor_header(&subject, &actor);
	req
		.extensions_mut()
		.insert(claims_with_may_act(&subject, may_act));

	let result =
		crate::http::auth::apply_backend_auth(&backend_info(), &backend_auth, &mut req).await;
	if expect_authorized {
		result.unwrap();
	} else {
		assert!(matches!(
			result.unwrap_err(),
			ProxyError::AuthorizationFailed
		));
		assert!(mock.received_requests().await.unwrap().is_empty());
	}
}

#[tokio::test]
async fn enforce_may_act_ignores_validated_claims_for_a_different_subject_token() {
	let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(token_body())).await;
	let backend_auth = backend_auth_requiring_may_act(&mock);

	let subject = jwt_with_claims(&json!({"may_act": {"sub": "actor-a"}}));
	let actor = jwt_with_claims(&json!({"sub": "actor-b"}));
	let mut req = request_with_actor_header(&subject, &actor);
	req.extensions_mut().insert(claims_with_may_act(
		"some-other-subject",
		json!({"sub": "actor-b"}),
	));

	let err = crate::http::auth::apply_backend_auth(&backend_info(), &backend_auth, &mut req)
		.await
		.unwrap_err();
	assert!(matches!(err, ProxyError::AuthorizationFailed));
	assert!(mock.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn enforce_may_act_falls_back_to_unvalidated_subject_token_without_jwt_policy() {
	let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(token_body())).await;
	let backend_auth = backend_auth_requiring_may_act(&mock);

	let subject = jwt_with_claims(&json!({"may_act": {"sub": "actor-a"}}));
	let mut req = request_with_actor_header(&subject, &jwt_with_claims(&json!({"sub": "actor-a"})));

	crate::http::auth::apply_backend_auth(&backend_info(), &backend_auth, &mut req)
		.await
		.unwrap();
}

#[tokio::test]
async fn rejects_na_token_type_as_non_bearer() {
	let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(json!({
		"access_token": "delegated-token",
		"token_type": "N_A",
		"issued_token_type": TOKEN_TYPE_ACCESS,
	})))
	.await;
	let a = auth(endpoint(&mock));

	let err = fetch_token(
		&policy_client(),
		&a,
		exchange_req("subj", TOKEN_TYPE_ACCESS),
	)
	.await
	.unwrap_err();
	// The value the endpoint sent is not repeated: it could be a credential.
	let err = err.to_string();
	assert!(err.contains("unsupported token_type"), "{err}");
	assert!(!err.contains("N_A"), "{err}");
}

#[test]
fn subject_token_source_and_type_from_proto() {
	let proto = proto::OAuthTokenExchange {
		subject_token: Some(proto::o_auth_token_exchange::TokenSpec {
			source: Some(proto::AuthorizationLocation {
				kind: Some(proto::authorization_location::Kind::Header(
					proto::authorization_location::Header {
						name: "x-subject".to_string(),
						prefix: None,
					},
				)),
			}),
			token_type: String::new(),
		}),
		..Default::default()
	};
	let auth = OAuthTokenExchangeAuth::from_proto(proto, &mut Diagnostics::default()).unwrap();
	assert!(
		matches!(&auth.subject_token.source, AuthorizationLocation::Header { name, .. } if name.as_str() == "x-subject")
	);
	// Empty proto token_type defaults to access_token.
	assert_eq!(auth.subject_token.token_type, OAuthTokenType::AccessToken);
}

#[test]
fn authorization_location_from_proto() {
	let proto = proto::OAuthTokenExchange {
		authorization_location: Some(proto::AuthorizationLocation {
			kind: Some(proto::authorization_location::Kind::Header(
				proto::authorization_location::Header {
					name: "x-upstream-auth".to_string(),
					prefix: None,
				},
			)),
		}),
		..Default::default()
	};
	let auth = OAuthTokenExchangeAuth::from_proto(proto, &mut Diagnostics::default()).unwrap();
	assert!(matches!(
		auth.authorization_location,
		AuthorizationLocation::Header { ref name, .. } if name.as_str() == "x-upstream-auth"
	));
}

#[test]
fn query_parameter_authorization_location_from_proto() {
	let proto = proto::OAuthTokenExchange {
		authorization_location: Some(proto::AuthorizationLocation {
			kind: Some(proto::authorization_location::Kind::QueryParameter(
				proto::authorization_location::QueryParameter {
					name: "access_token".to_string(),
				},
			)),
		}),
		..Default::default()
	};
	let auth = OAuthTokenExchangeAuth::from_proto(proto, &mut Diagnostics::default()).unwrap();
	assert!(matches!(
		auth.authorization_location,
		AuthorizationLocation::QueryParameter { ref name } if name.as_str() == "access_token"
	));
}

#[tokio::test]
async fn dispatch_inserts_default_bearer_and_marks_explicit() {
	let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(token_body())).await;
	let backend_auth = crate::http::auth::BackendAuth::new(
		crate::http::auth::BackendAuthKind::OAuthTokenExchange(Box::new(auth(endpoint(&mock)))),
	);
	let mut req = incoming_request();

	crate::http::auth::apply_backend_auth(&backend_info(), &backend_auth, &mut req)
		.await
		.unwrap();

	let hv = req
		.headers()
		.get(::http::header::AUTHORIZATION)
		.unwrap()
		.to_str()
		.unwrap();
	assert_eq!(hv, "Bearer upstream-token");
	let applied = req
		.extensions()
		.get::<crate::http::auth::AppliedBackendAuthLocation>()
		.unwrap();
	assert!(applied.explicit, "oauth output must be marked explicit");
}

#[tokio::test]
async fn dispatch_uses_configured_output_location_and_marks_explicit() {
	let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(token_body())).await;
	let a = OAuthTokenExchangeAuth {
		authorization_location: AuthorizationLocation::Header {
			name: ::http::HeaderName::from_static("x-upstream-auth"),
			prefix: None,
		},
		..auth(endpoint(&mock))
	};
	let backend_auth = crate::http::auth::BackendAuth::new(
		crate::http::auth::BackendAuthKind::OAuthTokenExchange(Box::new(a)),
	);
	let mut req = incoming_request();

	crate::http::auth::apply_backend_auth(&backend_info(), &backend_auth, &mut req)
		.await
		.unwrap();

	let hv = req
		.headers()
		.get("x-upstream-auth")
		.unwrap()
		.to_str()
		.unwrap();
	assert_eq!(hv, "upstream-token");
	let applied = req
		.extensions()
		.get::<crate::http::auth::AppliedBackendAuthLocation>()
		.unwrap();
	assert!(
		applied.explicit,
		"configured location must be marked explicit"
	);
}

#[test]
fn classifies_exchanged_token_insertion_failures() {
	let cases = [
		(
			AuthorizationLocation::default(),
			"invalid\ntoken",
			true,
			::http::StatusCode::BAD_GATEWAY,
		),
		(
			AuthorizationLocation::Header {
				name: ::http::HeaderName::from_static("x-upstream-auth"),
				prefix: Some("invalid\n".into()),
			},
			"upstream-token",
			false,
			::http::StatusCode::INTERNAL_SERVER_ERROR,
		),
	];

	for (authorization_location, access_token, expect_provider, expected_status) in cases {
		let a = OAuthTokenExchangeAuth {
			authorization_location,
			..base_auth(Arc::new(SimpleBackendReference::Invalid))
		};
		let mut req = incoming_request();
		let err = a
			.insert_exchanged_token(&mut req, access_token)
			.expect_err("invalid exchanged-token insertion must fail");
		let is_provider = match &err {
			crate::proxy::ProxyError::BackendAuthenticationFailed(
				crate::http::auth::BackendAuthError::CredentialProvider(_),
			) => true,
			crate::proxy::ProxyError::BackendAuthenticationFailed(
				crate::http::auth::BackendAuthError::Local(_),
			) => false,
			other => panic!("unexpected error: {other:?}"),
		};
		assert_eq!(is_provider, expect_provider);
		assert_eq!(err.into_response_with_grpc(false).status(), expected_status);
	}
}

#[tokio::test]
async fn dispatch_supports_query_parameter_output_location() {
	let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(token_body())).await;
	let a = OAuthTokenExchangeAuth {
		authorization_location: AuthorizationLocation::QueryParameter {
			name: "access_token".into(),
		},
		..auth(endpoint(&mock))
	};
	let backend_auth = crate::http::auth::BackendAuth::new(
		crate::http::auth::BackendAuthKind::OAuthTokenExchange(Box::new(a)),
	);
	let mut req = incoming_request();

	crate::http::auth::apply_backend_auth(&backend_info(), &backend_auth, &mut req)
		.await
		.unwrap();

	assert!(req.headers().get(::http::header::AUTHORIZATION).is_none());
	assert_eq!(req.uri().query(), Some("access_token=upstream-token"));
	let applied = req
		.extensions()
		.get::<crate::http::auth::AppliedBackendAuthLocation>()
		.unwrap();
	assert!(applied.explicit, "query output must be marked explicit");
}

#[tokio::test]
async fn dispatch_removes_input_token_locations_before_inserting_output() {
	let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(token_body())).await;
	let a = OAuthTokenExchangeAuth {
		actor_token: Some(ActorTokenSpec {
			source: AuthorizationLocation::Header {
				name: ::http::HeaderName::from_static("x-actor-token"),
				prefix: None,
			},
			token_type: OAuthTokenType::Jwt,
			enforce_may_act: false,
		}),
		authorization_location: AuthorizationLocation::Header {
			name: ::http::HeaderName::from_static("x-upstream-auth"),
			prefix: None,
		},
		..auth(endpoint(&mock))
	};
	let backend_auth = crate::http::auth::BackendAuth::new(
		crate::http::auth::BackendAuthKind::OAuthTokenExchange(Box::new(a)),
	);
	let mut req = ::http::Request::builder()
		.method(::http::Method::GET)
		.uri("http://upstream/")
		.header(::http::header::AUTHORIZATION, "Bearer subj")
		.header("x-actor-token", "actor")
		.body(Body::empty())
		.unwrap();

	crate::http::auth::apply_backend_auth(&backend_info(), &backend_auth, &mut req)
		.await
		.unwrap();

	assert!(req.headers().get(::http::header::AUTHORIZATION).is_none());
	assert!(req.headers().get("x-actor-token").is_none());
	assert_eq!(
		req
			.headers()
			.get("x-upstream-auth")
			.unwrap()
			.to_str()
			.unwrap(),
		"upstream-token"
	);
}

#[rstest]
#[case::past(|now| Some(json!(now - 30)), true)]
#[case::past_fractional(|now| Some(json!(now as f64 - 30.5)), true)]
#[case::exactly_now(|now| Some(json!(now)), true)]
#[case::future(|now| Some(json!(now + 600)), false)]
#[case::future_fractional(|now| Some(json!(now as f64 + 600.5)), false)]
#[case::missing_exp(|_| None, false)]
#[case::nonnumeric_exp(|_| Some(json!("expired")), false)]
fn rejects_only_expired_jwt_subject_tokens(
	#[case] exp: fn(u64) -> Option<serde_json::Value>,
	#[case] rejected: bool,
) {
	let auth = auth(Arc::new(SimpleBackendReference::Invalid));
	let mut req = incoming_request();
	let mut payload = serde_json::Map::new();
	if let Some(exp) = exp(jsonwebtoken::get_current_timestamp()) {
		payload.insert("exp".into(), exp);
	}
	let token =
		crate::http::jwt::tests::build_signed_token_with_payload("untrusted-key", payload.into());
	req.headers_mut().insert(
		::http::header::AUTHORIZATION,
		format!("Bearer {token}").parse().unwrap(),
	);
	let result = auth.build_exchange_request(&req);
	if rejected {
		assert!(matches!(result, Err(ProxyError::JwtAuthenticationFailure(
			crate::http::jwt::TokenError::Invalid(ref error)))
			if *error.kind() == jsonwebtoken::errors::ErrorKind::ExpiredSignature));
	} else {
		assert!(result.is_ok());
	}
}

#[test]
fn allows_opaque_subject_token() {
	let auth = auth(Arc::new(SimpleBackendReference::Invalid));
	assert!(auth.build_exchange_request(&incoming_request()).is_ok());
}

#[tokio::test]
async fn workload_identity_exchanges_json_for_each_provider() {
	for (grant, field, extra) in [
		(
			OAuthGrantType::TokenExchange,
			"subject_token",
			json!({"identity_provider_id": "idp-alpha", "service_account_id": "svc-alpha"}),
		),
		(
			OAuthGrantType::JwtBearer,
			"assertion",
			json!({
				"federation_rule_id": "fdrl_alpha",
				"organization_id": "org-alpha",
				"workspace_id": "wrkspc_alpha",
			}),
		),
	] {
		let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(token_body())).await;
		let mut a = base_auth(endpoint(&mock));
		a.grant_type = grant;
		a.request_encoding = TokenRequestEncoding::Json;
		let mut request = exchange_req("identity-jwt", TOKEN_TYPE_JWT);
		request.extra_params = extra
			.as_object()
			.unwrap()
			.iter()
			.map(|(key, value)| (key.clone(), value.as_str().unwrap().to_string()))
			.collect();
		fetch_token(&policy_client(), &a, request).await.unwrap();
		let sent = mock.received_requests().await.unwrap();
		assert_eq!(sent[0].headers["content-type"], "application/json");
		assert!(!sent[0].headers.contains_key("authorization"));
		let body: serde_json::Value = serde_json::from_slice(&sent[0].body).unwrap();
		assert_eq!(body[field], "identity-jwt");
		for (key, value) in extra.as_object().unwrap() {
			assert_eq!(&body[key], value);
		}
		if grant == OAuthGrantType::TokenExchange {
			assert_eq!(body["grant_type"], GRANT_TYPE_TOKEN_EXCHANGE);
			assert_eq!(body["subject_token_type"], TOKEN_TYPE_JWT);
		} else {
			assert_eq!(body["grant_type"], GRANT_TYPE_JWT_BEARER);
			assert!(body.get("subject_token_type").is_none());
		}
	}
}

#[tokio::test]
async fn workload_identity_file_rotates_and_never_uses_request_fallback() {
	let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(token_body())).await;
	let file = tempfile::NamedTempFile::new().unwrap();
	let mut a = base_auth(endpoint(&mock));
	a.subject_token_file = Some(file.path().to_path_buf());
	a.subject_token.token_type = OAuthTokenType::Jwt;
	a.request_encoding = TokenRequestEncoding::Json;
	a.validate_load().unwrap();
	let jwt = |subject: &str| {
		format!(
			"{}.{}.sig",
			BASE64_URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#),
			BASE64_URL_SAFE_NO_PAD.encode(
				serde_json::to_vec(&json!({
					"sub": subject,
					"exp": jsonwebtoken::get_current_timestamp() + 3600,
				}))
				.unwrap()
			)
		)
	};
	let req = ::http::Request::builder()
		.header("authorization", "Bearer untrusted-fallback")
		.body(Body::empty())
		.unwrap();
	let client = policy_client();
	let first = jwt("alpha");
	let rotated = jwt("rotated");
	for token in [&first, &first, &rotated] {
		tokio::fs::write(file.path(), format!("{token}\n"))
			.await
			.unwrap();
		let request = a.workload_exchange_request(&req).await.unwrap();
		assert_eq!(request.subject_token.expose_secret(), token.as_str());
		fetch_token(&client, &a, request).await.unwrap();
	}
	assert_eq!(
		mock.received_requests().await.unwrap().len(),
		2,
		"rotation must change cache identity"
	);
	for invalid in ["malformed".to_string(), "a".repeat(65537)] {
		tokio::fs::write(file.path(), invalid).await.unwrap();
		assert!(a.workload_exchange_request(&req).await.is_err());
	}
	tokio::fs::remove_file(file.path()).await.unwrap();
	assert!(
		a.workload_exchange_request(&req).await.is_err(),
		"missing file must not use incoming bearer or cached token"
	);
	assert_eq!(mock.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn workload_identity_cache_separates_provider_accounts() {
	let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(token_body())).await;
	let a = base_auth(endpoint(&mock));
	let client = policy_client();
	for account in ["workspace-a", "workspace-b", "workspace-a"] {
		let mut req = exchange_req("same-issuer-token", TOKEN_TYPE_JWT);
		req.extra_params = vec![("workspace_id".into(), account.into())];
		fetch_token(&client, &a, req).await.unwrap();
	}
	assert_eq!(mock.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn workload_identity_honors_absolute_expiry_and_redacts_rejection() {
	let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(json!({
		"access_token": "minted-token", "token_type": "Bearer", "expires_in": 3600,
		"expires_at": jsonwebtoken::get_current_timestamp() + 60,
	})))
	.await;
	let mut a = base_auth(endpoint(&mock));
	a.subject_token_file = Some("/identity/token".into());
	let token = fetch_token_uncached(
		&policy_client(),
		&a,
		&exchange_req("subject", TOKEN_TYPE_JWT),
	)
	.await
	.unwrap();
	assert!(token.expires_in.unwrap() <= 60);
	mock.reset().await;
	Mock::given(method("POST"))
		.respond_with(ResponseTemplate::new(400).set_body_string("secret-assertion-marker"))
		.mount(&mock)
		.await;
	let mut a = a;
	a.request_encoding = TokenRequestEncoding::Json;
	let err = fetch_token_uncached(
		&policy_client(),
		&a,
		&exchange_req("subject", TOKEN_TYPE_JWT),
	)
	.await
	.err()
	.unwrap();
	assert!(!err.to_string().contains("secret-assertion-marker"));
}

#[tokio::test]
async fn workload_identity_rejects_unknown_or_elapsed_token_lifetime() {
	for expiry in [
		json!({}),
		json!({"expires_in": 0}),
		json!({"expires_in": 1}),
		json!({"expires_at": 1}),
		json!({"expires_in": 3600, "expires_at": "2026-11-29T12:00:00Z"}),
		json!({"expires_at": (jsonwebtoken::get_current_timestamp() + 3600) * 1000}),
	] {
		let mut body = json!({"access_token": "token", "token_type": "Bearer"});
		body
			.as_object_mut()
			.unwrap()
			.extend(expiry.as_object().unwrap().clone());
		let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(body)).await;
		let mut a = base_auth(endpoint(&mock));
		a.subject_token_file = Some("/identity/token".into());
		a.request_encoding = TokenRequestEncoding::Json;
		assert!(
			fetch_token_uncached(
				&policy_client(),
				&a,
				&exchange_req("subject", TOKEN_TYPE_JWT)
			)
			.await
			.is_err()
		);
	}
}

#[tokio::test]
async fn exchanges_without_a_token_file_keep_standard_expiry_handling() {
	// Fields and lifetimes that only matter to deployment identities must not
	// change exchanges whose subject comes from the request.
	for (expiry, want) in [
		(json!({}), None),
		(json!({"expires_in": 0}), Some(0)),
		(json!({"expires_in": 1}), Some(1)),
		(
			json!({"expires_in": 3600, "expires_at": "2026-11-29T12:00:00Z"}),
			Some(3600),
		),
		(json!({"expires_in": 3600, "expires_at": 1.5}), Some(3600)),
		(json!({"expires_in": 3600, "expires_at": 1}), Some(3600)),
		(json!({"expires_at": 1_800_000_000_000_u64}), None),
	] {
		let mut body = json!({"access_token": "token", "token_type": "Bearer"});
		body
			.as_object_mut()
			.unwrap()
			.extend(expiry.as_object().unwrap().clone());
		let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(body)).await;
		for encoding in [TokenRequestEncoding::Form, TokenRequestEncoding::Json] {
			let mut a = base_auth(endpoint(&mock));
			a.request_encoding = encoding;
			let token = fetch_token_uncached(
				&policy_client(),
				&a,
				&exchange_req("subject", TOKEN_TYPE_JWT),
			)
			.await
			.unwrap_or_else(|_| panic!("exchange failed for {expiry}"));
			assert_eq!(token.expires_in, want, "expiry {expiry}");
		}
	}
}

#[tokio::test]
async fn workload_identity_rejection_is_not_reported_as_a_gateway_fault() {
	for status in [400, 401, 403] {
		let mock = mock_token_endpoint(ResponseTemplate::new(status)).await;
		let mut a = base_auth(endpoint(&mock));
		a.subject_token_file = Some("/identity/token".into());
		a.request_encoding = TokenRequestEncoding::Json;
		let err = fetch_token_uncached(
			&policy_client(),
			&a,
			&exchange_req("subject", TOKEN_TYPE_JWT),
		)
		.await
		.err()
		.unwrap()
		.into_proxy_error();
		assert!(
			matches!(
				err,
				ProxyError::BackendAuthenticationFailed(BackendAuthError::Rejected(_))
			),
			"status {status}: {err:?}"
		);
		assert_eq!(
			err.into_response_with_grpc(false).status(),
			::http::StatusCode::UNAUTHORIZED
		);
	}
	// Provider outages and throttling are not a verdict on the identity, and they
	// are not the caller's doing either: every other status is a provider failure.
	for status in [404, 429, 500, 503] {
		let mock = mock_token_endpoint(ResponseTemplate::new(status)).await;
		let mut a = base_auth(endpoint(&mock));
		a.subject_token_file = Some("/identity/token".into());
		let err = fetch_token_uncached(
			&policy_client(),
			&a,
			&exchange_req("subject", TOKEN_TYPE_JWT),
		)
		.await
		.err()
		.unwrap()
		.into_proxy_error();
		assert!(
			matches!(
				err,
				ProxyError::BackendAuthenticationFailed(BackendAuthError::CredentialProvider(_))
			),
			"status {status}: {err:?}"
		);
		assert_eq!(
			err.into_response_with_grpc(false).status(),
			::http::StatusCode::BAD_GATEWAY,
			"status {status}"
		);
	}
	// A request-sourced subject keeps the existing mapping.
	let mock = mock_token_endpoint(ResponseTemplate::new(401)).await;
	let a = base_auth(endpoint(&mock));
	let err = fetch_token_uncached(
		&policy_client(),
		&a,
		&exchange_req("subject", TOKEN_TYPE_JWT),
	)
	.await
	.err()
	.unwrap()
	.into_proxy_error();
	assert!(matches!(
		err,
		ProxyError::BackendAuthenticationFailed(BackendAuthError::Local(_))
	));
}

#[test]
fn json_encoding_rejects_repeated_parameters_at_load() {
	let target = Arc::new(SimpleBackendReference::Invalid);
	for (audiences, resources, ok) in [
		(vec!["a"], vec!["https://r.example"], true),
		(vec!["a", "b"], vec![], false),
		(
			vec![],
			vec!["https://r.example", "https://s.example"],
			false,
		),
	] {
		let mut a = base_auth(target.clone());
		a.request_encoding = TokenRequestEncoding::Json;
		a.audiences = audiences.into_iter().map(Into::into).collect();
		a.resources = resources.into_iter().map(Into::into).collect();
		assert_eq!(a.validate_load().is_ok(), ok);
		a.request_encoding = TokenRequestEncoding::Form;
		a.validate_load().unwrap();
	}
}

// ----- A deployment identity taken from the request (`deploymentIdentity`) -----

const IDENTITY_HEADER: &str = "x-identity-token";

/// A JWT that names `subject`, valid for another `expires_in` seconds. The
/// signature differs per `signature` so two tokens can carry the same claims.
fn identity_jwt(subject: &str, expires_in: i64, signature: &str) -> String {
	let exp = jsonwebtoken::get_current_timestamp() as i64 + expires_in;
	let unsigned = jwt_with_claims(&json!({"sub": subject, "exp": exp}));
	format!("{}.{signature}", unsigned.trim_end_matches(".sig"))
}

/// A token endpoint that mints a credential naming the subject it was given, and
/// refuses a subject whose name is an HTTP status with that status.
async fn identity_token_endpoint() -> MockServer {
	let mock = MockServer::start().await;
	Mock::given(method("POST"))
		.and(path("/token"))
		.respond_with(|req: &wiremock::Request| {
			let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
			let assertion = body["assertion"].as_str().unwrap();
			#[derive(serde::Deserialize)]
			struct Sub {
				sub: String,
			}
			let sub = decode_unverified_jwt_claims::<Sub>(assertion).unwrap().sub;
			match sub.parse::<u16>() {
				Ok(status) => ResponseTemplate::new(status).set_body_json(json!({
					"error": {"type": "authentication_error", "message": format!("refused {assertion}")},
				})),
				Err(_) => ResponseTemplate::new(200).set_body_json(json!({
					"access_token": format!("minted-for-{sub}"),
					"token_type": "Bearer",
					"expires_in": 300,
				})),
			}
		})
		.mount(&mock)
		.await;
	mock
}

/// The exchange a route makes for an identity token a trusted caller attaches.
fn request_identity_auth(endpoint: Arc<SimpleBackendReference>) -> OAuthTokenExchangeAuth {
	let a = OAuthTokenExchangeAuth {
		grant_type: OAuthGrantType::JwtBearer,
		request_encoding: TokenRequestEncoding::Json,
		deployment_identity: true,
		subject_token: TokenSpec {
			source: AuthorizationLocation::Header {
				name: ::http::HeaderName::from_static(IDENTITY_HEADER),
				prefix: None,
			},
			token_type: OAuthTokenType::Jwt,
		},
		additional_params: BTreeMap::from([(
			"organization_id".to_string(),
			Arc::new(cel::Expression::new_strict(r#""org-alpha""#).unwrap()),
		)]),
		..base_auth(endpoint)
	};
	a.validate_load().unwrap();
	a
}

fn request_identity_backend_auth(a: OAuthTokenExchangeAuth) -> crate::http::auth::BackendAuth {
	crate::http::auth::BackendAuth::new(crate::http::auth::BackendAuthKind::OAuthTokenExchange(
		Box::new(a),
	))
}

/// A request from the trusted caller: its own secret in Authorization, and the
/// identity token, when it has one, in the configured header.
fn request_with_identity(token: Option<&str>) -> crate::http::Request {
	let mut builder = ::http::Request::builder()
		.method(::http::Method::POST)
		.uri("http://upstream/")
		.header(::http::header::AUTHORIZATION, "Bearer caller-secret");
	if let Some(token) = token {
		builder = builder.header(IDENTITY_HEADER, token);
	}
	builder.body(Body::empty()).unwrap()
}

/// Applies the backend auth and returns what the upstream request would carry
/// in Authorization.
async fn exchange_identity(
	backend_auth: &crate::http::auth::BackendAuth,
	token: Option<&str>,
) -> Result<String, ProxyError> {
	let mut req = request_with_identity(token);
	crate::http::auth::apply_backend_auth(&backend_info(), backend_auth, &mut req).await?;
	assert!(
		req.headers().get(IDENTITY_HEADER).is_none(),
		"the identity token must not travel upstream"
	);
	let credential = req.headers().get(::http::header::AUTHORIZATION).unwrap();
	assert!(credential.is_sensitive());
	Ok(credential.to_str().unwrap().to_string())
}

#[test]
fn deployment_identity_local_config() {
	let a: OAuthTokenExchangeAuth = serde_json::from_value(json!({
		"host": "localhost:8089",
		"path": "/v1/oauth/token",
		"grantType": "jwtBearer",
		"requestEncoding": "json",
		"deploymentIdentity": true,
		"subjectToken": {
			"source": {"header": {"name": IDENTITY_HEADER}},
			"tokenType": TOKEN_TYPE_JWT,
		},
		"additionalParams": {"organization_id": "\"org-alpha\""},
	}))
	.unwrap();
	a.validate_load().unwrap();
	assert!(a.deployment_identity && a.is_deployment_identity());
	assert_eq!(
		serde_json::to_value(&a).unwrap()["deploymentIdentity"],
		json!(true)
	);

	// Off unless asked for, and then absent from the serialized form.
	let plain: OAuthTokenExchangeAuth =
		serde_json::from_value(json!({"host": "localhost:8089"})).unwrap();
	assert!(!plain.is_deployment_identity());
	assert!(
		serde_json::to_value(&plain)
			.unwrap()
			.get("deploymentIdentity")
			.is_none()
	);
	// A token file is a deployment identity without the field.
	let mut file = base_auth(Arc::new(SimpleBackendReference::Invalid));
	file.subject_token_file = Some("/identity/token".into());
	assert!(file.is_deployment_identity());

	// The local check needs a JWT, as it does for a token file.
	let mut opaque = request_identity_auth(Arc::new(SimpleBackendReference::Invalid));
	opaque.subject_token.token_type = OAuthTokenType::AccessToken;
	assert_load_err(opaque, "deploymentIdentity requires JWT or ID token type");
}

#[test]
fn deployment_identity_requires_a_header_source_and_no_token_file() {
	let target = Arc::new(SimpleBackendReference::Invalid);
	// A header, custom or the default Authorization, can be removed before forwarding.
	request_identity_auth(target.clone())
		.validate_load()
		.unwrap();
	let mut default_source = request_identity_auth(target.clone());
	default_source.subject_token.source = AuthorizationLocation::default();
	default_source.validate_load().unwrap();

	// An expression cannot be removed, so the identity would be forwarded upstream.
	// Query parameters and cookies could be removed, but nothing needs them.
	for source in [
		AuthorizationLocation::Expression(Arc::new(
			cel::Expression::new_strict(r#"request.headers["x-identity-token"]"#).unwrap(),
		)),
		AuthorizationLocation::QueryParameter {
			name: "identity".into(),
		},
		AuthorizationLocation::Cookie {
			name: "identity".into(),
		},
	] {
		let mut a = request_identity_auth(target.clone());
		a.subject_token.source = source;
		assert_load_err(
			a,
			"deploymentIdentity requires a header subjectToken.source",
		);
	}

	// A token file would silently take the place of the request's token.
	let mut with_file = request_identity_auth(target);
	with_file.subject_token.source = AuthorizationLocation::default();
	with_file.subject_token_file = Some("/identity/token".into());
	assert_load_err(
		with_file,
		"deploymentIdentity cannot be combined with subjectTokenFile",
	);

	// The same rules hold for configuration as it is written.
	let err = serde_json::from_value::<OAuthTokenExchangeAuth>(json!({
		"host": "localhost:8089",
		"deploymentIdentity": true,
		"subjectToken": {
			"source": {"expression": r#"request.headers["x-identity-token"]"#},
			"tokenType": TOKEN_TYPE_JWT,
		},
	}))
	.unwrap()
	.validate_load()
	.unwrap_err();
	assert!(err.contains("header subjectToken.source"), "{err}");
}

#[tokio::test]
async fn deployment_identity_cache_is_keyed_on_the_exact_subject_token() {
	let mock = identity_token_endpoint().await;
	let backend_auth = request_identity_backend_auth(request_identity_auth(endpoint(&mock)));
	let exchanges = || async { mock.received_requests().await.unwrap().len() };

	// Two tokens whose routes would be identical in everything but the token.
	let alpha = identity_jwt("workspace-alpha", 600, "sig");
	let beta = identity_jwt("workspace-beta", 600, "sig");
	for (token, credential, expected_exchanges) in [
		(&alpha, "Bearer minted-for-workspace-alpha", 1),
		(&beta, "Bearer minted-for-workspace-beta", 2),
		// Each is then served its own credential, never the other's.
		(&alpha, "Bearer minted-for-workspace-alpha", 2),
		(&beta, "Bearer minted-for-workspace-beta", 2),
	] {
		assert_eq!(
			exchange_identity(&backend_auth, Some(token)).await.unwrap(),
			credential
		);
		assert_eq!(exchanges().await, expected_exchanges);
	}

	// The key is the token's bytes, not its claims: the same claims under another
	// signature are another token, and are exchanged.
	let resigned = identity_jwt("workspace-alpha", 600, "another-signature");
	exchange_identity(&backend_auth, Some(&resigned))
		.await
		.unwrap();
	assert_eq!(exchanges().await, 3);

	// A second route with the same settings has its own cache.
	let second = request_identity_backend_auth(request_identity_auth(endpoint(&mock)));
	exchange_identity(&second, Some(&alpha)).await.unwrap();
	assert_eq!(exchanges().await, 4);

	// Every exchange carried the token of the request that caused it.
	let sent: Vec<String> = mock
		.received_requests()
		.await
		.unwrap()
		.iter()
		.map(|req| {
			let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
			assert!(!String::from_utf8_lossy(&req.body).contains("caller-secret"));
			assert!(!req.headers.contains_key("authorization"));
			body["assertion"].as_str().unwrap().to_string()
		})
		.collect();
	assert_eq!(sent, [alpha.clone(), beta, resigned, alpha]);
}

#[tokio::test]
async fn deployment_identity_refusal_is_a_refused_credential_and_is_not_cached() {
	let mock = identity_token_endpoint().await;
	let backend_auth = request_identity_backend_auth(request_identity_auth(endpoint(&mock)));
	let exchanges = || async { mock.received_requests().await.unwrap().len() };

	let valid = identity_jwt("workspace-alpha", 600, "sig");
	assert_eq!(
		exchange_identity(&backend_auth, Some(&valid))
			.await
			.unwrap(),
		"Bearer minted-for-workspace-alpha"
	);
	assert_eq!(exchanges().await, 1);

	let mut expected_exchanges = 1;
	for status in ["400", "401", "403"] {
		let refused = identity_jwt(status, 600, "sig");
		// Asked twice: a refusal is not remembered, as a success or as a failure.
		for _ in 0..2 {
			let err = exchange_identity(&backend_auth, Some(&refused))
				.await
				.unwrap_err();
			assert!(
				matches!(
					err,
					ProxyError::BackendAuthenticationFailed(BackendAuthError::Rejected(_))
				),
				"status {status}: {err:?}"
			);
			// The provider's reply can echo the token; none of it is kept.
			let shown = format!("{err} {err:?}");
			assert!(
				!shown.contains(&refused) && !shown.contains("refused"),
				"{shown}"
			);
			assert_eq!(
				err.into_response_with_grpc(false).status(),
				::http::StatusCode::UNAUTHORIZED
			);
			expected_exchanges += 1;
			assert_eq!(exchanges().await, expected_exchanges);
		}
		// The refused token did not disturb the credential of a valid one.
		assert_eq!(
			exchange_identity(&backend_auth, Some(&valid))
				.await
				.unwrap(),
			"Bearer minted-for-workspace-alpha"
		);
		assert_eq!(exchanges().await, expected_exchanges);
	}

	// A token first seen after the refusals is exchanged as usual.
	assert_eq!(
		exchange_identity(
			&backend_auth,
			Some(&identity_jwt("workspace-beta", 600, "sig"))
		)
		.await
		.unwrap(),
		"Bearer minted-for-workspace-beta"
	);
}

#[tokio::test]
async fn deployment_identity_provider_faults_are_not_refusals() {
	let mock = identity_token_endpoint().await;
	let backend_auth = request_identity_backend_auth(request_identity_auth(endpoint(&mock)));
	// Throttling and server faults say nothing about the identity.
	for status in ["429", "500", "503"] {
		let err = exchange_identity(&backend_auth, Some(&identity_jwt(status, 600, "sig")))
			.await
			.unwrap_err();
		assert!(
			matches!(
				err,
				ProxyError::BackendAuthenticationFailed(BackendAuthError::CredentialProvider(_))
			),
			"status {status}: {err:?}"
		);
		assert_eq!(
			err.into_response_with_grpc(false).status(),
			::http::StatusCode::BAD_GATEWAY
		);
	}

	// Neither does a token endpoint that answers too late, or not at all.
	let slow = mock_token_endpoint(
		ResponseTemplate::new(200)
			.set_body_json(token_body())
			.set_delay(Duration::from_secs(2)),
	)
	.await;
	let mut a = request_identity_auth(endpoint(&slow));
	a.target.policies = vec![BackendTrafficPolicy::HTTP(crate::types::backend::HTTP {
		request_timeout: Some(Duration::from_millis(50)),
		..Default::default()
	})];
	let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
	let unreachable = Arc::new(SimpleBackendReference::InlineBackend(Target::Address(
		closed.local_addr().unwrap(),
	)));
	drop(closed);
	for a in [a, request_identity_auth(unreachable)] {
		let err = exchange_identity(
			&request_identity_backend_auth(a),
			Some(&identity_jwt("workspace-alpha", 600, "sig")),
		)
		.await
		.unwrap_err();
		assert!(
			matches!(
				err,
				ProxyError::BackendAuthenticationFailed(BackendAuthError::CredentialProvider(_))
			),
			"{err:?}"
		);
		assert_eq!(
			err.into_response_with_grpc(false).status(),
			::http::StatusCode::BAD_GATEWAY
		);
	}
}

#[tokio::test]
async fn deployment_identity_without_a_usable_token_is_an_invalid_request() {
	let mock = identity_token_endpoint().await;
	let backend_auth = request_identity_backend_auth(request_identity_auth(endpoint(&mock)));
	// A credential is cached for a valid token. No other request may be given it.
	let valid = identity_jwt("workspace-alpha", 600, "sig");
	exchange_identity(&backend_auth, Some(&valid))
		.await
		.unwrap();

	let no_expiry = jwt_with_claims(&json!({"sub": "workspace-alpha"}));
	// The claims are valid, only the shape is not: the signature is not checked here, but a
	// token that is not three base64url segments is not a JWT.
	let unsigned = identity_jwt("workspace-alpha", 600, "sig");
	let unsigned = unsigned.trim_end_matches(".sig");
	for (case, token) in [
		("empty signature", Some(format!("{unsigned}."))),
		(
			"signature outside base64url",
			Some(format!("{unsigned}.c2ln+/==")),
		),
		("two segments", Some(unsigned.to_string())),
		("four segments", Some(format!("{unsigned}.sig.sig"))),
		(
			"signature of a length base64url cannot have",
			Some(format!("{unsigned}.a")),
		),
		("missing", None),
		("empty", Some(String::new())),
		("blank", Some("   ".to_string())),
		("not a JWT", Some("opaque-token".to_string())),
		("no expiry", Some(no_expiry)),
		("expired", Some(identity_jwt("workspace-alpha", -60, "sig"))),
		(
			"about to expire",
			Some(identity_jwt("workspace-alpha", 10, "sig")),
		),
	] {
		let err = exchange_identity(&backend_auth, token.as_deref())
			.await
			.unwrap_err();
		assert!(matches!(err, ProxyError::InvalidRequest), "{case}: {err:?}");
		assert_eq!(
			err.into_response_with_grpc(false).status(),
			::http::StatusCode::BAD_REQUEST,
			"{case}"
		);
	}
	// None of them reached the token endpoint, and the caller's own Authorization
	// was never offered in the token's place.
	assert_eq!(mock.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn deployment_identity_requires_a_usable_expiry_as_a_token_file_does() {
	for (expiry, usable) in [
		(json!({"expires_in": 3600}), true),
		(json!({}), false),
		(json!({"expires_in": 0}), false),
		(json!({"expires_in": 1}), false),
		(json!({"expires_at": 1}), false),
		(
			json!({"expires_in": 3600, "expires_at": "2026-11-29T12:00:00Z"}),
			false,
		),
	] {
		let mut body = json!({"access_token": "token", "token_type": "Bearer"});
		body
			.as_object_mut()
			.unwrap()
			.extend(expiry.as_object().unwrap().clone());
		let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(body)).await;
		let result = fetch_token_uncached(
			&policy_client(),
			&request_identity_auth(endpoint(&mock)),
			&exchange_req("subject", TOKEN_TYPE_JWT),
		)
		.await;
		assert_eq!(result.is_ok(), usable, "expiry {expiry}");
		if let Err(err) = result {
			// An unusable reply is the provider's fault, not a refusal.
			assert_eq!(
				err
					.into_proxy_error()
					.into_response_with_grpc(false)
					.status(),
				::http::StatusCode::BAD_GATEWAY,
				"expiry {expiry}"
			);
		}
	}

	// An absolute expiry caps the lifetime the cache may assume.
	let mock = mock_token_endpoint(ResponseTemplate::new(200).set_body_json(json!({
		"access_token": "token", "token_type": "Bearer", "expires_in": 3600,
		"expires_at": jsonwebtoken::get_current_timestamp() + 60,
	})))
	.await;
	let token = fetch_token_uncached(
		&policy_client(),
		&request_identity_auth(endpoint(&mock)),
		&exchange_req("subject", TOKEN_TYPE_JWT),
	)
	.await
	.unwrap();
	assert!(token.expires_in.unwrap() <= 60);
}
