# Provider workload identity (standalone)

`backendAuth.oauthTokenExchange` (or `llm.models[].auth.oauthTokenExchange`)
accepts two standalone configuration fields:

- `requestEncoding: json`: send the same OAuth parameters as a JSON object.
  The default remains `form`. A JSON object cannot repeat a name, so a
  configuration with more than one audience or resource is rejected at load.
- `subjectTokenFile: /absolute/projected/token`: read a deployment-owned JWT
  file on each request instead of taking the subject from the caller. Set
  `subjectToken.tokenType` to the JWT or ID-token URN. Custom request sources
  cannot be combined with a file. Missing, expired, oversized, malformed, or
  unreadable files fail closed; caller Authorization is never a backup.

- `deploymentIdentity: true`: take the subject from the request, as
  `subjectToken.source` says, and still treat it as an identity the deployment
  presents rather than as the caller's own credential. It is for a trusted
  caller that attaches a short-lived identity token to each request, for
  example a control plane that signs one per tenant. `subjectToken.source`
  must be a header, and `subjectTokenFile` cannot be set with it; either
  mistake rejects the configuration at load. See "A deployment identity from
  the request" below.

An OpenAI model authentication block:

```yaml
auth:
  oauthTokenExchange:
    host: https://auth.openai.com
    path: /oauth/token
    grantType: tokenExchange
    requestEncoding: json
    subjectTokenFile: /var/run/identity/openai.jwt
    subjectToken:
      tokenType: urn:ietf:params:oauth:token-type:jwt
    additionalParams:
      identity_provider_id: '"idp_example"'
      service_account_id: '"svc_example"'
```

For Anthropic use `host: https://api.anthropic.com`, `path: /v1/oauth/token`,
`grantType: jwtBearer`, and a separately projected token file. Replace the extra
parameters with CEL string literals for `organization_id`, `federation_rule_id`
and an explicit `workspace_id`; `service_account_id` is optional. The gateway
keeps exchanged tokens in `Authorization: Bearer`, including Anthropic tokens.

Anthropic exchanges a token that carries a `jti` only once unless single-use
checking is turned off on the federation issuer. Kubernetes projected tokens
carry one. The gateway exchanges again shortly before the minted token expires
and after a restart, so give the federation rule a token lifetime at least as
long as the projected token's, and expect a restart to fail exchanges until the
kubelet rotates the file unless the check is off.

Configure issuer/audience/subject trust and account permissions at the provider.
Mount token files read-only and give untrusted users no control over the gateway
configuration, file paths, provider-account parameters or token endpoints.
In a shared SaaS gateway, require tenant-specific route authorization and fixed
account mappings before backend authentication executes. A routing header is
not caller authentication. With a file-sourced subject the gateway holds the
credential, so every route that uses one must also require proof of the caller:
a header match on a deployment secret (the gateway replaces `Authorization`
with the exchanged token before forwarding), a JWT or API-key policy, or mTLS.
Network isolation alone is not enough.

The existing exchange cache separates source tokens and additional parameters.
File rotation changes the cache key. File-based exchanges use strict refresh:
concurrent callers wait for renewal, and a failed refresh removes the cached
credential and returns the error. Responses without a usable expiry fail closed:
`expires_in` must be present and positive after exchange latency is deducted,
and an `expires_at` must be whole epoch seconds, which then caps the lifetime.
These expiry rules apply only to file-sourced subjects; exchanges that take the
subject from the request are unchanged and ignore `expires_at`. For a deployment
identity (file-sourced or `deploymentIdentity`) and for any JSON-encoded
exchange, no part of a token endpoint's response is placed in a log line or an
error: an error names the field that was missing, unsupported or could not be
decoded, and a failure status is reported without the body. A token endpoint
can echo the subject token, and an error's text is stored with the request in
a request log. A form-encoded exchange of the caller's own credential keeps the
token endpoint's error text, as before; no exchange's error repeats a
`token_type` or `issued_token_type` value.

When the token endpoint refuses a file-sourced subject with 400, 401 or 403, the
gateway answers the caller with 401: the provider no longer trusts the
deployment identity. Any other failure status from the token endpoint,
throttling included, is a 502: nothing in such an exchange is the caller's to
correct. A missing or expired token file is a 500. No static API-key fallback
or inference retry is added by these options. Existing issued tokens may remain valid at the provider
until their expiration; application-side connection revocation should stop new
admissions immediately.

## A deployment identity from the request

```yaml
auth:
  oauthTokenExchange:
    host: https://api.anthropic.com
    path: /v1/oauth/token
    grantType: jwtBearer
    requestEncoding: json
    deploymentIdentity: true
    subjectToken:
      source:
        header:
          name: x-identity-token
      tokenType: urn:ietf:params:oauth:token-type:jwt
    additionalParams:
      federation_rule_id: '"fdrl_example"'
      organization_id: '"org_example"'
      workspace_id: '"wrkspc_example"'
```

The token is read from the request every time, including when the exchanged
credential is cached, and the header is removed before the request goes
upstream. With `deploymentIdentity` it gets the handling a token file gets:

- It must be a JWT with at least 15 seconds left. A request whose token is
  missing, empty, not a JWT or expired is answered with 400 and is not sent to
  the token endpoint. A JWT here is three non-empty base64url segments whose
  claims carry `exp`; the signature is not verified, the provider does that. The caller's `Authorization` is never used in its place.
- A token endpoint that refuses it with 400, 401 or 403 makes the gateway
  answer 401. Any other failure status, a timeout or a network error is a 502.
- The issued token must carry a usable expiry, `expires_at` caps it, and the
  refresh is strict, as described above. The token endpoint's reply is never
  placed in logs or errors.

The cache holds one entry per exact subject token, per token type and per
evaluated additional parameter, and each configured exchange has its own
cache. A credential issued for one token is never attached to a request that
carries another, and a refusal is not cached: a refused token is exchanged
again when it is next presented, and tokens that were accepted keep their
credentials.

Whoever can reach such a route can present a token, so it needs the same proof
of the caller as a file-sourced route: the token says which identity to
exchange, not that the caller may use the route. Add the header to
`config.sensitiveHeaders` so its value is shown as `<redacted>` in debug trace
snapshots and by `request.headers.redacted()` in log expressions. An
expression that reads the header directly (`request.headers["..."]`) still
returns the value, so do not write one.

## Debug traces and logs

A debug trace (`POST /debug/trace` on the admin listener) of a request that
exchanges a token records that the token endpoint was called and the status it
answered, as an `oauth_token_exchange` policy event. It does not record the
exchange request or response, their bodies or their headers: the request body
is the subject token and the response body is the issued credential. Header
values marked sensitive (`Authorization` and `config.sensitiveHeaders`) are
shown as `<redacted>` in every snapshot of the request itself.

TRACE-level logging is different. The outbound client logs every request it
sends at TRACE (targets `agentgateway::client` and `upstream request`) with a
buffered body printed in full, so the token request's subject token, assertion
or client secret in a form body is written to the log. Headers marked sensitive
print as `Sensitive`. Do not run TRACE logging in a deployment that uses
identities.

These fields are currently standalone-only; the Kubernetes controller and xDS
protocol are unchanged. Focused tests live in the OAuth module and the expiring
cache module. Run with the repository's Rust toolchain:

```sh
cargo test -p agentgateway workload_identity
cargo test -p agentgateway deployment_identity
cargo test -p agentgateway authentication_refresh
```
