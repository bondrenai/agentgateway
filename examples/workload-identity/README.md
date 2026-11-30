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
subject from the request are unchanged and ignore `expires_at`. JSON
token-endpoint response bodies are never included in rejection logs.

When the token endpoint refuses a file-sourced subject with 400, 401 or 403, the
gateway answers the caller with 401: the provider no longer trusts the
deployment identity. Any other failure status from the token endpoint,
throttling included, is a 502: nothing in such an exchange is the caller's to
correct. A missing or expired token file is a 500. No static API-key fallback
or inference retry is added by these options. Existing issued tokens may remain valid at the provider
until their expiration; application-side connection revocation should stop new
admissions immediately.

These fields are currently standalone-only; the Kubernetes controller and xDS
protocol are unchanged. Focused tests live in the OAuth module and the expiring
cache module. Run with the repository's Rust toolchain:

```sh
cargo test -p agentgateway workload_identity
cargo test -p agentgateway authentication_refresh
```
