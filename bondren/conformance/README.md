# Conformance kit

Checks that a gateway image still does what the Bondren product relies on. Every image must pass
it before it is tagged (rule 3 in [../README.md](../README.md)); the image workflow runs the stub
mode on each architecture and pushes nothing if it fails.

It needs Python 3.9 or later and Docker. Nothing else is installed.

## Stub mode

```sh
python3 bondren/conformance/run.py <image>
```

Starts the image and a Postgres for its request log in Docker, with `stub.py` standing in for
OpenAI, Anthropic, Gemini, the OpenAI and Anthropic workload identity token endpoints, AWS STS
and Bedrock Runtime. No provider is contacted and no real key is involved. It takes about ten
seconds. The exit status is non-zero if any check fails.

For each provider entry it sends the request shapes the product sends (`fixtures/`, mirrored from
the product's `internal/inferencewire/wire.go`) and asserts:

- the upstream request the gateway built: plain text, a forced strict tool, `text.format`, a tool
  loop that replays reasoning, reasoning effort, `service_tier: flex`, and an image;
- the reply, read the way the product reads it (`product.py` is as strict as the product's parser);
- the `request_logs` row: provider, model, token counts including cache reads and writes, the
  attribution columns, and the cost at rates pinned in `run.py`;
- that the caller's key is forwarded as the provider expects (`x-api-key` for Anthropic) and is
  not written to the log store or the gateway's output;
- error shapes: status, `retry-after`, and the error type, code and message.

For Bedrock, which a customer funds through a role in their own account, it also asserts:

- the route as the product writes it: matched on route, tenant, mode and the gateway caller
  secret, with `auth.aws.assumeRole`;
- that STS is asked for exactly the route's role, external ID and session name (and for no
  external ID when the route has none), in the route's region, signed with the gateway's own
  credential; that the credential is reused; and that the Converse request is SigV4-signed with
  what STS issued, on `/model/<name>/converse` and on the Runtime host of the route's region;
- that the caller secret and the `x-bondren-*` headers reach neither STS nor Bedrock, and that no
  AWS credential or external ID is written to the log store or the gateways' output;
- that a role STS refuses is a 401, while STS throttling or failing, and STS refusing the
  gateway's own identity, stay 5xx;
- how thinking is asked for: adaptive thinking with the effort where the model has it, otherwise
  a token budget that stays below `max_output_tokens`, is left out when no budget of 1,024 tokens
  fits, and is left out when the request forces a tool;
- that reasoning without a signature is not replayed, and signed reasoning is.

The Bedrock checks use three inference profiles the catalog prices.
`us.anthropic.claude-sonnet-5-5` thinks adaptively; no check forces a tool on it, because
Anthropic documents that Claude Sonnet 5.5 refuses a forced tool choice on every request.
`us.anthropic.claude-haiku-4-5-20251001-v1:0` thinks on a token budget and is the model of the
live run below. `us.anthropic.claude-haiku-5-5` thinks adaptively and is documented to take a
forced tool. No check sends a service tier to Bedrock (see the live run).

The gateway finds STS through the AWS SDK, so the kit points it at the stub with
`AWS_ENDPOINT_URL_STS`; Bedrock is redirected per route with `params.baseUrl`. The gateway's own
credential is a static key in one container and, as in production, a web identity token file in a
second one (`AWS_WEB_IDENTITY_TOKEN_FILE`, exchanged at the stub).

For a keyless connection to OpenAI or Anthropic, where the product sends the workspace's
identity token in `x-bondren-identity-token` and the workspace's route exchanges it at the
provider's token endpoint (`auth.oauthTokenExchange` with `deploymentIdentity: true`), it
asserts:

- the route as the product writes it, for both providers' exchanges: the token request carries
  the request's token and the route's provider IDs and nothing of the caller's, and the model
  request carries the credential issued for that token, with the token header removed;
- that a credential is only ever attached to a request presenting the token it was issued for:
  not to another token on the same route, and not on another workspace's route whose provider
  IDs are the same, even for the same token;
- that the provider refusing the identity (400, 401, 403) is the gateway's 401, that the
  provider's reply is not passed on, that a refusal is not remembered, and that it leaves the
  credentials of accepted tokens alone;
- that a token endpoint that fails, throttles, answers without an expiry or cannot be reached is
  a 502;
- that a request with no token, an empty one, one that is not a JWT (including one whose
  signature segment is empty or not base64url) or an expired one is a 400 and reaches no
  provider, even while the route holds a credential for an earlier token;
- that a token endpoint answering 200 with the identity token as its `token_type` or its
  `expires_in` is a 502 whose stored error names the field, and that the token is not in
  `request_logs` or the gateway's output;
- that the image refuses, at load (`--validate-only`), `deploymentIdentity` with a subject read
  by a CEL expression, which cannot be removed before the model call, or together with
  `subjectTokenFile`, and accepts it with a header;
- that a credential's own short lifetime is honoured, and that a configuration reload costs
  one more exchange of the same token and nothing else;
- that no identity token or credential issued for one is written to the log store or the
  gateways' output;
- the same exchange for an operator-assigned identity that the gateway reads from a file.

The stub's token endpoints accept any token and do not check its signature. Its refusal bodies
stand in for the providers' own; the gateway never reads or relays them.

A `GAP` line is a known upstream limitation that the fork does not change. It is reported, not
failed, and the check will start passing by itself if upstream fixes it. Today there are three.
The Responses to chat-completions conversion drops `input_image` parts, so an image never reaches
a Gemini model. The other two are in the Responses to Converse conversion:

- a function tool's `strict` flag is dropped;
- every Bedrock error reaches the caller as `invalid_request_error` with no code. Bedrock's error
  type stays in the `x-amzn-errortype` response header.

`--only TEXT` runs the checks whose name contains `TEXT`. `--keep` leaves the containers running
for inspection. `--platform linux/amd64` runs an image of another architecture under emulation.
`--record DIR` writes every gateway reply to `DIR`, for feeding the product's real parser.
`CONFORMANCE_POSTGRES_IMAGE` replaces the Postgres image (default `pgvector/pgvector:pg17`, the one
the product runs).

## Live mode

```sh
ANTHROPIC_API_KEY_FILE=/path/to/anthropic-key \
GEMINI_API_KEY_FILE=/path/to/gemini-key \
python3 bondren/conformance/run.py <image> --live
```

Repeats the checks a stub cannot prove against the real APIs: Claude accepts replayed signed
thinking, structured output through `text.format`, an image, the prompt-caching policy with its
cache-write and cache-read rows, real error bodies; Gemini accepts a tool loop and `text.format`.
It costs a few cents.

Each variable names a file that holds one key. The key is read inside the process, sent only as
the request credential, and removed from anything the script prints; it is never passed on a
command line or written to disk. `--only claude` or `--only gemini` needs only that provider's
key file.

### Bedrock, observed live

The kit has no live Bedrock mode. On 2026-11-29 the product's request shapes were sent by hand
through a candidate image to Bedrock in `us-east-1`, on routes in the product's shape, with a
role assumed with an external ID and the model `us.anthropic.claude-haiku-4-5-20251001-v1:0`.
The account could not call the Claude 5.5 models (403), so nothing here speaks for them or for
adaptive thinking on Bedrock.

- Worked: route matching and its 404s; the 401 for a role assumed with no external ID or a wrong
  one; plain text; a forced tool; `text.format`; an image; a tool loop that replays signed
  reasoning, so Bedrock accepts `"status": null` in a `toolResult`; and a 403 passed through with
  `x-amzn-errortype: AccessDeniedException:...`, for a model outside the role's policy and for a
  model the account cannot use.
- `service_tier: flex` was refused: `The provided service tier is not supported for this model.`
  The gateway passes a tier it is given on to Converse as `serviceTier`, so the product sends no
  tier to Bedrock.
- An output-limit stop came back as `incomplete_details.reason: "max_tokens"`, where the
  Responses API says `max_output_tokens`. The product, and `product.py`, read both.
- Three requests were refused with a 400, each of which the fork now fixes (see the patch list in
  [../README.md](../README.md)) and a stub check covers: reasoning replayed without its
  signature, a thinking budget next to a forced tool, and a thinking budget not below
  `max_output_tokens`. Send them again live after any change to the conversion.

The models are `claude-haiku-5-5`, `claude-sonnet-5-5` for the second structured-output check,
and `gemini-3.5-flash-lite`; `CONFORMANCE_CLAUDE_MODEL`, `CONFORMANCE_CLAUDE_STRUCTURED_MODEL` and
`CONFORMANCE_GEMINI_MODEL` replace them.

## Changing it

Add a request shape as a fixture when the product starts sending one, and a check that states
what must reach the provider and what must come back. When the product's parser changes, change
`product.py` with it. The product's own contract test (`scripts/test-inference-gateway-e2e.sh` in
the Bondren repository) stays the authority for the OpenAI routes; this kit covers the providers
that test does not reach.
