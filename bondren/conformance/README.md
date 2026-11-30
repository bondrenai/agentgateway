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
OpenAI, Anthropic, Gemini, AWS STS and Bedrock Runtime. No provider is contacted and no real key
is involved. It takes about ten seconds. The exit status is non-zero if any check fails.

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
  gateway's own identity, stay 5xx.

The gateway finds STS through the AWS SDK, so the kit points it at the stub with
`AWS_ENDPOINT_URL_STS`; Bedrock is redirected per route with `params.baseUrl`. The gateway's own
credential is a static key in one container and, as in production, a web identity token file in a
second one (`AWS_WEB_IDENTITY_TOKEN_FILE`, exchanged at the stub).

A `GAP` line is a known upstream limitation that the fork does not change. It is reported, not
failed, and the check will start passing by itself if upstream fixes it. Today there are five.
The Responses to chat-completions conversion drops `input_image` parts, so an image never reaches
a Gemini model. The other four are in the Responses to Converse conversion:

- a function tool's `strict` flag is dropped;
- reasoning text without a signature is replayed as a `reasoningContent` block without one, where
  the Responses to Anthropic conversion drops it;
- a `max_tokens` stop is reported as `incomplete_details.reason: max_tokens`, not
  `max_output_tokens`, so the product reads it as a failed call;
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

Bedrock has no live checks. What a stub cannot prove for it is unchecked: that Claude on Bedrock
accepts replayed signed reasoning, a `text.format` schema and the cache points, and what its real
error bodies look like.

The models are `claude-haiku-5-5`, `claude-sonnet-5-5` for the second structured-output check,
and `gemini-3.5-flash-lite`; `CONFORMANCE_CLAUDE_MODEL`, `CONFORMANCE_CLAUDE_STRUCTURED_MODEL` and
`CONFORMANCE_GEMINI_MODEL` replace them.

## Changing it

Add a request shape as a fixture when the product starts sending one, and a check that states
what must reach the provider and what must come back. When the product's parser changes, change
`product.py` with it. The product's own contract test (`scripts/test-inference-gateway-e2e.sh` in
the Bondren repository) stays the authority for the OpenAI routes; this kit covers the providers
that test does not reach.
