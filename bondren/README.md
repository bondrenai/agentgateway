# Bondren fork of agentgateway

This repository is a fork of [agentgateway](https://github.com/agentgateway/agentgateway). It
exists to build one container image: an upstream release plus the few patches listed below. The
Bondren product runs that image as its inference gateway.

## Why

The product talks to its gateway only in the OpenAI Responses API, without streaming, and sends
each tenant's own provider key with the request. agentgateway v1.7.0 cannot turn a Responses
request into an Anthropic Messages request, so Claude models are unreachable through it. Upstream
has the conversion in review but not merged. Until it ships, this fork carries it.

## Rules

1. The fork is a pinned upstream release plus a short list of patches. Each patch is an upstream
   pull request or is written to become one.
2. No private features. What upstream would not take is done in the gateway's configuration or in
   the product.
3. Every rebase passes the conformance checks before a new image is tagged.
4. When upstream ships an equivalent that passes the same checks, the patch is dropped.

## Layout

| Ref | What it is |
|---|---|
| `main` | A mirror of upstream `main`. It never carries fork commits. |
| `bondren/vX.Y.Z` | Upstream tag `vX.Y.Z` plus the patches and the fork's own files. One branch per upstream release. |
| `bondren-vX.Y.Z-N` | A release tag on that branch. `N` counts fork builds of the same upstream release. Pushing it builds and publishes the image. |

The fork's own files are this directory and `.github/workflows/bondren-image.yml`. Everything
else differs from upstream only by the patches.

## Patches on v1.7.0

List them with `git log --reverse --oneline v1.7.0..bondren/v1.7.0 -- crates`.

| Commit subject | Upstream | Drop when |
|---|---|---|
| Add buffered Responses to Anthropic Messages conversion | Derived from [pull request 2662](https://github.com/agentgateway/agentgateway/pull/2662), cut down to non-streaming requests. | Upstream ships a Responses to Messages conversion that passes the conformance kit. The likely one is the shared conversion layer in [pull request 4383](https://github.com/agentgateway/agentgateway/pull/4383). |
| Keep Anthropic error types when translating errors for OpenAI clients | None yet. It fixes the existing Anthropic to OpenAI error translation, so it can be proposed on its own. | Upstream reports the provider's error type and code itself. |
| Add file-sourced subject tokens and JSON encoding to OAuth token exchange | None yet. Written to be proposed: two opt-in `oauthTokenExchange` fields (`subjectTokenFile`, `requestEncoding`), strict cache refresh and a 401 for a refused deployment identity, all inactive unless the fields are set. Standalone configuration only. See `examples/workload-identity/README.md`. | Upstream can exchange a projected workload identity token at the OpenAI and Anthropic token endpoints. |
| Report a throttled deployment identity exchange as a provider failure | None yet. It corrects the token exchange patch above and belongs in the same proposal: a 429 or another 4xx outside 400, 401 and 403 from the token endpoint was answered with 400. A file-sourced route that gets 429 or 404 from its token endpoint now answers 502 where the base branch answered 400. That change is deliberate: nothing in such an exchange is the caller's to correct. | Dropped with the token exchange patch. |
| Let a token exchange treat a request-sourced subject as a deployment identity | None yet. Written to be proposed with the token exchange patch: one opt-in `oauthTokenExchange` field, `deploymentIdentity`, that gives a subject token read from the request the handling `subjectTokenFile` has. Standalone configuration only. See `examples/workload-identity/README.md`. | Upstream answers a refused request-sourced subject token with a status a caller can tell from a gateway fault, and the keyless conformance checks pass. If upstream will not take the field, the product can deliver a token file per workspace and use `subjectTokenFile` instead. |
| Redact sensitive header values in debug trace snapshots | None yet. Written to be proposed: request and response snapshots in a debug trace (`POST /debug/trace`) show `<redacted>` for a header marked sensitive (`Authorization`, `Proxy-Authorization` and `config.sensitiveHeaders`), as `headers.redacted()` does for log expressions, and so does the `source.connectHeaders` of a terminated tunnel. No new configuration. Two limits, neither reachable with the product's routes: a header that a policy writes (a header modifier or a transformation setting `Authorization`) appears in that policy's own snapshot, because the gateway marks request headers at fixed points; and response headers are never marked, so a response snapshot shows them as they are. The value a CEL expression evaluates to is traced as evaluated. | Upstream redacts sensitive header values in debug trace snapshots. |
| Keep OAuth token exchange payloads out of debug traces | None yet. Written to be proposed with or after the snapshot redaction above: the token endpoint call runs outside the active debug trace (`dtrace::untraced`), so its body, which is the subject token, and its response, which is the issued credential, are not captured; the trace records an `oauth_token_exchange` event with the status. It applies to every `oauthTokenExchange`. | Upstream keeps token exchange bodies out of debug traces. |
| Accept deploymentIdentity only with a header subject source | None yet. It corrects the `deploymentIdentity` patch above and belongs in the same proposal: an expression source could not be removed, so the identity token was forwarded to the model API, and a `subjectTokenFile` beside it silently won. Both are now refused at load, and so are query parameter and cookie sources, which nothing needs. | Dropped with the `deploymentIdentity` patch. |
| Keep token endpoint response values out of errors and logs | None yet. Written to be proposed: a token response error names the field (`token_type`, `issued_token_type`) instead of quoting the value the endpoint sent. For a deployment identity or a JSON-encoded exchange the error body and the decode error's detail were already left out; a form-encoded exchange of the caller's own credential keeps upstream's error detail. Those errors are the request's error, which the product stores in `request_logs.error`. | Upstream stops quoting token endpoint response values in exchange errors. |
| Refuse a deployment identity token that is not three base64url segments | None yet. It corrects the token exchange patches above and belongs in the same proposal: the local expiry check never read the signature segment, so a token with an empty or malformed signature was sent to the token endpoint. The signature is still not verified; the provider does that. | Dropped with the token exchange patch. |
| Upstream's Bedrock integration after v1.7.0: thirteen commits cherry-picked unchanged with `-x`, upstream pull requests 4115, 4211, 4199, 4297, 4298, 4299, 4310, 4432, 4449, 4459, 4300, 4420 and 4555. List them with `git log --oneline --grep='cherry picked from' v1.7.0..bondren/v1.7.0`. | All merged upstream. | The next upstream release, which contains them. Do not pick them again on that rebase. |
| Keep the Responses to Anthropic conversion building on upstream's thinking display field | None. It adapts the conversion patch above to the picked commits. | Dropped with the conversion patch. |
| Drop reasoning without a signature when replaying Responses to Bedrock | None yet. Written to be proposed: it does for Responses what upstream pull request 4115 did for Messages. | Upstream no longer replays unsigned reasoning from a Responses request to Converse. |
| Keep the Bedrock thinking budget below max_tokens | None yet. Written to be proposed: the Bedrock conversions get the cap the Anthropic conversions already apply. It fixes Completions and Responses requests alike, because they share the helper. | Upstream caps `thinking.budget_tokens` below `max_tokens` when it derives a budget for Bedrock. |
| Leave Bedrock budget thinking off when the tool choice forces tool use | None yet. Written to be proposed. It depends on the budget patch above only for the lines it touches. | Upstream no longer sends a thinking budget together with a tool choice of a named tool or `any` on Bedrock. |
| Report a role STS refuses to assume as a refused backend credential | None yet. Written to be proposed: one classification in `auth.aws.assumeRole`, no new configuration. It reuses the `Rejected` error and its 401 from the token exchange patch above, so upstream needs that variant first or with it. | Upstream answers a refused `AssumeRole` with a status a caller can tell from an outage, and the Bedrock conformance checks pass. |

The Bedrock picks change one default: on Bedrock's Runtime endpoint the gateway now calls the
model's native API where one exists (Anthropic Messages for Claude, the OpenAI APIs for OpenAI
models) and keeps Converse for the rest, which includes a Responses request to a Claude model.
`AGENTGATEWAY_BEDROCK_RUNTIME_CONVERSE=true` restores Converse for every Runtime chat request.
They also raise the AWS SDK crates to the versions upstream locked.

A Bedrock route assumes a role in the customer's account (`auth.aws.assumeRole`). When STS
refuses that role with `AccessDenied` or `ValidationError` (a deleted role, a trust policy or
external ID that no longer admits the gateway, an ARN STS does not accept) the gateway answers
401 instead of 502. STS throttling, STS faults and timeouts stay 502, and so does any failure of
the gateway's own credentials. One deployment fault cannot be told apart: if the gateway's own
role is not allowed to call `sts:AssumeRole`, STS answers the same `AccessDenied` and every such
route returns 401. A refusal is not remembered: each request asks STS again.

Three patches fix requests that Claude on Bedrock answered with a 400 when the product's shapes
were first sent to it. A Responses reasoning item without a signature is no longer replayed. For
a model that thinks on a token budget, the budget derived from a reasoning effort stays below
`max_tokens`, and is left out when none of at least 1,024 tokens fits or when the request forces
a tool. Adaptive thinking is sent as before. The Responses to Anthropic conversion already drops
unsigned reasoning and caps the budget. It does not look at the tool choice: when the output
limit leaves room for a budget it still sends one next to a forced tool, which Anthropic
documents as an error for models that think on a budget.

A keyless OpenAI or Anthropic route exchanges an identity token for the provider credential
(`auth.oauthTokenExchange`). The token is the gateway's own, read from a file
(`subjectTokenFile`), or the workspace's, which the product signs and sends with each request
in `x-bondren-identity-token` (`subjectToken.source` with `deploymentIdentity: true`). Either
way the caller sees these statuses:

| What happened | Status | Body |
|---|---|---|
| The token endpoint refused the identity with 400, 401 or 403. | 401 | `backend authentication failed`, plain text |
| The token endpoint answered any other failure status (429 and 5xx included), timed out, could not be reached, or returned a credential without a usable expiry. | 502 | `backend authentication failed` |
| The request carried no usable token: the header was missing or empty, or the token was not a JWT or had less than 15 seconds left. Request-sourced tokens only. | 400 | `invalid request` |
| The gateway's own token file was missing, unreadable or expired. File-sourced tokens only. | 500 | `backend authentication failed` |

The exchanged credential is cached under a SHA-256 of the exact subject token, its token type
and each additional parameter the route sends, in a cache that belongs to that route alone, for
no longer than the credential's expiry or the token's own `exp`, less 15 seconds. A credential
is therefore only ever attached to a request that presents the token it was issued for. A
refusal or a fault is not cached. A configuration reload rebuilds every route, so every cache
starts empty: with a token that can be presented again that costs one more exchange. Deliver a
route that uses `deploymentIdentity` only to a gateway built with it; an older build rejects the
whole configuration.

For a deployment identity, no part of a token endpoint's response is placed in an error or a
log line, and a debug trace of any token exchange records only that it happened and its
status. TRACE-level logging is the exception:
the outbound client prints a buffered request body in full, the token request included, so do
not run TRACE logging on a gateway that uses identities.

What the conversion does not do: streaming (a streaming Responses request to an Anthropic
provider is refused, as in upstream v1.7.0), custom and namespaced tools, and the hosted tools.
The product uses none of them.

## Releasing

A release is always: rebase or change, check, tag, record the digest.

### Rebase onto a new upstream release

```sh
git fetch upstream --tags
git switch -c bondren/vX.Y.Z vX.Y.Z
# the commits of the previous branch, oldest first: patches, then the fork's own files
git cherry-pick vA.B.C..bondren/vA.B.C
```

Resolve conflicts as you go. Drop a patch that upstream now covers (rule 4) and delete its row
above. The patches touch little outside one new file,
`crates/llm/src/conversion/messages/from_responses.rs`: the conversion table and three match arms
in `crates/agentgateway/src/llm/mod.rs`, the error translation and a module declaration in
`crates/llm/src/conversion/messages.rs`, the visibility of `ReasoningCarrier` in
`crates/llm/src/conversion/bedrock.rs`, and the golden-test tables. The refused role patch is in
`crates/agentgateway/src/http/auth/aws.rs`, with a comment in `http/auth/mod.rs`, and makes
`aws-sdk-sts` a direct dependency (`Cargo.toml`, `crates/agentgateway/Cargo.toml`, `Cargo.lock`).
The three Bedrock thinking patches are in `crates/llm/src/conversion/bedrock.rs` and its tests,
with one visibility change in `conversion/messages.rs` and one regenerated snapshot,
`tests/requests/responses/input-list.bedrock.snap`. The token exchange patches are in
`crates/agentgateway/src/http/auth/oauth/` and `http/expiring_cache.rs`, with the `Rejected`
error in `http/auth/mod.rs` and its status in `proxy/mod.rs`; `deploymentIdentity` also adds a
field to the generated `schema/` files. The debug trace patches are in `cel/types.rs` (snapshot
redaction) and `proxy/dtrace.rs` (`untraced`, called from `oauth/transport.rs`), with tests in
`tests/tests/basic.rs`.

### Check

1. Upstream's own checks for a pull request, with the toolchain in `rust-toolchain.toml`:

   ```sh
   make lint
   make test
   make generate-schema check-clean-repo check-default-members
   ```

   If a conversion changed on purpose, regenerate the snapshots with
   `INSTA_UPDATE=always cargo test -p agent-llm` and read the diff before committing it.

2. Build the image the way the workflow does and run the conformance kit, both modes
   ([conformance/README.md](conformance/README.md)):

   ```sh
   docker build --build-arg VERSION=X.Y.Z-bondren.N --build-arg GIT_REVISION=$(git rev-parse HEAD) \
     -t agentgateway:candidate .
   python3 bondren/conformance/run.py agentgateway:candidate
   python3 bondren/conformance/run.py agentgateway:candidate --live
   ```

3. In the product repository, point `docker-compose.yml` at the candidate image by digest and run
   `scripts/test-inference-gateway-e2e.sh`. All of its properties must pass.

### Tag and record

```sh
git push origin bondren/vX.Y.Z
git tag -a bondren-vX.Y.Z-N -m "agentgateway vX.Y.Z with the Bondren patch set, build N"
git push origin bondren-vX.Y.Z-N
```

Push only that tag. Never push upstream's `v*` tags to the fork.

The `Bondren image` workflow builds `linux/amd64` and `linux/arm64` on native runners, runs the
stub-mode conformance kit against each, pushes them, publishes the manifest list as
`ghcr.io/bondrenai/agentgateway:bondren-vX.Y.Z-N`, and attests build provenance. Its run summary
prints the digest. That digest is the release: record it in the product change that adopts it.

A tag is never moved or reused. To change a released image, tag the next `N`. Two active GitHub repository rulesets on `bondrenai/agentgateway` enforce this on `refs/tags/bondren-v*`: `Immutable bondren-v* release tags` blocks tag deletion, updates, and non-fast-forward pushes with no bypass actors, and `Restrict bondren-v* release tag creation to admins` restricts new `bondren-v*` tag creation to Repository Admins.

Upstream's own workflows must not run here: they would publish upstream's artifacts under this
organization or wait for runners it does not have. GitHub has not registered any of them in this
fork yet, because the fork's `main` has never been pushed to, so there is nothing to disable and
nothing that can fire. The first push to `main` registers them and starts `Branch` once. Right
after that first sync, cancel that run and disable them:

```sh
for w in release.yml pull_request.yml nightly.yml model-catalog.yml; do
  gh workflow disable "$w" --repo bondrenai/agentgateway
done
```

`Release` (`release.yml`) fires on `v*.*.*` tags and `Branch` (`pull_request.yml`) on pushes to
`main`; `Nightly Release` and `Refresh model catalog` are scheduled. `gh workflow enable` reverses
it. The workflow files themselves stay untouched.

## How the product consumes the image

The product pins the manifest-list digest, never a tag alone:

```yaml
image: ghcr.io/bondrenai/agentgateway:bondren-v1.7.0-1@sha256:<digest from the workflow summary>
```

The package is public, like this repository, so pulling it needs no login. If it is ever made
private, every environment that pulls it needs a token with `read:packages`.

The pin lives in the `inference-gateway` service of the product's `docker-compose.yml` and in its
deployment manifests; both must carry the same digest. The gateway's configuration is the product's
`docker/inference-gateway/config.yaml`.

The product's contract test, `scripts/test-inference-gateway-e2e.sh` (`make
test-inference-gateway-e2e`), reads the image from `docker-compose.yml`, validates that
configuration against it, and drives the product's own client through it. It is the product-side
gate for every digest change; the conformance kit here is the fork-side gate. The product's
runbook, `docs/operations/inference-gateway.md`, has the rest of a digest change, including the
`request_logs` schema fingerprint.

Check the provenance of a digest with
`gh attestation verify oci://ghcr.io/bondrenai/agentgateway@sha256:<digest> --repo bondrenai/agentgateway`.

## What the build pulls from the network

The image is built from the `Dockerfile` unchanged. A build fetches:

| Input | Pinned by |
|---|---|
| `docker.io/library/rust:1.99.0-trixie` (build stage) | Tag. Not a digest. |
| `docker.io/library/node:24.22.1-bookworm` (UI build stage) | Tag. Not a digest. |
| `cgr.dev/chainguard/glibc-dynamic` (runtime base) | Nothing. No tag, so each build takes the current `latest`. |
| `docker.io/docker/dockerfile:1.11` (Dockerfile frontend) | Tag. |
| Rust crates from crates.io | `Cargo.lock`, with checksums (`cargo fetch --locked`). |
| Six Rust git dependencies: forks under `github.com/howardjohn` (`async-openai`, `schemars`, `wiremock-rs`, `yaml-serde-edit`, `rust-tiktoken`) and `gitlab.com/howardjohn/http-serde` | Commit, in `Cargo.toml` and `Cargo.lock`. A deleted fork or commit breaks the build. |
| UI packages from the npm registry, and pnpm itself through corepack | `ui/pnpm-lock.yaml` and the `packageManager` field. |
| GitHub Actions used by the workflow | Commit. |

The three base-image tags are inherited from upstream and can move under the same name, so two
builds of one commit are not guaranteed to be bit-identical. The digest and its attestation
identify what was actually built. The model catalog is compiled in from `catalog/`; the build does
not download it.

## Keeping `main` in sync with upstream

`main` only ever fast-forwards to upstream:

```sh
git fetch upstream
git push origin upstream/main:main
```

GitHub's "Sync fork" button does the same. If the push is rejected, something was committed to
`main` that should not be there; move it to a branch rather than forcing. Do not push tags. The
first sync is also when upstream's workflows have to be disabled (see Releasing).

## When this fork ends

The conversion patch is dropped once an upstream release converts Responses to Anthropic Messages
and passes the conformance kit in both modes. Upstream's shared conversion layer (pull request
4383, off by default while experimental) is the expected route. If no patch is left after a
rebase, the product goes back to upstream's image and this fork is archived.
