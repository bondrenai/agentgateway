#!/usr/bin/env python3
"""Conformance checks for a gateway image.

    python3 run.py IMAGE            # stub mode: no provider is contacted
    python3 run.py IMAGE --live     # live mode: the key checks against the real providers

Starts the image in Docker with a Postgres for its request log and drives it with the request
shapes the product sends (fixtures/). In stub mode the providers are stub.py, so each check can
assert the upstream request the gateway built, the reply the product parses, the request_logs row
and its cost, key forwarding, and error shapes. Needs only Python 3.9+ and Docker.

Live mode reads provider keys from the files named by ANTHROPIC_API_KEY_FILE and
GEMINI_API_KEY_FILE. A key is held in this process only for the length of the run, is sent only
as the request credential, and is removed from anything this script prints.
"""
import argparse
import base64
import json
import os
import platform
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid

import product
import stub as stubs

HERE = os.path.dirname(os.path.abspath(__file__))
POSTGRES_IMAGE = os.environ.get("CONFORMANCE_POSTGRES_IMAGE", "pgvector/pgvector:pg17")
CLAUDE_MODEL = os.environ.get("CONFORMANCE_CLAUDE_MODEL", "claude-haiku-5-5")
# Checked on a second Claude model because it is the one the product reaches structured output
# on through text.format rather than a forced tool.
CLAUDE_STRUCTURED_MODEL = os.environ.get("CONFORMANCE_CLAUDE_STRUCTURED_MODEL", "claude-sonnet-5-5")
GEMINI_MODEL = os.environ.get("CONFORMANCE_GEMINI_MODEL", "gemini-3.5-flash-lite")
# Bedrock inference profiles the built-in catalog prices, one for each way a request is shaped.
# BEDROCK_MODEL thinks adaptively. Anthropic documents that Claude Sonnet 5.5 refuses a forced
# tool choice on every request, so no check forces a tool on it. BEDROCK_BUDGET_MODEL thinks on a
# token budget and takes a forced tool; it is the model the live Bedrock run used, and the colon in
# its name must survive in the request path and its signature. BEDROCK_ADAPTIVE_TOOL_MODEL thinks
# adaptively and is documented to take a forced tool.
BEDROCK_MODEL = "us.anthropic.claude-sonnet-5-5"
BEDROCK_BUDGET_MODEL = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
BEDROCK_ADAPTIVE_TOOL_MODEL = "us.anthropic.claude-haiku-5-5"

# Stub-mode models. Their rates and thinking tags are pinned in CATALOG so the expected cost of a
# request does not move when upstream refreshes its built-in catalog. Rates are per million tokens.
RATES = {"input": "1", "output": "5", "cacheRead": "0.1", "cacheWrite": "1.25", "cacheWriteDetails": {"1h": "2"}}
CATALOG = {"providers": {
    "openai": {"models": {
        "gpt-conformance": {"rates": RATES},
        "gpt-keyless-conformance": {"rates": RATES},
        "text-embedding-conformance": {"rates": {"input": "1"}},
    }},
    "anthropic": {"models": {
        "claude-conformance": {"rates": RATES, "tags": ["adaptive_thinking"]},
        "claude-keyless-conformance": {"rates": RATES, "tags": ["adaptive_thinking"]},
        "claude-conformance-cached": {"rates": RATES, "tags": ["adaptive_thinking"]},
        "claude-conformance-legacy": {"rates": RATES, "tags": ["legacy_thinking"]},
    }},
    "gcp.gemini": {"models": {"gemini-conformance": {"rates": RATES}}},
    "aws.bedrock": {"models": {
        BEDROCK_MODEL: {"rates": RATES, "tags": ["adaptive_thinking"]},
        BEDROCK_BUDGET_MODEL: {"rates": RATES, "tags": ["legacy_thinking"]},
        BEDROCK_ADAPTIVE_TOOL_MODEL: {"rates": RATES, "tags": ["adaptive_thinking"]},
    }},
}}

# Bedrock is customer-funded: every route assumes that customer's role, with the gateway's own
# credentials as the base, and is reachable only with the gateway caller secret. Values are made
# up per run so a leak check can search for them.
GATEWAY_SECRET = "gateway-caller-secret-" + uuid.uuid4().hex
BASE_ACCESS_KEY_ID = "AKIACONFORMANCEBASE0"
BASE_SECRET_ACCESS_KEY = "base-secret-key-" + uuid.uuid4().hex
GATEWAY_ROLE = "arn:aws:iam::999900001111:role/BondrenGateway"
GATEWAY_SESSION = "bondren-gateway"
WEB_IDENTITY_TOKEN = "web-identity-token-" + uuid.uuid4().hex * 8
TARGET_TENANT = str(uuid.uuid4())
# The gateway's ambient region is a third one, so a call can only carry a route's region.
AMBIENT_REGION = "eu-central-1"
BEDROCK_ROUTES = {
    "bedrock": {
        "models": (BEDROCK_MODEL, BEDROCK_BUDGET_MODEL, BEDROCK_ADAPTIVE_TOOL_MODEL), "region": "us-west-2",
        "roleArn": "arn:aws:iam::111122223333:role/BondrenBedrock",
        "externalId": "external-id-" + uuid.uuid4().hex, "sessionName": "bondren-conformance"},
    # The route as the product writes it: matched on the tenant as well, with prompt caching.
    "bedrock-target": {
        "models": (BEDROCK_MODEL,), "region": "us-east-1", "tenant": TARGET_TENANT, "promptCaching": True,
        "roleArn": "arn:aws:iam::222233334444:role/BondrenBedrock",
        "externalId": "external-id-" + uuid.uuid4().hex, "sessionName": "bondren-target"},
    # The product verifies a connection with a route that has no external ID and expects AWS to refuse it.
    "bedrock-no-external-id": {
        "models": (BEDROCK_MODEL,), "region": "us-west-2",
        "roleArn": "arn:aws:iam::333344445555:role/BondrenBedrock", "sessionName": "bondren-verify"},
    "bedrock-refused": {
        "models": (BEDROCK_MODEL,), "region": "us-west-2",
        "roleArn": "arn:aws:iam::444455556666:role/BondrenBedrock",
        "externalId": "external-id-" + uuid.uuid4().hex, "sessionName": "bondren-refused"},
    # No base URL, so the gateway works out the Bedrock host itself. The region does not exist and
    # its host resolves to the container's own loopback: the call can go nowhere.
    "bedrock-aws-host": {
        "models": (BEDROCK_MODEL,), "region": "stub-region-1", "awsHost": True,
        "roleArn": "arn:aws:iam::555566667777:role/BondrenBedrock",
        "externalId": "external-id-" + uuid.uuid4().hex, "sessionName": "bondren-aws-host"},
}
BEDROCK_AWS_HOST = "bedrock-runtime.stub-region-1.amazonaws.com"

# Keyless connections to OpenAI and Anthropic. The product signs a short-lived identity token for
# the workspace and sends it with each request in a header of its own; the workspace's route
# exchanges it at the provider's token endpoint, with the workspace's provider IDs fixed in the
# route, for the credential the model call carries. Workspace B has entered workspace A's
# provider IDs, so the two routes differ in nothing but the workspace and the token it presents.
# The models are served by these routes only, as in the product, where every route is matched.
IDENTITY_HEADER = "x-bondren-identity-token"
WORKSPACE_A, WORKSPACE_B = str(uuid.uuid4()), str(uuid.uuid4())
KEYLESS = {
    "openai": {
        "route": "federated-openai", "model": "gpt-keyless-conformance", "base": "/openai/v1",
        "upstream": "/openai/v1/responses", "endpoint": stubs.OPENAI_TOKEN, "grant": "tokenExchange",
        "audience": "https://api.openai.com/v1",
        "params": {"identity_provider_id": "idp_conformance", "service_account_id": "svc_conformance"}},
    "anthropic": {
        "route": "federated-anthropic", "model": "claude-keyless-conformance", "base": "/anthropic/v1",
        "upstream": "/anthropic/v1/messages", "endpoint": stubs.ANTHROPIC_TOKEN, "grant": "jwtBearer",
        "audience": "https://api.anthropic.com",
        "params": {"federation_rule_id": "fdrl_conformance", "organization_id": "org-conformance",
                   "workspace_id": "wrkspc_conformance"}},
}
IDENTITY_TOKENS = []


def identity_token(workspace, provider, lifetime=600):
    """An identity token as the product signs one: these claims and no jti. The signature is
    random, so the token is unique and no provider would accept it."""
    def part(value):
        raw = value if isinstance(value, bytes) else json.dumps(value, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    now = int(time.time())
    token = ".".join((part({"alg": "RS256", "kid": "conformance", "typ": "JWT"}), part({
        "iss": "https://issuer.conformance.invalid/workload-identity/" + workspace,
        "sub": "spiffe://issuer.conformance.invalid/workspace/%s/ai/%s" % (workspace, provider),
        "aud": KEYLESS[provider]["audience"], "iat": now - 10, "exp": now + lifetime}), part(os.urandom(48))))
    IDENTITY_TOKENS.append(token)
    SECRETS.append(token)
    return token

CONFIG = """\
config:
  sensitiveHeaders:
    - x-bondren-identity-token
  modelCatalog:
    - file: /cfg/catalog.json
  database:
    url: postgres://agw:agw@{postgres}:5432/agw
  standardAttributes:
    user:  'default(metadata.bondren_tenant, request.headers["x-bondren-tenant"])'
    group: 'default(metadata.bondren_purpose, request.headers["x-bondren-purpose"])'
llm:
  port: 4000
  models:
    - name: "gpt-conformance"
      provider: openai
      requestTransformation: &stripInternalHeaders
        metadata:
          bondren_tenant: 'request.headers["x-bondren-tenant"]'
          bondren_purpose: 'request.headers["x-bondren-purpose"]'
          bondren_feature: 'request.headers["x-bondren-feature"]'
          bondren_mode: 'request.headers["x-bondren-mode"]'
          bondren_route: 'request.headers["x-bondren-route"]'
          bondren_audio_duration_ms: 'request.headers["x-bondren-audio-duration-ms"]'
          bondren_embedding_chars: 'request.headers["x-bondren-embedding-chars"]'
        remove:
          - x-bondren-tenant
          - x-bondren-purpose
          - x-bondren-feature
          - x-bondren-mode
          - x-bondren-route
          - x-bondren-audio-duration-ms
          - x-bondren-embedding-chars
      params: {{ baseUrl: "{stub}/openai/v1" }}
    - name: "text-embedding-conformance"
      provider: openai
      requestTransformation: *stripInternalHeaders
      params: {{ baseUrl: "{stub}/openai/v1" }}
    - name: "claude-conformance"
      provider: anthropic
      requestTransformation: *stripInternalHeaders
      params: {{ baseUrl: "{stub}/anthropic/v1" }}
    - name: "claude-conformance-legacy"
      provider: anthropic
      requestTransformation: *stripInternalHeaders
      params: {{ baseUrl: "{stub}/anthropic/v1" }}
    - name: "claude-conformance-cached"
      provider: anthropic
      requestTransformation: *stripInternalHeaders
      params: {{ baseUrl: "{stub}/anthropic/v1" }}
      promptCaching: {{}}
    - name: "gemini-conformance"
      provider: gemini
      requestTransformation: *stripInternalHeaders
      params: {{ baseUrl: "{stub}/gemini" }}
    # Live mode. Selected by header so a stub-mode run can never reach a provider.
    - name: "claude-*"
      provider: anthropic
      requestTransformation: *stripInternalHeaders
      matches:
        - headers:
            - name: x-bondren-route
              value: {{ exact: live }}
    - name: "claude-*"
      provider: anthropic
      promptCaching: {{}}
      requestTransformation: *stripInternalHeaders
      matches:
        - headers:
            - name: x-bondren-route
              value: {{ exact: live-cached }}
    - name: "gemini-*"
      provider: gemini
      requestTransformation: *stripInternalHeaders
      matches:
        - headers:
            - name: x-bondren-route
              value: {{ exact: live }}
{keyless}{bedrock}frontendPolicies:
  accessLog:
    database:
      add:
        bondren_feature: 'default(metadata.bondren_feature, request.headers["x-bondren-feature"])'
        bondren_mode: 'default(metadata.bondren_mode, request.headers["x-bondren-mode"])'
        bondren_route: 'default(metadata.bondren_route, request.headers["x-bondren-route"])'
"""

BEDROCK_ENTRY = """\
    - name: "{model}"
      provider: bedrock
      requestTransformation: *stripInternalHeaders
      params: {{ awsRegion: {region}, bedrockEndpointPreference: runtimeOnly{base} }}
{caching}      matches:
        - headers:
{headers}
      auth:
        aws:
          assumeRole:
{role}
"""


def bedrock_config(stub):
    """One model entry per Bedrock route and model, in the shape the product writes."""
    entries = []
    for name, route in BEDROCK_ROUTES.items():
        headers = [("x-bondren-route", name), ("x-bondren-mode", "byo"), ("authorization", "Bearer " + GATEWAY_SECRET)]
        if "tenant" in route:
            headers.insert(1, ("x-bondren-tenant", route["tenant"]))
        for model in route["models"]:
            entries.append(BEDROCK_ENTRY.format(
                model=model, region=route["region"],
                base="" if route.get("awsHost") else ', baseUrl: "%s%s"' % (stub, stubs.BEDROCK),
                caching="      promptCaching: {}\n" if route.get("promptCaching") else "",
                headers="\n".join('            - name: %s\n              value: { exact: "%s" }' % h for h in headers),
                role="\n".join('            %s: "%s"' % (key, route[key])
                               for key in ("roleArn", "externalId", "sessionName") if key in route)))
    return "".join(entries)


KEYLESS_ENTRY = """\
    - name: "{model}"
      provider: {provider}
      requestTransformation: *stripInternalHeaders
      params: {{ baseUrl: "{stub}{base}" }}
{caching}      matches:
        - headers:
{headers}
      auth:
        oauthTokenExchange:
          host: "{host}"
          path: "{path}"
          grantType: {grant}
          requestEncoding: json
{subject}
          additionalParams:
{params}
"""
# The subject of the exchange: the token the request carries, treated as the deployment's
# identity, or the token file an operator-assigned identity mounts.
REQUEST_IDENTITY = """\
          deploymentIdentity: true
          subjectToken:
            source:
              header: {{ name: %s }}
            tokenType: urn:ietf:params:oauth:token-type:jwt""" % IDENTITY_HEADER
FILE_IDENTITY = """\
          subjectTokenFile: /cfg/identity-{provider}.jwt
          subjectToken:
            tokenType: urn:ietf:params:oauth:token-type:jwt"""


def keyless_config(stub):
    """The keyless routes, in the shape the product writes: one per provider for each workspace,
    one per provider for an operator-assigned identity read from a file, and one whose token
    endpoint is not listening."""
    host = stub.split("://", 1)[1]
    entries = []
    for provider, config in KEYLESS.items():
        routes = [(config["route"], workspace, host, REQUEST_IDENTITY) for workspace in (WORKSPACE_A, WORKSPACE_B)]
        routes.append(("operator-" + provider, None, host, FILE_IDENTITY))
        routes.append((config["route"] + "-unreachable", None, "127.0.0.1:9", REQUEST_IDENTITY))
        for route, workspace, token_host, subject in routes:
            headers = [("x-bondren-route", route), ("x-bondren-mode", "byo"), ("authorization", "Bearer " + GATEWAY_SECRET)]
            if workspace:
                headers.insert(1, ("x-bondren-tenant", workspace))
            entries.append(KEYLESS_ENTRY.format(
                model=config["model"], provider=provider, stub=stub, base=config["base"],
                caching="      promptCaching: {}\n" if provider == "anthropic" else "",
                headers="\n".join('            - name: %s\n              value: { exact: "%s" }' % h for h in headers),
                host=token_host, path=config["endpoint"], grant=config["grant"],
                subject=subject.format(provider=provider),
                params="\n".join("            %s: '\"%s\"'" % item for item in config["params"].items())))
    return "".join(entries)


ROW_COLUMNS = (
    "http_status, error, has_payload, gen_ai_provider_name, gen_ai_request_model, gen_ai_response_model, input_tokens, "
    "output_tokens, total_tokens, cache_read_input_tokens, cache_creation_input_tokens, "
    "reasoning_tokens, cost, agentgateway_user, agentgateway_group, attributes_json"
)

SECRETS = [GATEWAY_SECRET, BASE_SECRET_ACCESS_KEY, WEB_IDENTITY_TOKEN]


def scrub(text):
    """Remove provider keys from text before it is printed."""
    for secret in SECRETS:
        text = text.replace(secret, "<redacted>")
    return text


class Failed(Exception):
    pass


class Gap(Exception):
    """A known upstream limitation: reported, not counted as a failure."""


def expect(condition, message):
    if not condition:
        raise Failed(message)


def same(actual, expected, what):
    if actual != expected:
        raise Failed("%s: got %s, want %s" % (what, json.dumps(actual)[:600], json.dumps(expected)[:600]))


def fixture(name, model, **changes):
    with open(os.path.join(HERE, "fixtures", name + ".json")) as f:
        body = json.load(f)
    body["model"] = model
    body.update(changes)
    return body


def docker(*args, check=True, capture=True):
    result = subprocess.run(("docker",) + args, stdout=subprocess.PIPE if capture else None,
                            stderr=subprocess.STDOUT if capture else None, text=True)
    if check and result.returncode != 0:
        raise RuntimeError("docker %s failed: %s" % (args[0], scrub(result.stdout or "")[-2000:]))
    return (result.stdout or "").strip()


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Reply:
    def __init__(self, status, headers, raw, tenant):
        self.status, self.headers, self.raw, self.tenant = status, headers, raw, tenant

    def parsed(self):
        expect(self.status == 200, "gateway answered %d: %s" % (self.status, scrub(self.raw.decode("utf-8", "replace"))[:600]))
        try:
            return product.parse_reply(self.raw)
        except product.ContractError as err:
            raise Failed("the product would reject this reply (%s): %s" % (err, scrub(self.raw.decode("utf-8", "replace"))[:900]))

    def error(self):
        return product.error_detail(self.raw)


class Lab:
    """The gateway under test with its request-log database, and the stub the stub-mode routes use."""

    def __init__(self, image, platform_arg=None, keep=False, record=None, web_identity=False):
        self.image, self.platform, self.keep, self.record = image, platform_arg, keep, record
        self.check = ""
        self.calls = 0
        self.id = uuid.uuid4().hex[:8]
        self.network = "agw-conformance-" + self.id
        self.postgres = self.network + "-pg"
        self.gateway = self.network + "-gw"
        # A second gateway whose own AWS credentials come from a web identity token file, as in
        # production, instead of static keys. Stub mode only.
        self.web_identity_gateway = self.network + "-gw-wi" if web_identity else None
        self.stub = stubs.Stub()
        self.tmp = None
        self.ports = {}
        # How many calls each tenant has made, to find the row of a call on a route that is
        # matched on its tenant and so cannot have a tenant of its own.
        self.sequence = {}
        # The identity an operator-assigned route reads from a file, per provider.
        self.operator_tokens = {provider: identity_token("operator", provider, 3600) for provider in KEYLESS}

    def __enter__(self):
        # Containers reach the host's loopback on Docker Desktop, the bridge address on Linux.
        stub_port = self.stub.start("127.0.0.1" if platform.system() == "Darwin" else "0.0.0.0")
        self.tmp = tempfile.TemporaryDirectory(prefix="agw-conformance-")
        os.chmod(self.tmp.name, 0o755)
        stub = "http://host.docker.internal:%d" % stub_port
        config = CONFIG.format(postgres=self.postgres, stub=stub, bedrock=bedrock_config(stub),
                               keyless=keyless_config(stub))
        files = [("config.yaml", config), ("catalog.json", json.dumps(CATALOG)), ("web-identity-token", WEB_IDENTITY_TOKEN)]
        files += [("identity-%s.jwt" % provider, token) for provider, token in self.operator_tokens.items()]
        for name, content in files:
            path = os.path.join(self.tmp.name, name)
            with open(path, "w") as f:
                f.write(content)
            os.chmod(path, 0o644)
        docker("network", "create", self.network)
        docker("run", "-d", "--name", self.postgres, "--network", self.network,
               "-e", "POSTGRES_USER=agw", "-e", "POSTGRES_PASSWORD=agw", "-e", "POSTGRES_DB=agw", POSTGRES_IMAGE)
        self._wait("postgres", lambda: "accepting" in docker(
            "exec", self.postgres, "pg_isready", "-U", "agw", "-d", "agw", check=False))
        # STS is the one AWS endpoint the gateway reaches through the AWS SDK, which takes its
        # address from the environment. Bedrock itself is redirected per route, by params.baseUrl.
        aws = {"AWS_ENDPOINT_URL_STS": stub + stubs.STS, "AWS_REGION": AMBIENT_REGION, "AWS_EC2_METADATA_DISABLED": "true"}
        self._start(self.gateway, dict(aws, AWS_ACCESS_KEY_ID=BASE_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY=BASE_SECRET_ACCESS_KEY))
        if self.web_identity_gateway:
            self._start(self.web_identity_gateway, dict(
                aws, AWS_WEB_IDENTITY_TOKEN_FILE="/cfg/web-identity-token", AWS_ROLE_ARN=GATEWAY_ROLE,
                AWS_ROLE_SESSION_NAME=GATEWAY_SESSION))
        return self

    def _start(self, name, env):
        self.ports[name] = free_port()
        run = ["run", "-d", "--name", name, "--network", self.network,
               "--add-host", "host.docker.internal:host-gateway", "--add-host", BEDROCK_AWS_HOST + ":127.0.0.1",
               "-p", "127.0.0.1:%d:4000" % self.ports[name], "-v", self.tmp.name + ":/cfg:ro"]
        for key, value in env.items():
            run += ["-e", "%s=%s" % (key, value)]
        if self.platform:
            run += ["--platform", self.platform]
        docker(*run, self.image, "-f", "/cfg/config.yaml")
        self._wait("gateway", lambda: self._listening(name))

    def __exit__(self, *exc):
        self.stub.stop()
        containers = [name for name in (self.gateway, self.web_identity_gateway, self.postgres) if name]
        if self.keep:
            print("kept: containers %s, network %s" % (" ".join(containers), self.network))
            return
        docker("rm", "-f", "-v", *containers, check=False)
        docker("network", "rm", self.network, check=False)
        self.tmp.cleanup()

    def _wait(self, what, ready, seconds=90):
        deadline = time.time() + seconds
        while time.time() < deadline:
            if ready():
                return
            time.sleep(0.5)
        raise RuntimeError("%s did not become ready:\n%s" % (what, self.logs()))

    def _listening(self, name):
        if "true" not in docker("inspect", "-f", "{{.State.Running}}", name, check=False):
            raise RuntimeError("the gateway container exited:\n" + self.logs(gateway=name))
        try:
            urllib.request.urlopen("http://127.0.0.1:%d/" % self.ports[name], timeout=2)
        except urllib.error.HTTPError:
            return True
        except OSError:
            return False
        return True

    def logs(self, tail=25, gateway=None):
        return scrub(docker("logs", "--tail", str(tail), gateway or self.gateway, check=False))

    def output(self):
        """Everything the gateways have written to stdout and stderr."""
        return "\n".join(docker("logs", name, check=False) for name in (self.gateway, self.web_identity_gateway) if name)

    def reload(self):
        """Have the gateways load their configuration again, unchanged in substance, and wait
        until each has."""
        gateways = [name for name in (self.gateway, self.web_identity_gateway) if name]

        def loads(name):
            return docker("logs", name, check=False).count("loaded config from")

        before = {name: loads(name) for name in gateways}
        with open(os.path.join(self.tmp.name, "config.yaml"), "a") as f:
            f.write("# reloaded %s\n" % uuid.uuid4().hex)
        self._wait("configuration reload", lambda: all(loads(name) > before[name] for name in gateways), seconds=30)
        # The line is logged just before the new routes replace the old ones.
        time.sleep(0.5)

    def call(self, body, key, route="stub", path="/v1/responses", purpose="assist", tenant=None, gateway=None,
             headers=None):
        """One product request: the caller's provider key as the bearer credential, plus the
        attribution headers the product sets. Each call gets its own synthetic tenant unless the
        route is matched on one."""
        tenant = tenant or str(uuid.uuid4())
        self.sequence[tenant] = self.sequence.get(tenant, 0) + 1
        request = urllib.request.Request(
            "http://127.0.0.1:%d%s" % (self.ports[gateway or self.gateway], path), method="POST",
            data=json.dumps(body, separators=(",", ":")).encode(),
            headers=dict({"Content-Type": "application/json", "Authorization": "Bearer " + key,
                          "x-bondren-tenant": tenant, "x-bondren-purpose": purpose,
                          "x-bondren-feature": "conformance", "x-bondren-mode": "byo", "x-bondren-route": route},
                         **(headers or {})))
        try:
            with urllib.request.urlopen(request, timeout=300) as response:
                reply = Reply(response.status, dict(response.headers), response.read(), tenant)
        except urllib.error.HTTPError as err:
            reply = Reply(err.code, dict(err.headers), err.read(), tenant)
        reply.sequence = self.sequence[tenant]
        if self.record:
            self.calls += 1
            name = "%s-%02d.response.json" % (self.check, self.calls)
            with open(os.path.join(self.record, name), "w") as f:
                json.dump({"status": reply.status, "body": reply.raw.decode("utf-8", "replace")}, f, indent=1)
        return reply

    def sql(self, statement):
        return docker("exec", self.postgres, "psql", "-U", "agw", "-d", "agw", "-tAc", statement)

    def row(self, reply):
        """The request_logs row the gateway wrote for a call. Rows are written after the reply.
        Calls are made one at a time, so a tenant's rows are in the order of its calls."""
        statement = ("SELECT row_to_json(t) FROM (SELECT %s FROM request_logs WHERE agentgateway_user = '%s' "
                     "ORDER BY started_at OFFSET %d LIMIT 1) t"
                     % (ROW_COLUMNS, uuid.UUID(reply.tenant), reply.sequence - 1))
        deadline = time.time() + 15
        while time.time() < deadline:
            out = self.sql(statement)
            if out.startswith("{"):
                return json.loads(out)
            time.sleep(0.3)
        raise Failed("no request_logs row was written for the call")


def price(usage):
    """Cost of a request at the pinned stub-mode rates, from token counts by billing class."""
    per_token = {"input": RATES["input"], "output": RATES["output"], "cache_read": RATES["cacheRead"],
                 "cache_write": RATES["cacheWrite"], "cache_write_1h": RATES["cacheWriteDetails"]["1h"]}
    return sum(tokens * float(per_token[kind]) for kind, tokens in usage.items()) / 1e6


def check_row(lab, reply, provider, model, tokens, cost, route="stub"):
    row = lab.row(reply)
    same(row["http_status"], 200, "request_logs.http_status")
    same(row["gen_ai_provider_name"], provider, "request_logs.gen_ai_provider_name")
    same(row["gen_ai_request_model"], model, "request_logs.gen_ai_request_model")
    for column, value in tokens.items():
        same(row[column], value, "request_logs." + column)
    expect(row["cost"] is not None and abs(row["cost"] - cost) < 1e-9,
           "request_logs.cost: got %r, want %.6f" % (row["cost"], cost))
    same(row["agentgateway_user"], reply.tenant, "request_logs.agentgateway_user")
    same(row["agentgateway_group"], "assist", "request_logs.agentgateway_group")
    attributes = row["attributes_json"]
    for key, value in (("bondren_feature", "conformance"), ("bondren_mode", "byo"), ("bondren_route", route)):
        same(attributes.get(key), value, "request_logs.attributes_json." + key)
    return row


def upstream(lab, path, count=1):
    """The requests the stub received for the checks' last calls, all on the expected endpoint."""
    requests = lab.stub.take()
    same([r["path"] for r in requests], [path] * count, "upstream requests")
    for r in requests:
        leaked = sorted(k for k in r["headers"] if k.startswith("x-bondren-"))
        same(leaked, [], "leaked internal x-bondren-* headers upstream")
    return requests if count != 1 else requests[0]


# ---- stub mode ---------------------------------------------------------------------------------

STUB_CHECKS = []
LIVE_CHECKS = []


def stub_check(fn):
    STUB_CHECKS.append(fn)
    return fn


def live_check(fn):
    LIVE_CHECKS.append(fn)
    return fn


OPENAI = "/openai/v1/responses"
ANTHROPIC = "/anthropic/v1/messages"
GEMINI = "/gemini/v1beta/openai/chat/completions"
TOOL_SCHEMA = {"type": "object", "properties": {"echo": {"type": "string"}}, "required": ["echo"],
               "additionalProperties": False}
OPENAI_TOKENS = {"input_tokens": 8120, "output_tokens": 400, "total_tokens": 8520,
                 "cache_read_input_tokens": 5000, "reasoning_tokens": 340}
OPENAI_COST = price({"input": 8120 - 5000, "cache_read": 5000, "output": 400})


@stub_check
def openai_passes_requests_through(lab):
    """OpenAI entries are a passthrough: every product shape reaches the provider unchanged."""
    for name in ("text", "forced-strict-tool", "background", "text-format", "image"):
        body = fixture(name, "gpt-conformance")
        reply = lab.call(body, "openai-key-" + name)
        sent = upstream(lab, OPENAI)
        same(sent["body"], body, "upstream body for " + name)
        same(sent["headers"].get("authorization"), "Bearer openai-key-" + name, "upstream authorization")
        expect("x-api-key" not in sent["headers"], "x-api-key must not be sent to OpenAI")
        parsed = reply.parsed()
        if name == "text":
            same(parsed["text"], stubs.TEXT_MARKER, "reply text")
            same(parsed["usage"], {"input_tokens": 8120, "output_tokens": 400, "cached_tokens": 5000}, "reply usage")
            check_row(lab, reply, "openai", "gpt-conformance", OPENAI_TOKENS, OPENAI_COST)
        if name == "forced-strict-tool":
            same(parsed["calls"], [{"id": "call_conformance", "name": "probe_tool", "arguments": {"echo": stubs.TOOL_MARKER}}], "tool call")


@stub_check
def openai_tool_loop_replays_reasoning(lab):
    first_body = fixture("forced-strict-tool", "gpt-conformance")
    first = lab.call(first_body, "openai-key").parsed()
    upstream(lab, OPENAI)
    second_body = product.replay_input(first_body, first, "Invalid input: echo must be the word pineapple.")
    second = lab.call(second_body, "openai-key").parsed()
    sent = upstream(lab, OPENAI)
    same(sent["body"]["input"], second_body["input"], "replayed input upstream")
    expect(any(item.get("encrypted_content") == stubs.OPENAI_REASONING for item in sent["body"]["input"]),
           "encrypted reasoning did not reach the provider")
    same(second["calls"][0]["arguments"], {"echo": stubs.CORRECTED_MARKER}, "corrected tool call")


@stub_check
def openai_embeddings(lab):
    body = fixture("embeddings", "text-embedding-conformance")
    reply = lab.call(body, "openai-key", path="/v1/embeddings", purpose="embed")
    sent = upstream(lab, "/openai/v1/embeddings")
    same(sent["body"], body, "upstream embeddings body")
    same(sent["headers"].get("authorization"), "Bearer openai-key", "upstream authorization")
    expect(reply.status == 200, "embeddings answered %d" % reply.status)
    vector = json.loads(reply.raw)["data"][0]["embedding"]
    expect(len(vector) == 1536 and vector[0] == 0.25 and vector[-1] == 0.25, "embedding did not round-trip")
    row = lab.row(reply)
    same([row["gen_ai_provider_name"], row["input_tokens"], row["agentgateway_group"]], ["openai", 12, "embed"], "embeddings row")


@stub_check
def openai_errors_pass_through(lab):
    error = {"error": {"message": "Rate limit reached", "type": "rate_limit_error", "code": "rate_limit_exceeded", "param": None}}
    lab.stub.force(429, error, {"retry-after": "7"})
    reply = lab.call(fixture("text", "gpt-conformance"), "openai-key")
    upstream(lab, OPENAI)
    same([reply.status, reply.headers.get("retry-after")], [429, "7"], "status and retry-after")
    same(json.loads(reply.raw), error, "error body")


ANTHROPIC_USAGE = {"input_tokens": 8120, "output_tokens": 400, "cached_tokens": 5000}
# The log counts cache reads and writes inside input_tokens for every provider.
ANTHROPIC_TOKENS = {"input_tokens": 8120, "output_tokens": 400, "total_tokens": 8520, "cache_read_input_tokens": 5000,
                    "cache_creation_input_tokens": 3000, "reasoning_tokens": 340}
# 3000 cache-write tokens, 1000 of them at the one-hour rate.
ANTHROPIC_COST = price({"input": 120, "cache_read": 5000, "cache_write": 2000, "cache_write_1h": 1000, "output": 400})


def anthropic_headers(sent, key):
    same(sent["headers"].get("x-api-key"), key, "upstream x-api-key")
    expect("authorization" not in sent["headers"], "the bearer credential must not be forwarded to Anthropic")
    expect(sent["headers"].get("anthropic-version"), "anthropic-version header is missing")


@stub_check
def anthropic_text(lab):
    body = fixture("text", "claude-conformance")
    reply = lab.call(body, "anthropic-key-text")
    sent = upstream(lab, ANTHROPIC)
    anthropic_headers(sent, "anthropic-key-text")
    same(sent["body"], {
        "model": "claude-conformance", "max_tokens": 256, "system": "You are a careful assistant.",
        "messages": [{"role": "user", "content": [{"type": "text", "text": "Reply with the single word ok."}]}],
    }, "upstream Messages request")
    parsed = reply.parsed()
    same(parsed["text"], stubs.TEXT_MARKER, "reply text")
    same(parsed["usage"], ANTHROPIC_USAGE, "reply usage")
    same([item["type"] for item in parsed["replay"]], ["reasoning", "message"], "reply output items")
    check_row(lab, reply, "anthropic", "claude-conformance", ANTHROPIC_TOKENS, ANTHROPIC_COST)


@stub_check
def anthropic_forced_strict_tool(lab):
    reply = lab.call(fixture("forced-strict-tool", "claude-conformance"), "anthropic-key")
    sent = upstream(lab, ANTHROPIC)
    same(sent["body"]["tools"], [{"name": "probe_tool", "description": "Echo a word back.",
                                  "input_schema": TOOL_SCHEMA, "strict": True}], "upstream tools")
    same(sent["body"]["tool_choice"], {"type": "tool", "name": "probe_tool"}, "upstream tool_choice")
    parsed = reply.parsed()
    same(parsed["calls"], [{"id": "toolu_01conformance", "name": "probe_tool", "arguments": {"echo": stubs.TOOL_MARKER}}], "tool call")
    same([item["type"] for item in parsed["replay"]], ["reasoning", "message", "function_call"], "reply output items")


@stub_check
def anthropic_tool_loop_replays_signed_thinking(lab):
    first_body = fixture("forced-strict-tool", "claude-conformance")
    first = lab.call(first_body, "anthropic-key").parsed()
    upstream(lab, ANTHROPIC)
    second_body = product.replay_input(first_body, first, "Invalid input: echo must be the word pineapple.")
    # Reasoning the provider did not sign (another provider's, here) is dropped, not refused.
    second_body["input"].insert(1, {"type": "reasoning", "id": "rs_other", "summary": [],
                                    "encrypted_content": stubs.OPENAI_REASONING})
    second = lab.call(second_body, "anthropic-key").parsed()
    sent = upstream(lab, ANTHROPIC)
    same(sent["body"]["messages"][1:], [
        {"role": "assistant", "content": [
            {"type": "thinking", "thinking": stubs.ANTHROPIC_THINKING, "signature": stubs.ANTHROPIC_SIGNATURE},
            {"type": "text", "text": "Checking the supplied evidence."},
            {"type": "tool_use", "id": "toolu_01conformance", "name": "probe_tool", "input": {"echo": stubs.TOOL_MARKER}},
        ]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_01conformance",
                                      "content": "Invalid input: echo must be the word pineapple."}]},
    ], "replayed assistant turn upstream")
    same(second["calls"][0]["arguments"], {"echo": stubs.CORRECTED_MARKER}, "corrected tool call")


@stub_check
def anthropic_effort(lab):
    def thinking(model, effort, max_output_tokens=4096):
        body = fixture("text", model, max_output_tokens=max_output_tokens)
        if effort:
            body["reasoning"] = {"effort": effort}
        lab.call(body, "anthropic-key").parsed()
        sent = upstream(lab, ANTHROPIC)["body"]
        return sent.get("thinking"), sent.get("output_config")

    same(thinking("claude-conformance", "high"), ({"type": "adaptive"}, {"effort": "high"}), "adaptive model, effort high")
    same(thinking("claude-conformance", "minimal"), ({"type": "adaptive"}, {"effort": "low"}), "adaptive model, effort minimal")
    same(thinking("claude-conformance", "none"), (None, None), "adaptive model, effort none")
    same(thinking("claude-conformance", None), (None, None), "adaptive model, no effort")
    same(thinking("claude-conformance-legacy", "medium"), ({"type": "enabled", "budget_tokens": 2048}, None), "budget model, effort medium")


@stub_check
def anthropic_background_request(lab):
    """The product marks background work service_tier=flex. Anthropic has no such tier: it is dropped."""
    reply = lab.call(fixture("background", "claude-conformance"), "anthropic-key")
    sent = upstream(lab, ANTHROPIC)["body"]
    expect("service_tier" not in sent, "service_tier must not be sent to Anthropic")
    same([sent.get("thinking"), sent.get("output_config")], [{"type": "adaptive"}, {"effort": "high"}], "effort upstream")
    same(reply.parsed()["calls"][0]["name"], "probe_tool", "tool call")


@stub_check
def anthropic_text_format(lab):
    body = fixture("text-format", "claude-conformance")
    reply = lab.call(body, "anthropic-key")
    sent = upstream(lab, ANTHROPIC)["body"]
    same(sent.get("output_config"), {"format": {"type": "json_schema", "schema": body["text"]["format"]["schema"]}},
         "upstream output_config")
    same(json.loads(reply.parsed()["text"]), {"echo": stubs.STRUCTURED_MARKER}, "structured reply")


@stub_check
def anthropic_image(lab):
    body = fixture("image", "claude-conformance")
    lab.call(body, "anthropic-key").parsed()
    sent = upstream(lab, ANTHROPIC)["body"]
    data = body["input"][0]["content"][1]["image_url"].split(",", 1)[1]
    same(sent["messages"][0]["content"], [
        {"type": "text", "text": "What colour is this square?"},
        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": data}},
    ], "upstream image content")


@stub_check
def anthropic_prompt_caching_policy(lab):
    """A route with the promptCaching policy marks the system prompt and the conversation prefix."""
    body = fixture("text", "claude-conformance-cached", instructions="Stay factual and brief. " * 400)
    body["input"] = [
        {"role": "user", "content": [{"type": "input_text", "text": "Hello"}]},
        {"role": "assistant", "content": "Hi"},
        {"role": "user", "content": [{"type": "input_text", "text": "Reply with the single word ok."}]},
    ]
    lab.call(body, "anthropic-key").parsed()
    sent = upstream(lab, ANTHROPIC)["body"]
    mark = {"type": "ephemeral"}
    expect(isinstance(sent.get("system"), list) and sent["system"][-1].get("cache_control") == mark,
           "system prompt carries no cache mark: %s" % json.dumps(sent.get("system"))[:200])
    same(sent["messages"][1]["content"][-1].get("cache_control"), mark, "cache mark on the conversation prefix")
    # Without the policy nothing is marked.
    lab.call(dict(body, model="claude-conformance"), "anthropic-key").parsed()
    expect("cache_control" not in json.dumps(upstream(lab, ANTHROPIC)["body"]), "cache marks without the policy")


@stub_check
def anthropic_output_limit(lab):
    lab.stub.force(200, {
        "id": "msg_01limit", "type": "message", "role": "assistant", "model": "claude-conformance",
        "content": [{"type": "text", "text": "The answer begins"}], "stop_reason": "max_tokens",
        "stop_sequence": None, "usage": {"input_tokens": 18, "output_tokens": 4}})
    reply = lab.call(fixture("text", "claude-conformance"), "anthropic-key")
    upstream(lab, ANTHROPIC)
    try:
        product.parse_reply(reply.raw)
    except product.OutputLimit:
        return
    except product.ContractError as err:
        raise Failed("a max_tokens stop must read as the output limit, got: %s" % err)
    raise Failed("a max_tokens stop was reported as a completed reply")


@stub_check
def anthropic_streaming_is_refused(lab):
    reply = lab.call(fixture("text", "claude-conformance", stream=True), "anthropic-key")
    same(lab.stub.take(), [], "upstream requests for a streaming request")
    expect(reply.status == 400 and b"unsupported conversion" in reply.raw,
           "streaming must be refused as an unsupported conversion, got %d %r" % (reply.status, reply.raw[:200]))


@stub_check
def anthropic_errors_keep_the_provider_detail(lab):
    cases = (
        (429, "rate_limit_error", "This request would exceed your organization's rate limit.", "rate_limit_exceeded", {"retry-after": "7"}),
        (401, "authentication_error", "invalid x-api-key", "invalid_api_key", {}),
        (400, "invalid_request_error", "max_tokens: 9999999 > 128000, which is the maximum allowed", "", {}),
        (404, "not_found_error", "model: claude-conformance", "", {}),
        (529, "overloaded_error", "Overloaded", "server_is_overloaded", {}),
    )
    for status, kind, message, code, headers in cases:
        lab.stub.force(status, {"type": "error", "error": {"type": kind, "message": message}}, headers)
        reply = lab.call(fixture("text", "claude-conformance"), "anthropic-key")
        upstream(lab, ANTHROPIC)
        same(reply.status, status, "status for " + kind)
        same(reply.error(), {"code": code, "message": message, "type": kind}, "error for " + kind)
        if headers:
            same(reply.headers.get("retry-after"), headers["retry-after"], "retry-after")


@stub_check
def gemini_text_and_tool(lab):
    reply = lab.call(fixture("text", "gemini-conformance"), "gemini-key-text")
    sent = upstream(lab, GEMINI)
    same(sent["headers"].get("authorization"), "Bearer gemini-key-text", "upstream authorization")
    same(sent["body"]["messages"], [
        {"role": "developer", "content": "You are a careful assistant."},
        {"role": "user", "content": [{"type": "text", "text": "Reply with the single word ok."}]},
    ], "upstream messages")
    same(sent["body"].get("max_completion_tokens"), 256, "upstream max_completion_tokens")
    parsed = reply.parsed()
    same(parsed["text"], stubs.TEXT_MARKER, "reply text")
    same(parsed["usage"], {"input_tokens": 8120, "output_tokens": 400, "cached_tokens": 5000}, "reply usage")
    check_row(lab, reply, "gcp.gemini", "gemini-conformance", OPENAI_TOKENS, OPENAI_COST)

    reply = lab.call(fixture("background", "gemini-conformance"), "gemini-key")
    sent = upstream(lab, GEMINI)["body"]
    same(sent["tools"], [{"type": "function", "function": {"name": "probe_tool", "description": "Echo a word back.",
                                                           "parameters": TOOL_SCHEMA, "strict": True}}], "upstream tools")
    same(sent["tool_choice"], {"type": "function", "function": {"name": "probe_tool"}}, "upstream tool_choice")
    same(sent.get("reasoning_effort"), "high", "upstream reasoning_effort")
    same(reply.parsed()["calls"], [{"id": "function-call-conformance", "name": "probe_tool",
                                    "arguments": {"echo": stubs.TOOL_MARKER}}], "tool call")


@stub_check
def gemini_tool_loop_replays_thought_signature(lab):
    first_body = fixture("forced-strict-tool", "gemini-conformance")
    first = lab.call(first_body, "gemini-key").parsed()
    upstream(lab, GEMINI)
    second = lab.call(product.replay_input(first_body, first, "Invalid input: echo must be the word pineapple."), "gemini-key").parsed()
    messages = upstream(lab, GEMINI)["body"]["messages"]
    call = next(m for m in messages if m.get("role") == "assistant")["tool_calls"][0]
    same(call.get("extra_content"), {"google": {"thought_signature": stubs.GEMINI_SIGNATURE}}, "replayed thought signature")
    same(messages[-1], {"role": "tool", "tool_call_id": "function-call-conformance",
                        "content": "Invalid input: echo must be the word pineapple."}, "tool result upstream")
    same(second["calls"][0]["arguments"], {"echo": stubs.CORRECTED_MARKER}, "corrected tool call")


@stub_check
def gemini_text_format(lab):
    body = fixture("text-format", "gemini-conformance")
    reply = lab.call(body, "gemini-key")
    sent = upstream(lab, GEMINI)["body"]
    same((sent.get("response_format") or {}).get("type"), "json_schema", "upstream response_format")
    same(sent["response_format"]["json_schema"].get("schema"), body["text"]["format"]["schema"], "upstream schema")
    same(json.loads(reply.parsed()["text"]), {"echo": stubs.STRUCTURED_MARKER}, "structured reply")


@stub_check
def gemini_errors(lab):
    lab.stub.force(429, [{"error": {"code": 429, "message": "Resource has been exhausted (e.g. check quota).",
                                    "status": "RESOURCE_EXHAUSTED"}}], {"retry-after": "7"})
    reply = lab.call(fixture("text", "gemini-conformance"), "gemini-key")
    upstream(lab, GEMINI)
    same([reply.status, reply.headers.get("retry-after")], [429, "7"], "status and retry-after")
    same(reply.error(), {"code": "RESOURCE_EXHAUSTED", "message": "Resource has been exhausted (e.g. check quota).",
                         "type": "rate_limit_error"}, "error")


@stub_check
def gemini_image(lab):
    lab.call(fixture("image", "gemini-conformance"), "gemini-key").parsed()
    content = upstream(lab, GEMINI)["body"]["messages"][-1]["content"]
    if not any(part.get("type") == "image_url" for part in content if isinstance(part, dict)):
        raise Gap("the Responses to chat-completions conversion drops input_image parts, so an image "
                  "never reaches a Gemini model (upstream behaviour, unchanged by the fork)")


# The request_logs counts for the stub's Converse usage. Converse reports no reasoning tokens.
BEDROCK_TOKENS = dict(ANTHROPIC_TOKENS, reasoning_tokens=0)
BEDROCK_TOOL_CALL = [{"id": "tooluse_conformance", "name": "probe_tool", "arguments": {"echo": stubs.TOOL_MARKER}}]
BEDROCK_THINKING = {"reasoningContent": {"reasoningText": {"text": stubs.ANTHROPIC_THINKING,
                                                          "signature": stubs.ANTHROPIC_SIGNATURE}}}


def bedrock_call(lab, body, route="bedrock", **options):
    """One product request to a Bedrock route: the bearer credential is the gateway caller secret."""
    return lab.call(body, GATEWAY_SECRET, route=route, **options)


def aws_requests(lab):
    """What reached AWS since the last look: the STS action, or the path of anything else."""
    return [r["form"].get("Action") if "form" in r else r["path"] for r in lab.stub.take()]


def bedrock_upstream(lab, route="bedrock", model=BEDROCK_MODEL):
    """The Converse request the stub received for a check's last call, once it is shown how it got
    there: only STS before it, nothing of the caller's forwarded to AWS, and a SigV4 signature made
    with the credential STS issued for exactly this route's role. The STS requests that preceded
    it are returned under "sts"; there are none while the gateway holds the role's credential."""
    requests = lab.stub.take()
    expect(requests, "nothing reached the stub")
    for r in requests:
        same(sorted(k for k in r["headers"] if k.startswith("x-bondren-")), [], "internal x-bondren-* headers sent to AWS")
        expect(GATEWAY_SECRET not in json.dumps(r["headers"]) + r["raw"].decode("utf-8", "replace"),
               "the gateway caller secret was sent to AWS on %s" % r["path"])
    sent, sts = requests[-1], requests[:-1]
    same([r["path"].rstrip("/") for r in sts], [stubs.STS] * len(sts), "requests before the Bedrock call")
    same(sent["path"], "%s/model/%s/converse" % (stubs.BEDROCK, model), "Bedrock path")
    config = BEDROCK_ROUTES[route]
    signed = stubs.sigv4(sent)
    expect(signed, "the Bedrock call is not SigV4-signed: %r" % sent["headers"].get("authorization", "")[:40])
    same([signed["region"], signed["service"]], [config["region"], "bedrock"], "Bedrock signing region and service")
    issued = next((c for c in lab.stub.issued if c["AccessKeyId"] == signed["key_id"]), None)
    expect(issued, "the Bedrock call is signed with %s, a key STS did not issue" % signed["key_id"])
    same({key: issued.get(key) for key in ("Action", "RoleArn", "ExternalId", "RoleSessionName")},
         {"Action": "AssumeRole", "RoleArn": config["roleArn"], "ExternalId": config.get("externalId"),
          "RoleSessionName": config["sessionName"]}, "the AssumeRole call behind the signing credential")
    same(sent["headers"].get("x-amz-security-token"), issued["SessionToken"], "x-amz-security-token")
    expect({"host", "x-amz-date", "x-amz-security-token"} <= set(signed["headers"]),
           "the Bedrock signature does not cover %s" % signed["headers"])
    same(signed["signature"], stubs.sigv4_signature(sent, issued["SecretAccessKey"]), "Bedrock signature")
    return dict(sent, sts=sts)


def base_signed(request, region, key_id, secret_access_key, session_token=None):
    """An AssumeRole request is signed for STS, in the route's region, with the gateway's own credential."""
    signed = stubs.sigv4(request)
    expect(signed, "the AssumeRole call is not SigV4-signed")
    same([signed["key_id"], signed["region"], signed["service"]], [key_id, region, "sts"], "AssumeRole signing scope")
    same(request["headers"].get("x-amz-security-token"), session_token, "AssumeRole session token")
    same(signed["signature"], stubs.sigv4_signature(request, secret_access_key), "AssumeRole signature")


@stub_check
def bedrock_text(lab):
    body = fixture("text", BEDROCK_MODEL)
    reply = bedrock_call(lab, body)
    sent = bedrock_upstream(lab)
    same(sent["body"], {
        "messages": [{"role": "user", "content": [{"text": "Reply with the single word ok."}]}],
        "system": [{"text": "You are a careful assistant."}],
        "inferenceConfig": {"maxTokens": 256},
    }, "upstream Converse request")
    parsed = reply.parsed()
    same(parsed["text"], stubs.TEXT_MARKER, "reply text")
    same(parsed["usage"], ANTHROPIC_USAGE, "reply usage")
    same([item["type"] for item in parsed["replay"]], ["reasoning", "message"], "reply output items")
    check_row(lab, reply, "aws.bedrock", BEDROCK_MODEL, BEDROCK_TOKENS, ANTHROPIC_COST, route="bedrock")


@stub_check
def bedrock_route_as_the_product_writes_it(lab):
    """Matched on route, tenant, mode and the caller secret; the customer's role assumed with the
    route's external ID and session name; the prompt cached by policy."""
    route = BEDROCK_ROUTES["bedrock-target"]
    body = fixture("text", BEDROCK_MODEL, instructions="Stay factual and brief. " * 400)
    body["input"] = [
        {"role": "user", "content": [{"type": "input_text", "text": "Hello"}]},
        {"role": "assistant", "content": "Hi"},
        {"role": "user", "content": [{"type": "input_text", "text": "Reply with the single word ok."}]},
    ]
    reply = bedrock_call(lab, body, route="bedrock-target", tenant=TARGET_TENANT)
    sent = bedrock_upstream(lab, "bedrock-target")
    same([r["form"] for r in sent["sts"]], [{
        "Action": "AssumeRole", "Version": "2011-06-15", "RoleArn": route["roleArn"],
        "RoleSessionName": route["sessionName"], "ExternalId": route["externalId"]}], "AssumeRole request")
    base_signed(sent["sts"][0], route["region"], BASE_ACCESS_KEY_ID, BASE_SECRET_ACCESS_KEY)
    mark = {"cachePoint": {"type": "default"}}
    same(sent["body"]["system"], [{"text": body["instructions"]}, mark], "system prompt and its cache point")
    same(sent["body"]["messages"][1]["content"], [{"text": "Hi"}, mark], "cache point on the conversation prefix")
    reply.parsed()
    check_row(lab, reply, "aws.bedrock", BEDROCK_MODEL, BEDROCK_TOKENS, ANTHROPIC_COST, route="bedrock-target")

    # The credential is kept: the next request does not go back to STS.
    bedrock_call(lab, body, route="bedrock-target", tenant=TARGET_TENANT).parsed()
    same(bedrock_upstream(lab, "bedrock-target")["sts"], [], "STS requests while the role's credential is held")

    # Another tenant, or a caller without the gateway secret, does not reach the route.
    for reply in (bedrock_call(lab, body, route="bedrock-target"),
                  lab.call(body, "not-the-gateway-secret", route="bedrock-target", tenant=TARGET_TENANT)):
        same([reply.status, reply.error()["code"]], [404, "model_not_found"], "reply to a request the route does not match")
    same(lab.stub.take(), [], "upstream requests for unmatched callers")


@stub_check
def bedrock_route_without_external_id(lab):
    """The product verifies a connection through a route that has no external ID: none is sent."""
    route = BEDROCK_ROUTES["bedrock-no-external-id"]
    bedrock_call(lab, fixture("text", BEDROCK_MODEL), route="bedrock-no-external-id").parsed()
    sent = bedrock_upstream(lab, "bedrock-no-external-id")
    same([r["form"] for r in sent["sts"]], [{
        "Action": "AssumeRole", "Version": "2011-06-15", "RoleArn": route["roleArn"],
        "RoleSessionName": route["sessionName"]}], "AssumeRole request")


@stub_check
def bedrock_runtime_host(lab):
    """Without a base URL the call goes to the Runtime host of the route's region."""
    reply = bedrock_call(lab, fixture("text", BEDROCK_MODEL), route="bedrock-aws-host")
    same(aws_requests(lab), ["AssumeRole"], "requests that reached the stub")
    expect(reply.status >= 500, "a call to an unreachable host answered %d" % reply.status)
    same(lab.row(reply)["attributes_json"].get("endpoint"), BEDROCK_AWS_HOST + ":443", "upstream endpoint")


@stub_check
def bedrock_forced_strict_tool(lab):
    reply = bedrock_call(lab, fixture("forced-strict-tool", BEDROCK_BUDGET_MODEL))
    sent = bedrock_upstream(lab, model=BEDROCK_BUDGET_MODEL)["body"]
    spec = sent["toolConfig"]["tools"][0]["toolSpec"]
    same({key: spec.get(key) for key in ("name", "description", "inputSchema")},
         {"name": "probe_tool", "description": "Echo a word back.", "inputSchema": {"json": TOOL_SCHEMA}}, "upstream tool")
    same(sent["toolConfig"]["toolChoice"], {"tool": {"name": "probe_tool"}}, "upstream toolChoice")
    parsed = reply.parsed()
    same(parsed["calls"], BEDROCK_TOOL_CALL, "tool call")
    same([item["type"] for item in parsed["replay"]], ["reasoning", "message", "function_call"], "reply output items")


@stub_check
def bedrock_strict_tool(lab):
    bedrock_call(lab, fixture("forced-strict-tool", BEDROCK_BUDGET_MODEL)).parsed()
    sent = bedrock_upstream(lab, model=BEDROCK_BUDGET_MODEL)["body"]
    if sent["toolConfig"]["tools"][0]["toolSpec"].get("strict") is not True:
        raise Gap("the Responses to Converse conversion drops a function tool's strict flag (Converse has "
                  "toolSpec.strict), so Bedrock is not asked to hold the tool input to its schema (upstream "
                  "behaviour, unchanged by the fork)")


@stub_check
def bedrock_tool_loop_replays_signed_reasoning(lab):
    first_body = fixture("forced-strict-tool", BEDROCK_BUDGET_MODEL)
    first = bedrock_call(lab, first_body).parsed()
    bedrock_upstream(lab, model=BEDROCK_BUDGET_MODEL)
    second_body = product.replay_input(first_body, first, "Invalid input: echo must be the word pineapple.")
    # Reasoning another provider encrypted carries nothing Bedrock can read: it is dropped, not refused.
    second_body["input"].insert(1, {"type": "reasoning", "id": "rs_other", "summary": [],
                                    "encrypted_content": stubs.OPENAI_REASONING})
    second = bedrock_call(lab, second_body).parsed()
    sent = bedrock_upstream(lab, model=BEDROCK_BUDGET_MODEL)["body"]
    same(sent["messages"][1:], [
        {"role": "assistant", "content": [
            BEDROCK_THINKING,
            {"text": "Checking the supplied evidence."},
            {"toolUse": {"toolUseId": "tooluse_conformance", "name": "probe_tool", "input": {"echo": stubs.TOOL_MARKER}}},
        ]},
        {"role": "user", "content": [{"toolResult": {
            "toolUseId": "tooluse_conformance", "status": None,
            "content": [{"text": "Invalid input: echo must be the word pineapple."}]}}]},
    ], "replayed assistant turn upstream")
    same(second["calls"][0]["arguments"], {"echo": stubs.CORRECTED_MARKER}, "corrected tool call")


@stub_check
def bedrock_unsigned_reasoning_is_dropped(lab):
    """Claude on Bedrock refuses a thinking block without its signature, so reasoning text that
    has none is left out: a reasoning item from a provider that does not sign, or a reply's own
    item once its encrypted_content is lost."""
    body = fixture("text", BEDROCK_MODEL)
    body["input"] = [
        body["input"][0],
        {"type": "reasoning", "id": "rs_unsigned", "summary": [],
         "content": [{"type": "reasoning_text", "text": "An unsigned thought."}]},
        {"type": "message", "id": "msg_earlier", "role": "assistant", "status": "completed",
         "content": [{"type": "output_text", "text": "ok", "annotations": []}]},
        {"role": "user", "content": [{"type": "input_text", "text": "Again."}]},
    ]
    bedrock_call(lab, body).parsed()
    same(bedrock_upstream(lab)["body"]["messages"][1], {"role": "assistant", "content": [{"text": "ok"}]},
         "assistant turn upstream after unsigned reasoning")

    first_body = fixture("forced-strict-tool", BEDROCK_BUDGET_MODEL)
    first = bedrock_call(lab, first_body).parsed()
    bedrock_upstream(lab, model=BEDROCK_BUDGET_MODEL)
    second_body = product.replay_input(first_body, first, "Invalid input: echo must be the word pineapple.")
    stripped = [item.pop("encrypted_content") for item in second_body["input"] if item.get("type") == "reasoning"]
    same(len(stripped), 1, "reasoning items in the reply")
    bedrock_call(lab, second_body).parsed()
    same(bedrock_upstream(lab, model=BEDROCK_BUDGET_MODEL)["body"]["messages"][1], {"role": "assistant", "content": [
        {"text": "Checking the supplied evidence."},
        {"toolUse": {"toolUseId": "tooluse_conformance", "name": "probe_tool", "input": {"echo": stubs.TOOL_MARKER}}},
    ]}, "replayed assistant turn upstream without its signature")


def bedrock_adaptive(effort):
    return {"thinking": {"type": "adaptive"}, "output_config": {"effort": effort}}


def bedrock_budget(tokens):
    return {"thinking": {"type": "enabled", "budget_tokens": tokens}}


@stub_check
def bedrock_effort(lab):
    def thinking(model, effort, max_output_tokens=4096):
        body = fixture("text", model, max_output_tokens=max_output_tokens)
        if effort:
            body["reasoning"] = {"effort": effort}
        bedrock_call(lab, body).parsed()
        return bedrock_upstream(lab, model=model)["body"].get("additionalModelRequestFields")

    same(thinking(BEDROCK_MODEL, "high"), bedrock_adaptive("high"), "adaptive model, effort high")
    same(thinking(BEDROCK_MODEL, "minimal"), bedrock_adaptive("low"), "adaptive model, effort minimal")
    same(thinking(BEDROCK_MODEL, "none"), None, "adaptive model, effort none")
    same(thinking(BEDROCK_MODEL, None), None, "adaptive model, no effort")
    same(thinking(BEDROCK_BUDGET_MODEL, "medium"), bedrock_budget(2048), "budget model, effort medium")
    # Bedrock refuses a budget that is not below the output limit, and one under 1024 tokens.
    same(thinking(BEDROCK_BUDGET_MODEL, "high"), bedrock_budget(4095), "budget model, effort high at the output limit")
    same(thinking(BEDROCK_BUDGET_MODEL, "high", 16000), bedrock_budget(4096), "budget model, effort high with room")
    same(thinking(BEDROCK_BUDGET_MODEL, "high", 256), None, "budget model, effort high and a small output limit")


@stub_check
def bedrock_tool_loop_thinks_within_the_output_limit(lab):
    """A tool loop with a reasoning effort and no forced tool: the thinking budget is kept below
    max_output_tokens on both steps, and the second step replays the signed reasoning."""
    first_body = fixture("tool-loop", BEDROCK_BUDGET_MODEL)
    first = bedrock_call(lab, first_body).parsed()
    sent = bedrock_upstream(lab, model=BEDROCK_BUDGET_MODEL)["body"]
    same([sent["inferenceConfig"], sent.get("additionalModelRequestFields")], [{"maxTokens": 2048}, bedrock_budget(2047)],
         "output limit and thinking budget upstream")
    expect("toolChoice" not in sent["toolConfig"], "a tool choice was sent for a request that has none")
    same(first["calls"], BEDROCK_TOOL_CALL, "tool call")
    second = bedrock_call(lab, product.replay_input(first_body, first, "Recorded.")).parsed()
    sent = bedrock_upstream(lab, model=BEDROCK_BUDGET_MODEL)["body"]
    same(sent["messages"][1]["content"][0], BEDROCK_THINKING, "replayed reasoning upstream")
    same(sent.get("additionalModelRequestFields"), bedrock_budget(2047), "thinking budget on the second step")
    expect(second["calls"], "empty second step")


@stub_check
def bedrock_background_request(lab):
    """Background work asks for a reasoning effort and forces a tool. Bedrock refuses a thinking
    budget next to a forced tool, so a budget model is sent none; adaptive thinking is allowed
    with one and is kept. The product sends no service tier to Bedrock."""
    forced = {"tool": {"name": "probe_tool"}}

    def sent_for(model, **changes):
        body = fixture("background", model, **changes)
        del body["service_tier"]
        reply = bedrock_call(lab, body)
        sent = bedrock_upstream(lab, model=model)["body"]
        expect("serviceTier" not in sent, "a service tier was sent for a request that has none")
        same(reply.parsed()["calls"], BEDROCK_TOOL_CALL, "tool call")
        return [sent.get("additionalModelRequestFields"), sent["toolConfig"].get("toolChoice")]

    same(sent_for(BEDROCK_BUDGET_MODEL), [None, forced], "budget model")
    # Not only because the fixture's output limit leaves no room for a budget.
    same(sent_for(BEDROCK_BUDGET_MODEL, max_output_tokens=16000), [None, forced], "budget model with room to think")
    same(sent_for(BEDROCK_BUDGET_MODEL, max_output_tokens=16000, tool_choice="auto"),
         [bedrock_budget(4096), {"auto": {}}], "budget model, tool not forced")
    same(sent_for(BEDROCK_ADAPTIVE_TOOL_MODEL), [bedrock_adaptive("high"), forced], "adaptive model")


@stub_check
def bedrock_text_format(lab):
    body = fixture("text-format", BEDROCK_MODEL)
    reply = bedrock_call(lab, body)
    sent = bedrock_upstream(lab)["body"]
    schema = sent["outputConfig"]["textFormat"]["structure"]["jsonSchema"]
    # Converse takes the schema as a JSON string.
    same(dict(schema, schema=json.loads(schema["schema"])),
         {"name": "city_fact", "schema": body["text"]["format"]["schema"]}, "upstream JSON schema")
    same(sent["outputConfig"]["textFormat"]["type"], "json_schema", "upstream textFormat type")
    same(json.loads(reply.parsed()["text"]), {"echo": stubs.STRUCTURED_MARKER}, "structured reply")


@stub_check
def bedrock_image(lab):
    body = fixture("image", BEDROCK_MODEL)
    bedrock_call(lab, body).parsed()
    sent = bedrock_upstream(lab)["body"]
    data = body["input"][0]["content"][1]["image_url"].split(",", 1)[1]
    same(sent["messages"][0]["content"], [
        {"text": "What colour is this square?"},
        {"image": {"format": "png", "source": {"bytes": data}}},
    ], "upstream image content")


@stub_check
def bedrock_output_limit(lab):
    """Converse stops with max_tokens, and the reply says so as incomplete_details.reason
    max_tokens rather than max_output_tokens. The product reads either as the output limit."""
    lab.stub.force(200, {
        "output": {"message": {"role": "assistant", "content": [{"text": "The answer begins"}]}},
        "stopReason": "max_tokens", "usage": {"inputTokens": 18, "outputTokens": 4, "totalTokens": 22}},
        path=stubs.BEDROCK)
    reply = bedrock_call(lab, fixture("text", BEDROCK_MODEL))
    bedrock_upstream(lab)
    try:
        product.parse_reply(reply.raw)
    except product.OutputLimit:
        return
    except product.ContractError as err:
        raise Failed("a max_tokens stop must read as the output limit, got: %s" % err)
    raise Failed("a max_tokens stop was reported as a completed reply")


BEDROCK_ERRORS = (
    (403, "AccessDeniedException", "You don't have access to the model with the specified model ID."),
    (404, "ResourceNotFoundException", "The provided model identifier is invalid."),
    (429, "ThrottlingException", "Too many requests, please wait before trying again."),
)


def bedrock_error(lab, status, kind, message):
    lab.stub.force(status, {"message": message}, {"x-amzn-errortype": kind, "retry-after": "7"}, path=stubs.BEDROCK)
    reply = bedrock_call(lab, fixture("text", BEDROCK_MODEL))
    bedrock_upstream(lab)
    return reply


@stub_check
def bedrock_errors_keep_status_and_message(lab):
    for status, kind, message in BEDROCK_ERRORS:
        reply = bedrock_error(lab, status, kind, message)
        same([reply.status, reply.headers.get("retry-after")], [status, "7"], "status and retry-after for " + kind)
        same(reply.error()["message"], message, "error message for " + kind)
        same(lab.row(reply)["http_status"], status, "request_logs.http_status for " + kind)


@stub_check
def bedrock_error_types(lab):
    generic = [str(status) for status, kind, message in BEDROCK_ERRORS
               if [bedrock_error(lab, status, kind, message).error()[k] for k in ("type", "code")] == ["invalid_request_error", ""]]
    if generic:
        raise Gap("Bedrock errors %s all reach the caller as type invalid_request_error with no code: Bedrock's "
                  "error type stays in the x-amzn-errortype response header and is not put in the body, where only "
                  "the HTTP status tells a refused model from a missing one from throttling (upstream behaviour, "
                  "unchanged by the fork)" % ", ".join(generic))


@stub_check
def bedrock_refused_role_is_a_refused_credential(lab):
    """When STS refuses the customer's role the caller gets 401, as for a provider key that no
    longer works. STS being throttled or down stays a 5xx, and nothing is remembered: the next
    request asks STS again."""
    route = BEDROCK_ROUTES["bedrock-refused"]
    body = fixture("text", BEDROCK_MODEL)
    refusals = (
        (403, "AccessDenied", "User: arn:aws:iam::999900001111:user/gateway is not authorized to perform: "
                              "sts:AssumeRole on resource: " + route["roleArn"]),
        (400, "ValidationError", "1 validation error detected: Value '%s' at 'roleArn' failed to satisfy "
                                 "constraint: Member must have length greater than or equal to 20" % route["roleArn"]),
    )
    for status, code, message in refusals:
        lab.stub.force(status, stubs.sts_error(code, message), path=stubs.STS, action="AssumeRole")
        reply = bedrock_call(lab, body, route="bedrock-refused")
        same(aws_requests(lab), ["AssumeRole"], "requests that reached AWS for " + code)
        same([reply.status, reply.raw.decode()], [401, "backend authentication failed"], "reply to a refused role, " + code)
        row = lab.row(reply)
        same([row["http_status"], row["error"]],
             [401, "backend authentication failed: STS refused to assume the configured role: %s (status %d)" % (code, status)],
             "request_logs row for a refused role")
    for status, code in ((400, "Throttling"), (503, "ServiceUnavailable")):
        # The AWS SDK retries these, so the stub keeps answering the same.
        lab.stub.force(status, stubs.sts_error(code, "Rate exceeded"), path=stubs.STS, action="AssumeRole", times=20)
        reply = bedrock_call(lab, body, route="bedrock-refused")
        lab.stub.reset()
        expect(500 <= reply.status <= 599, "STS answering %s must stay a gateway-side failure, got %d" % (code, reply.status))
    bedrock_call(lab, body, route="bedrock-refused").parsed()
    same(len(bedrock_upstream(lab, "bedrock-refused")["sts"]), 1, "AssumeRole requests once STS accepts the role again")


@stub_check
def bedrock_web_identity_base_credentials(lab):
    """The gateway's own credential from a projected token file, as in production: the token is
    exchanged at STS, and the customer's role is assumed with what came back."""
    route = BEDROCK_ROUTES["bedrock"]
    bedrock_call(lab, fixture("text", BEDROCK_MODEL), gateway=lab.web_identity_gateway).parsed()
    sts = bedrock_upstream(lab)["sts"]
    same([r["form"] for r in sts[:1]], [{
        "Action": "AssumeRoleWithWebIdentity", "Version": "2011-06-15", "RoleArn": GATEWAY_ROLE,
        "RoleSessionName": GATEWAY_SESSION, "WebIdentityToken": WEB_IDENTITY_TOKEN}], "AssumeRoleWithWebIdentity request")
    expect("authorization" not in sts[0]["headers"], "the token exchange must not be signed")
    same([r["form"]["Action"] for r in sts[1:]], ["AssumeRole"], "STS requests after the token exchange")
    base = lab.stub.issued[-2]
    same(base["Action"], "AssumeRoleWithWebIdentity", "what the gateway's own credential was issued for")
    base_signed(sts[1], route["region"], base["AccessKeyId"], base["SecretAccessKey"], base["SessionToken"])


@stub_check
def bedrock_base_credential_failure_is_not_a_refused_credential(lab):
    """STS refusing the gateway's own identity is the deployment's fault, not the customer's: it
    must not read as that customer's credential being refused."""
    refusal = stubs.sts_error("AccessDenied", "Not authorized to perform sts:AssumeRoleWithWebIdentity")
    lab.stub.force(403, refusal, path=stubs.STS, action="AssumeRoleWithWebIdentity", times=20)
    reply = bedrock_call(lab, fixture("text", BEDROCK_MODEL), route="bedrock-refused", gateway=lab.web_identity_gateway)
    same(sorted(set(aws_requests(lab))), ["AssumeRoleWithWebIdentity"], "requests that reached AWS")
    expect(500 <= reply.status <= 599, "a refused gateway identity must be a gateway-side failure, got %d" % reply.status)


@stub_check
def bedrock_credentials_are_not_recorded(lab):
    """Neither the gateway's own credential, the ones STS issued, the caller secret nor a route's
    external ID reaches the log store or the gateways' output, on success or on a refused role."""
    for gateway in (lab.gateway, lab.web_identity_gateway):
        reply = bedrock_call(lab, fixture("text", BEDROCK_MODEL), gateway=gateway)
        row = lab.row(reply)
        same([row["http_status"], row["error"], row["has_payload"]], [200, None, False], "request_logs row")
    lab.stub.force(403, stubs.sts_error("AccessDenied", "Not authorized to perform sts:AssumeRole"),
                   path=stubs.STS, action="AssumeRole")
    reply = bedrock_call(lab, fixture("text", BEDROCK_MODEL), route="bedrock-refused")
    same(lab.row(reply)["http_status"], reply.status, "request_logs row for the refused role")
    lab.stub.reset()

    issued = [c[key] for c in lab.stub.issued for key in ("SecretAccessKey", "SessionToken")]
    expect(len(issued) >= 6, "STS issued fewer credentials than the calls above need")
    markers = [GATEWAY_SECRET, BASE_SECRET_ACCESS_KEY, WEB_IDENTITY_TOKEN] + issued + [
        route["externalId"] for route in BEDROCK_ROUTES.values() if "externalId" in route]
    output = lab.output()
    for marker in markers:
        expect(marker not in output, "a credential appears in gateway output: %s..." % marker[:14])
    pattern = "|".join(re.escape(marker) for marker in markers)
    for table in ("request_logs", "request_log_payloads"):
        same(lab.sql("SELECT count(*) FROM %s t WHERE to_jsonb(t)::text ~ '%s'" % (table, pattern)), "0",
             table + " rows containing a credential")


# ---- keyless connections: an identity token exchanged at the provider's token endpoint ----

KEYLESS_ROW = {"openai": ("openai", OPENAI_TOKENS, OPENAI_COST), "anthropic": ("anthropic", ANTHROPIC_TOKENS, ANTHROPIC_COST)}
REFUSED = "backend authentication failed"


def keyless_call(lab, provider, token, workspace=WORKSPACE_A, route=None):
    """One product request on a keyless route: the gateway caller secret as the bearer credential
    and, in its own header, the workspace's identity token when there is one."""
    config = KEYLESS[provider]
    headers = {} if token is None else {IDENTITY_HEADER: token}
    return lab.call(fixture("text", config["model"]), GATEWAY_SECRET, route=route or config["route"],
                    tenant=workspace, headers=headers)


def keyless_requests(lab):
    """What reached the provider since the last look. Nothing of the caller's may be in it."""
    requests = lab.stub.take()
    for r in requests:
        same(sorted(k for k in r["headers"] if k.startswith("x-bondren-")), [], "internal x-bondren-* headers sent to the provider")
        expect(GATEWAY_SECRET not in json.dumps(r["headers"]) + r["raw"].decode("utf-8", "replace"),
               "the gateway caller secret was sent to the provider on %s" % r["path"])
    return requests


def keyless_upstream(lab, provider, token, exchanged):
    """The credential the model request carried for one keyless call, once it is shown where it
    came from: a token exchange first when `exchanged` and none otherwise, the provider IDs of
    the route and nothing else in that exchange, and a credential issued for exactly the identity
    token this request presented."""
    config = KEYLESS[provider]
    requests = keyless_requests(lab)
    same([r["path"] for r in requests], [config["endpoint"]] * exchanged + [config["upstream"]],
         "requests that reached the provider")
    if exchanged:
        field, grant = stubs.TOKEN_ENDPOINTS[config["endpoint"]]
        expected = dict(config["params"], grant_type=grant, **{field: token})
        if provider == "openai":
            expected["subject_token_type"] = "urn:ietf:params:oauth:token-type:jwt"
        same(requests[0]["body"], expected, "token request")
        expect("authorization" not in requests[0]["headers"], "the token request carries an Authorization header")
    model = requests[-1]
    expect(token not in json.dumps(model["headers"]) + model["raw"].decode("utf-8", "replace"),
           "the identity token was sent to the model API")
    issued = next((m for m in lab.stub.minted if model["headers"].get("authorization") == "Bearer " + m["credential"]), None)
    expect(issued, "the model request does not carry a credential the token endpoint issued: %r"
           % model["headers"].get("authorization", "")[:40])
    same([issued["path"], issued["subject"] == token], [config["endpoint"], True], "what the credential was issued for")
    expect("x-api-key" not in model["headers"], "the credential was also sent as x-api-key")
    return issued["credential"]


def keyless_happy_path(lab, provider):
    config = KEYLESS[provider]
    token = identity_token(WORKSPACE_A, provider)
    reply = keyless_call(lab, provider, token)
    credential = keyless_upstream(lab, provider, token, exchanged=True)
    same(reply.parsed()["text"], stubs.TEXT_MARKER, "reply text")
    name, tokens, cost = KEYLESS_ROW[provider]
    check_row(lab, reply, name, config["model"], tokens, cost, route=config["route"])
    # The credential is kept while the same token is presented: no second exchange.
    keyless_call(lab, provider, token).parsed()
    same(keyless_upstream(lab, provider, token, exchanged=False), credential, "credential for an unchanged token")
    # The route needs the caller secret and the workspace as well as a token.
    for reply in (lab.call(fixture("text", config["model"]), "not-the-gateway-secret", route=config["route"],
                           tenant=WORKSPACE_A, headers={IDENTITY_HEADER: token}),
                  lab.call(fixture("text", config["model"]), GATEWAY_SECRET, route=config["route"],
                           headers={IDENTITY_HEADER: token})):
        same([reply.status, reply.error()["code"]], [404, "model_not_found"], "reply to a request the route does not match")
    same([r["path"] for r in keyless_requests(lab)], [], "upstream requests for unmatched callers")


@stub_check
def keyless_openai_exchanges_the_request_token(lab):
    keyless_happy_path(lab, "openai")


@stub_check
def keyless_anthropic_exchanges_the_request_token(lab):
    keyless_happy_path(lab, "anthropic")


@stub_check
def keyless_credential_follows_the_token(lab):
    """A credential is only ever attached to a request that presents the token it was issued
    for. Two tokens on one route never share one, and neither do two workspaces whose routes are
    alike in everything but the workspace, even when both present the same token."""
    for provider in KEYLESS:
        first, second = identity_token(WORKSPACE_A, provider), identity_token(WORKSPACE_A, provider)
        other = identity_token(WORKSPACE_B, provider)
        steps = (
            (first, WORKSPACE_A, True), (second, WORKSPACE_A, True),
            (first, WORKSPACE_A, False), (second, WORKSPACE_A, False),
            (other, WORKSPACE_B, True), (other, WORKSPACE_B, False),
            # Each route has its own cache: a token another route exchanged is exchanged again.
            (first, WORKSPACE_B, True), (first, WORKSPACE_A, False),
        )
        credentials = {}
        for token, workspace, exchanged in steps:
            keyless_call(lab, provider, token, workspace).parsed()
            credential = keyless_upstream(lab, provider, token, exchanged)
            if not exchanged:
                same(credential, credentials[token, workspace], "credential kept for the token on this route")
            credentials[token, workspace] = credential
        same(len(set(credentials.values())), len(credentials), "distinct credentials, one per token and route")


@stub_check
def keyless_refused_identity_is_a_refused_credential(lab):
    """When the provider refuses the workspace's identity the caller gets the gateway's 401.
    Nothing of the provider's reply is passed on, the refusal is not remembered, and a token
    that was accepted keeps its credential."""
    for provider, config in KEYLESS.items():
        accepted = identity_token(WORKSPACE_A, provider)
        keyless_call(lab, provider, accepted).parsed()
        credential = keyless_upstream(lab, provider, accepted, exchanged=True)
        for status, reason in ((401, "401 Unauthorized"), (400, "400 Bad Request"), (403, "403 Forbidden")):
            refused = identity_token(WORKSPACE_A, provider)
            lab.stub.force(status, stubs.identity_refusal(config["endpoint"], echo=refused), path=config["endpoint"])
            reply = keyless_call(lab, provider, refused)
            same([r["path"] for r in keyless_requests(lab)], [config["endpoint"]], "requests that reached the provider")
            same([reply.status, reply.raw.decode()], [401, REFUSED], "reply to an identity refused with %d" % status)
            row = lab.row(reply)
            same([row["http_status"], row["error"]],
                 [401, REFUSED + ": token exchange rejected the deployment identity with status " + reason],
                 "request_logs row for a refused identity")
            # Presented again, the same token is exchanged again: this time the provider accepts it.
            keyless_call(lab, provider, refused).parsed()
            keyless_upstream(lab, provider, refused, exchanged=True)
            keyless_call(lab, provider, accepted).parsed()
            same(keyless_upstream(lab, provider, accepted, exchanged=False), credential,
                 "credential of the token accepted before the refusal")


@stub_check
def keyless_provider_faults_are_not_refusals(lab):
    """A token endpoint that fails, throttles, answers without a usable expiry or cannot be
    reached is a gateway-side failure. It must not read as the workspace's identity refused."""
    for provider, config in KEYLESS.items():
        token = identity_token(WORKSPACE_A, provider)
        faults = (
            (500, {"error": {"message": "internal error"}}),
            (503, {"error": {"message": "unavailable"}}),
            (429, {"error": {"message": "slow down"}}),
            (200, {"access_token": "credential-without-an-expiry", "token_type": "Bearer"}),
        )
        for status, body in faults:
            lab.stub.force(status, body, path=config["endpoint"])
            reply = keyless_call(lab, provider, token)
            same([r["path"] for r in keyless_requests(lab)], [config["endpoint"]], "requests that reached the provider")
            same([reply.status, reply.raw.decode()], [502, REFUSED], "reply when the token endpoint answers %d" % status)
        # A fault is not remembered either.
        keyless_call(lab, provider, token).parsed()
        keyless_upstream(lab, provider, token, exchanged=True)
        reply = keyless_call(lab, provider, identity_token(WORKSPACE_A, provider), workspace=None,
                             route=config["route"] + "-unreachable")
        same([r["path"] for r in keyless_requests(lab)], [], "requests that reached the provider")
        same([reply.status, reply.raw.decode()], [502, REFUSED], "reply when the token endpoint cannot be reached")


@stub_check
def keyless_token_endpoint_echo_is_not_recorded(lab):
    """A token endpoint that answers 200 with the identity token where a token type or a number
    belongs is a provider fault. Its error names the field, never the value: the error is stored
    in request_logs, and the value could be the token or a credential."""
    for provider, config in KEYLESS.items():
        for field, error in (("token_type", "token exchange returned an unsupported token_type"),
                             ("expires_in", "token exchange response decode failed")):
            token = identity_token(WORKSPACE_A, provider)
            body = {"access_token": "stub-credential-" + uuid.uuid4().hex, "token_type": "Bearer", "expires_in": 600}
            body[field] = token
            SECRETS.append(body["access_token"])
            lab.stub.force(200, body, path=config["endpoint"])
            reply = keyless_call(lab, provider, token)
            same([r["path"] for r in keyless_requests(lab)], [config["endpoint"]], "requests that reached the provider")
            same([reply.status, reply.raw.decode()], [502, REFUSED], "reply when the token endpoint echoes into %s" % field)
            row = lab.row(reply)
            same([row["http_status"], row["error"]], [502, REFUSED + ": " + error],
                 "request_logs row when the token endpoint echoes into %s" % field)
            # The signature is unique to the token; the whole token is longer than some columns allow.
            signature = token.rsplit(".", 1)[-1]
            same(lab.sql("SELECT count(*) FROM request_logs t WHERE strpos(to_jsonb(t)::text, '%s') > 0" % signature),
                 "0", "request_logs rows containing the echoed token")
            expect(signature not in lab.output(), "the echoed token appears in gateway output")


@stub_check
def keyless_request_identity_must_come_from_a_header(lab):
    """A token taken from the request is removed before the model call, and only a header can
    be removed: an expression source would forward the token to the model API. A token file set
    beside it would silently take the token's place. The gateway refuses both at load."""
    base = "\n".join(line for line in KEYLESS_ENTRY.splitlines() if "matches" not in line and "headers" not in line
                     and "requestTransformation" not in line)
    expression = REQUEST_IDENTITY.replace(
        "header: {{ name: %s }}" % IDENTITY_HEADER, "expression: 'request.headers[\"%s\"]'" % IDENTITY_HEADER)
    with_file = "          deploymentIdentity: true\n" + FILE_IDENTITY
    cases = (("accepted", REQUEST_IDENTITY, None),
             ("expression", expression, "deploymentIdentity requires a header subjectToken.source"),
             ("file", with_file, "deploymentIdentity cannot be combined with subjectTokenFile"))
    config = KEYLESS["anthropic"]
    for name, subject, refusal in cases:
        entry = base.format(model=config["model"], provider="anthropic", stub="http://127.0.0.1:9", base=config["base"],
                            caching="", headers="", host="127.0.0.1:9", path=config["endpoint"], grant=config["grant"],
                            subject=subject.format(provider="anthropic"), params="            organization_id: '\"org\"'")
        path = "validate-%s.yaml" % name
        with open(os.path.join(lab.tmp.name, path), "w") as f:
            f.write("llm:\n  port: 4000\n  models:\n" + entry + "\n")
        os.chmod(os.path.join(lab.tmp.name, path), 0o644)
        run = ["docker", "run", "--rm", "-v", lab.tmp.name + ":/cfg:ro"]
        if lab.platform:
            run += ["--platform", lab.platform]
        result = subprocess.run(run + [lab.image, "-f", "/cfg/" + path, "--validate-only"],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if refusal is None:
            same([result.returncode, "Configuration is valid!" in result.stdout], [0, True],
                 "validation of a header source: %s" % scrub(result.stdout)[-400:])
        else:
            expect(result.returncode != 0 and refusal in result.stdout,
                   "a %s subject with deploymentIdentity was not refused: %s" % (name, scrub(result.stdout)[-400:]))


@stub_check
def keyless_request_without_a_usable_token_is_a_bad_request(lab):
    """A keyless route serves nothing without a token the workspace's caller attached: not from
    the caller secret alone, and not from a credential it holds for an earlier token. The 400
    says the request was at fault, where a 401 says the provider refused."""
    for provider in KEYLESS:
        token = identity_token(WORKSPACE_A, provider)
        keyless_call(lab, provider, token).parsed()
        keyless_upstream(lab, provider, token, exchanged=True)
        # The gateway does not check the signature, the provider does, but a token whose signature
        # segment is empty or not base64url is not a JWT.
        unsigned = identity_token(WORKSPACE_A, provider).rsplit(".", 1)[0]
        unusable = (
            ("no header", None), ("an empty header", ""), ("not a JWT", "identity-" + uuid.uuid4().hex),
            ("an expired token", identity_token(WORKSPACE_A, provider, lifetime=-60)),
            ("an empty signature", unsigned + "."), ("a signature outside base64url", unsigned + ".c2ln+/=="),
        )
        for case, value in unusable:
            reply = keyless_call(lab, provider, value)
            same([r["path"] for r in keyless_requests(lab)], [], "requests that reached the provider with " + case)
            same([reply.status, reply.raw.decode()], [400, "invalid request"], "reply with " + case)


@stub_check
def keyless_short_lived_credential_is_not_kept(lab):
    """The credential's own lifetime is honoured: one that expires within seconds serves the
    request it was issued for and is not kept for the next."""
    for provider in KEYLESS:
        token = identity_token(WORKSPACE_A, provider)
        lab.stub.credential_lifetime = 10
        credentials = set()
        for _ in range(2):
            keyless_call(lab, provider, token).parsed()
            credentials.add(keyless_upstream(lab, provider, token, exchanged=True))
        same(len(credentials), 2, "credentials for two requests with a short-lived credential")


@stub_check
def operator_identity_file_is_exchanged(lab):
    """An operator-assigned identity: the token comes from a file the gateway mounts, and gets
    the same handling."""
    for provider, config in KEYLESS.items():
        token, route = lab.operator_tokens[provider], "operator-" + provider

        def call():
            return lab.call(fixture("text", config["model"]), GATEWAY_SECRET, route=route)

        for status, expected in ((401, 401), (429, 502)):
            lab.stub.force(status, stubs.identity_refusal(config["endpoint"], echo=token), path=config["endpoint"])
            reply = call()
            same([r["path"] for r in keyless_requests(lab)], [config["endpoint"]], "requests that reached the provider")
            same([reply.status, reply.raw.decode()], [expected, REFUSED], "reply when the token endpoint answers %d" % status)
        call().parsed()
        credential = keyless_upstream(lab, provider, token, exchanged=True)
        call().parsed()
        same(keyless_upstream(lab, provider, token, exchanged=False), credential, "credential for an unchanged token file")


@stub_check
def keyless_reload_costs_one_exchange(lab):
    """A configuration reload empties every route's credential cache. With a token that can be
    presented again that costs one exchange, and nothing else: the next request is served."""
    tokens = {provider: identity_token(WORKSPACE_A, provider) for provider in KEYLESS}
    for exchanged in (True, False):
        for provider, token in tokens.items():
            keyless_call(lab, provider, token).parsed()
            keyless_upstream(lab, provider, token, exchanged)
    lab.reload()
    for exchanged in (True, False):
        for provider, token in tokens.items():
            keyless_call(lab, provider, token).parsed()
            keyless_upstream(lab, provider, token, exchanged)


@stub_check
def keyless_tokens_are_not_recorded(lab):
    """No identity token, accepted, refused or unusable, and no credential issued for one reaches
    the log store or the gateways' output."""
    for provider, config in KEYLESS.items():
        token = identity_token(WORKSPACE_A, provider)
        reply = keyless_call(lab, provider, token)
        same([lab.row(reply)[column] for column in ("http_status", "error", "has_payload")], [200, None, False],
             "request_logs row")
        refused = identity_token(WORKSPACE_A, provider)
        lab.stub.force(401, stubs.identity_refusal(config["endpoint"], echo=refused), path=config["endpoint"])
        same(keyless_call(lab, provider, refused).status, 401, "status for a refused identity")
        same(keyless_call(lab, provider, identity_token(WORKSPACE_A, provider, lifetime=-60)).status, 400,
             "status for an expired token")
    lab.stub.take()

    credentials = [m["credential"] for m in lab.stub.minted]
    expect(len(credentials) >= 2 and len(IDENTITY_TOKENS) >= 8, "fewer tokens and credentials than the calls above make")
    output = lab.output()
    for marker in IDENTITY_TOKENS + credentials:
        expect(marker not in output, "an identity token or its credential appears in gateway output: %s..." % marker[-12:])
    # A token's signature is unique to it and shorter than the token.
    pattern = "|".join(re.escape(marker.rsplit(".", 1)[-1]) for marker in IDENTITY_TOKENS + credentials)
    for table in ("request_logs", "request_log_payloads"):
        same(lab.sql("SELECT count(*) FROM %s t WHERE to_jsonb(t)::text ~ '%s'" % (table, pattern)), "0",
             table + " rows containing an identity token or its credential")


@stub_check
def keys_are_not_recorded(lab):
    """The caller's key (raw or masked echo on 200 and 401) must never reach request_logs, request_log_payloads, or stdout."""
    suffix = uuid.uuid4().hex[:12]
    key = "sk-proj-conformance-" + suffix
    masked_suffix = "****" + suffix[-4:]
    masked_echo = "sk-proj-" + masked_suffix
    SECRETS.extend([key, masked_echo])

    for model in ("gpt-conformance", "claude-conformance", "gemini-conformance"):
        reply = lab.call(fixture("text", model), key)
        row = lab.row(reply)
        same([row["error"], row["has_payload"]], [None, False], model + " 200 error/has_payload")

    error_cases = (
        ("gpt-conformance", {"error": {"message": "Incorrect API key: %s (raw %s)" % (masked_echo, key),
                                       "type": "invalid_request_error", "code": "invalid_api_key"}}),
        ("claude-conformance", {"type": "error", "error": {"type": "authentication_error",
                                                           "message": "invalid x-api-key: %s raw %s" % (masked_echo, key)}}),
        ("gemini-conformance", [{"error": {"code": 401, "status": "UNAUTHENTICATED",
                                           "message": "API key not valid: %s raw %s" % (masked_echo, key)}}]),
    )
    for model, err_payload in error_cases:
        lab.stub.force(401, err_payload)
        reply = lab.call(fixture("text", model), key)
        same(reply.status, 401, model + " 401 status")
        row = lab.row(reply)
        same([row["http_status"], row["error"], row["has_payload"]], [401, None, False],
             model + " 401 request_logs status/error/has_payload")

    lab.stub.take()
    gateway_logs = docker("logs", lab.gateway, check=False)
    for marker in (key, masked_suffix):
        stored_logs = lab.sql("SELECT count(*) FROM request_logs WHERE to_jsonb(request_logs)::text LIKE '%%%s%%'" % marker)
        same(stored_logs, "0", "request_logs rows containing canary marker")
        stored_payloads = lab.sql("SELECT count(*) FROM request_log_payloads WHERE to_jsonb(request_log_payloads)::text LIKE '%%%s%%'" % marker)
        same(stored_payloads, "0", "request_log_payloads rows containing canary marker")
        expect(marker not in gateway_logs, "canary credential marker appears in gateway container output")
    same(lab.sql("SELECT count(*) FROM request_log_payloads"), "0", "request_log_payloads total rows")


@stub_check
def upstream_redirects_are_not_followed(lab):
    """An upstream 3xx redirect must never cause agentgateway to follow Location or forward Authorization."""
    key = "sk-proj-redirect-canary-" + uuid.uuid4().hex[:12]
    SECRETS.append(key)
    trap = stubs.Stub()
    try:
        trap_port = trap.start("127.0.0.1" if platform.system() == "Darwin" else "0.0.0.0")
        lab.stub.force(307, {"redirect": True},
                       {"location": "http://host.docker.internal:%d/openai/v1/responses" % trap_port})
        reply = lab.call(fixture("text", "gpt-conformance"), key)
        upstream(lab, OPENAI)
        expect(reply.status != 200, "gateway answered 200 on an upstream 307 redirect")
        same(trap.take(), [], "redirect trap requests")
    finally:
        trap.stop()


# ---- live mode ---------------------------------------------------------------------------------

def key_from(variable):
    path = os.environ.get(variable)
    if not path:
        raise RuntimeError("%s must name a file holding the provider key" % variable)
    with open(path) as f:
        key = f.read().strip()
    if not key:
        raise RuntimeError("the file named by %s is empty" % variable)
    SECRETS.append(key)
    return key


def live_row(lab, reply, provider, model, parsed, route="live"):
    row = lab.row(reply)
    same([row["http_status"], row["gen_ai_provider_name"], row["gen_ai_request_model"]], [200, provider, model], "request_logs row")
    same(row["output_tokens"], parsed["usage"]["output_tokens"], "request_logs.output_tokens")
    expect(row["cost"] is not None and row["cost"] > 0, "request_logs.cost is %r" % row["cost"])
    same(row["attributes_json"].get("bondren_route"), route, "request_logs.attributes_json.bondren_route")
    return row


@live_check
def claude_text(lab, keys):
    reply = lab.call(fixture("text", CLAUDE_MODEL), keys["anthropic"], route="live")
    parsed = reply.parsed()
    expect("ok" in parsed["text"].lower(), "unexpected text %r" % parsed["text"])
    live_row(lab, reply, "anthropic", CLAUDE_MODEL, parsed)


@live_check
def claude_forced_strict_tool_as_background(lab, keys):
    parsed = lab.call(fixture("background", CLAUDE_MODEL), keys["anthropic"], route="live").parsed()
    same([(c["name"], c["arguments"]) for c in parsed["calls"]], [("probe_tool", {"echo": "pineapple"})], "tool call")


@live_check
def claude_tool_loop_with_thinking(lab, keys):
    """The provider verifies the signature of replayed thinking, so a 200 on the second step
    means the first step's reasoning survived the trip through the client."""
    first_body = fixture("tool-loop", CLAUDE_MODEL)
    # Thinking is adaptive: the model may answer without it, and then there is nothing to replay.
    for _ in range(4):
        first = lab.call(first_body, keys["anthropic"], route="live").parsed()
        expect(first["calls"], "the model did not call the tool")
        if any(item["type"] == "reasoning" and item.get("encrypted_content") for item in first["replay"]):
            break
    else:
        raise Failed("the model returned no signed reasoning in four attempts, so its replay was not exercised")
    second_body = product.replay_input(first_body, first, "Recorded. Now reply with the single word done.")
    reply = lab.call(second_body, keys["anthropic"], route="live")
    parsed = reply.parsed()
    expect(parsed["text"] or parsed["calls"], "empty second step")
    row = live_row(lab, reply, "anthropic", CLAUDE_MODEL, parsed)
    expect(row["reasoning_tokens"] is not None, "request_logs.reasoning_tokens is missing")


@live_check
def claude_text_format(lab, keys):
    for model in dict.fromkeys((CLAUDE_MODEL, CLAUDE_STRUCTURED_MODEL)):
        parsed = lab.call(fixture("text-format", model), keys["anthropic"], route="live").parsed()
        answer = json.loads(parsed["text"])
        expect(set(answer) == {"city", "population_millions"} and "paris" in answer["city"].lower(),
               "%s: unexpected structured answer %r" % (model, answer))


@live_check
def claude_image(lab, keys):
    parsed = lab.call(fixture("image", CLAUDE_MODEL), keys["anthropic"], route="live").parsed()
    expect("red" in parsed["text"].lower(), "unexpected answer %r" % parsed["text"])


@live_check
def claude_prompt_caching(lab, keys):
    """Second identical request reads the prefix the first one wrote; the row prices both."""
    filler = " ".join("Rule %d: prefer short, factual answers about topic %d." % (n, n * 7919) for n in range(1, 900))
    body = fixture("text", CLAUDE_MODEL, instructions=uuid.uuid4().hex + " " + filler)
    first = lab.call(body, keys["anthropic"], route="live-cached")
    first_usage = json.loads(first.raw).get("usage", {}) if first.status == 200 else {}
    first.parsed()
    expect(first_usage["input_tokens_details"].get("cache_write_tokens", 0) > 0,
           "the first request wrote no cache: %s" % json.dumps(first_usage))
    row = live_row(lab, first, "anthropic", CLAUDE_MODEL, first.parsed(), route="live-cached")
    expect(row["cache_creation_input_tokens"] and row["cache_creation_input_tokens"] > 0, "row has no cache_creation_input_tokens")
    for _ in range(3):
        time.sleep(2)
        second = lab.call(body, keys["anthropic"], route="live-cached")
        parsed = second.parsed()
        if parsed["usage"]["cached_tokens"] > 0:
            row = live_row(lab, second, "anthropic", CLAUDE_MODEL, parsed, route="live-cached")
            same(row["cache_read_input_tokens"], parsed["usage"]["cached_tokens"], "request_logs.cache_read_input_tokens")
            return
    raise Failed("no cache read after three attempts")


@live_check
def claude_errors(lab, keys):
    reply = lab.call(fixture("text", CLAUDE_MODEL), "conformance-invalid-key", route="live")
    same(reply.status, 401, "status for an invalid key")
    error = reply.error()
    expect(error["message"] and error["type"] == "authentication_error" and error["code"] == "invalid_api_key",
           "invalid key error: %s" % json.dumps(error))
    reply = lab.call(fixture("text", "claude-conformance-no-such-model"), keys["anthropic"], route="live")
    same(reply.status, 404, "status for an unknown model")
    expect(reply.error()["type"] == "not_found_error" and reply.error()["message"], "unknown model error: %s" % json.dumps(reply.error()))


@live_check
def gemini_text(lab, keys):
    reply = lab.call(fixture("text", GEMINI_MODEL), keys["gemini"], route="live")
    parsed = reply.parsed()
    expect("ok" in parsed["text"].lower(), "unexpected text %r" % parsed["text"])
    live_row(lab, reply, "gcp.gemini", GEMINI_MODEL, parsed)


@live_check
def gemini_tool_loop(lab, keys):
    first_body = fixture("forced-strict-tool", GEMINI_MODEL)
    first = lab.call(first_body, keys["gemini"], route="live").parsed()
    same([(c["name"], c["arguments"]) for c in first["calls"]], [("probe_tool", {"echo": "pineapple"})], "tool call")
    second_body = product.replay_input(first_body, first, "Recorded.")
    del second_body["tool_choice"]
    second = lab.call(second_body, keys["gemini"], route="live").parsed()
    expect(second["text"] or second["calls"], "empty second step")


@live_check
def gemini_text_format(lab, keys):
    parsed = lab.call(fixture("text-format", GEMINI_MODEL), keys["gemini"], route="live").parsed()
    answer = json.loads(parsed["text"])
    expect("paris" in str(answer.get("city", "")).lower(), "unexpected structured answer %r" % answer)


# ---- runner ------------------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("image", help="gateway image reference, ideally pinned by digest")
    parser.add_argument("--live", action="store_true", help="run the live checks instead of the stub checks")
    parser.add_argument("--only", metavar="TEXT", help="run only checks whose name contains TEXT")
    parser.add_argument("--platform", help="docker --platform for the gateway container")
    parser.add_argument("--keep", action="store_true", help="leave the containers running afterwards")
    parser.add_argument("--record", metavar="DIR", help="write every gateway reply to DIR as {status, body} JSON")
    args = parser.parse_args()

    checks = LIVE_CHECKS if args.live else STUB_CHECKS
    checks = [c for c in checks if not args.only or args.only in c.__name__]
    keys = {}
    if args.live:
        if any(c.__name__.startswith("claude") for c in checks):
            keys["anthropic"] = key_from("ANTHROPIC_API_KEY_FILE")
        if any(c.__name__.startswith("gemini") for c in checks):
            keys["gemini"] = key_from("GEMINI_API_KEY_FILE")

    print("conformance: %s mode, image %s" % ("live" if args.live else "stub", args.image))
    passed, failed, gaps = 0, 0, 0
    if args.record:
        os.makedirs(args.record, exist_ok=True)
    with Lab(args.image, args.platform, args.keep, args.record, web_identity=not args.live) as lab:
        for check in checks:
            lab.stub.reset()
            lab.check = check.__name__
            try:
                check(lab, keys) if args.live else check(lab)
            except Gap as gap:
                gaps += 1
                print("GAP   %s: %s" % (check.__name__, gap))
            except (Failed, KeyError, IndexError, TypeError, ValueError, StopIteration) as err:
                failed += 1
                print("FAIL  %s: %s" % (check.__name__, scrub("%s: %s" % (type(err).__name__, err))))
            else:
                passed += 1
                print("PASS  %s" % check.__name__)
        if failed:
            print("---- gateway log (tail) ----\n" + lab.logs())
            if lab.web_identity_gateway:
                print("---- web identity gateway log (tail) ----\n" + lab.logs(gateway=lab.web_identity_gateway))
    print("conformance: %d passed, %d failed, %d known gaps" % (passed, failed, gaps))
    return 1 if failed or not passed else 0


if __name__ == "__main__":
    sys.exit(main())
