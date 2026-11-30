#!/usr/bin/env python3
"""Stub provider upstream for the conformance kit.

Answers the provider APIs the gateway calls (OpenAI Responses and embeddings, Anthropic Messages,
Gemini's OpenAI-compatible chat completions, the OpenAI and Anthropic workload identity token
endpoints, AWS STS and Bedrock Runtime Converse) with canned provider-native replies, and keeps
every request it receives in memory so a check can assert what the gateway built.

run.py starts it in-process. `python3 stub.py [PORT]` runs it alone for manual poking.
"""
import datetime
import hashlib
import hmac
import json
import sys
import threading
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TEXT_MARKER = "ordinary-text-marker"
TOOL_MARKER = "round-trip-marker"
CORRECTED_MARKER = "corrected-round-trip-marker"
STRUCTURED_MARKER = "structured-output-marker"
OPENAI_REASONING = "encrypted-reasoning-marker"
ANTHROPIC_THINKING = "Weighing the supplied evidence."
ANTHROPIC_SIGNATURE = "CONFORMANCE-SIGNATURE-" + "c2lnbmF0dXJl" * 12
GEMINI_SIGNATURE = "CONFORMANCE-THOUGHT-SIGNATURE-" + "c2lnbmF0dXJl" * 24

# Usage the stub reports. The runner derives the expected request_logs rows from these.
OPENAI_USAGE = {
    "input_tokens": 8120, "output_tokens": 400, "total_tokens": 8520,
    "input_tokens_details": {"cached_tokens": 5000},
    "output_tokens_details": {"reasoning_tokens": 340},
}
ANTHROPIC_USAGE = {
    "input_tokens": 120, "cache_creation_input_tokens": 3000, "cache_read_input_tokens": 5000,
    "cache_creation": {"ephemeral_5m_input_tokens": 2000, "ephemeral_1h_input_tokens": 1000},
    "output_tokens": 400, "output_tokens_details": {"thinking_tokens": 340},
    "service_tier": "standard",
}
GEMINI_USAGE = {
    "prompt_tokens": 8120, "completion_tokens": 400, "total_tokens": 8520,
    "prompt_tokens_details": {"cached_tokens": 5000},
    "completion_tokens_details": {"reasoning_tokens": 340},
}
# Converse reports no reasoning token count.
BEDROCK_USAGE = {
    "inputTokens": 120, "outputTokens": 400, "totalTokens": 8520,
    "cacheReadInputTokens": 5000, "cacheWriteInputTokens": 3000,
    "cacheDetails": [{"ttl": "5m", "inputTokens": 2000}, {"ttl": "1h", "inputTokens": 1000}],
}

STS = "/sts"
BEDROCK = "/bedrock"

# The workload identity token endpoints: where each lives, the field that carries the identity
# token, and the grant the provider expects. OpenAI takes an RFC 8693 token exchange, Anthropic
# an RFC 7523 JWT bearer assertion; both take JSON.
OPENAI_TOKEN = "/openai-auth/oauth/token"
ANTHROPIC_TOKEN = "/anthropic/v1/oauth/token"
TOKEN_ENDPOINTS = {
    OPENAI_TOKEN: ("subject_token", "urn:ietf:params:oauth:grant-type:token-exchange"),
    ANTHROPIC_TOKEN: ("assertion", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
}


def has_tool_result(req):
    text = json.dumps(req)
    return any(m in text for m in ('"tool_result"', '"function_call_output"', '"role": "tool"', '"toolResult"'))


def openai_responses(req):
    tools = req.get("tools") or []
    if tools:
        echo = CORRECTED_MARKER if has_tool_result(req) else TOOL_MARKER
        output = [
            {"id": "rs_conformance", "type": "reasoning", "summary": [], "encrypted_content": OPENAI_REASONING},
            {"id": "fc_conformance", "call_id": "call_conformance", "type": "function_call", "status": "completed",
             "name": tools[0].get("name"), "arguments": json.dumps({"echo": echo})},
        ]
    else:
        text = TEXT_MARKER
        if ((req.get("text") or {}).get("format") or {}).get("type") == "json_schema":
            text = json.dumps({"echo": STRUCTURED_MARKER})
        output = [{"id": "msg_conformance", "type": "message", "role": "assistant", "status": "completed",
                   "phase": "final_answer",
                   "content": [{"type": "output_text", "text": text, "annotations": []}]}]
    out = {"id": "resp_conformance", "object": "response", "status": "completed",
           "model": req.get("model", "stub"), "output": output, "usage": OPENAI_USAGE}
    if req.get("service_tier"):
        out["service_tier"] = req["service_tier"]
    return out


def anthropic_messages(req):
    tools = req.get("tools") or []
    name = (req.get("tool_choice") or {}).get("name") or (tools[0].get("name") if tools else None)
    content = [{"type": "thinking", "thinking": ANTHROPIC_THINKING, "signature": ANTHROPIC_SIGNATURE}]
    stop = "end_turn"
    if name:
        echo = CORRECTED_MARKER if has_tool_result(req) else TOOL_MARKER
        content.append({"type": "text", "text": "Checking the supplied evidence."})
        content.append({"type": "tool_use", "id": "toolu_01conformance", "name": name, "input": {"echo": echo}})
        stop = "tool_use"
    elif ((req.get("output_config") or {}).get("format") or {}).get("type") == "json_schema":
        content.append({"type": "text", "text": json.dumps({"echo": STRUCTURED_MARKER})})
    else:
        content.append({"type": "text", "text": TEXT_MARKER})
    return {"id": "msg_01conformance", "type": "message", "role": "assistant",
            "model": req.get("model", "stub"), "content": content, "stop_reason": stop,
            "stop_sequence": None, "usage": ANTHROPIC_USAGE}


def gemini_chat_completions(req):
    tools = req.get("tools") or []
    message = {"role": "assistant", "content": None}
    finish = "stop"
    if tools:
        echo = CORRECTED_MARKER if has_tool_result(req) else TOOL_MARKER
        function = tools[0].get("function") or tools[0]
        message["tool_calls"] = [{
            "id": "function-call-conformance", "type": "function",
            "function": {"name": function.get("name"), "arguments": json.dumps({"echo": echo})},
            "extra_content": {"google": {"thought_signature": GEMINI_SIGNATURE}},
        }]
        finish = "tool_calls"
    elif (req.get("response_format") or {}).get("type") == "json_schema":
        message["content"] = json.dumps({"echo": STRUCTURED_MARKER})
    else:
        message["content"] = TEXT_MARKER
    return {"id": "chatcmpl-conformance", "object": "chat.completion", "created": 1,
            "model": req.get("model", "stub"),
            "choices": [{"index": 0, "finish_reason": finish, "message": message}],
            "usage": GEMINI_USAGE}


def bedrock_converse(req):
    config = req.get("toolConfig") or {}
    tools = [t["toolSpec"] for t in config.get("tools") or [] if "toolSpec" in t]
    name = ((config.get("toolChoice") or {}).get("tool") or {}).get("name") or (tools[0]["name"] if tools else None)
    content = [{"reasoningContent": {"reasoningText": {"text": ANTHROPIC_THINKING, "signature": ANTHROPIC_SIGNATURE}}}]
    stop = "end_turn"
    if name:
        echo = CORRECTED_MARKER if has_tool_result(req) else TOOL_MARKER
        content.append({"text": "Checking the supplied evidence."})
        content.append({"toolUse": {"toolUseId": "tooluse_conformance", "name": name, "input": {"echo": echo}}})
        stop = "tool_use"
    elif ((req.get("outputConfig") or {}).get("textFormat") or {}).get("type") == "json_schema":
        content.append({"text": json.dumps({"echo": STRUCTURED_MARKER})})
    else:
        content.append({"text": TEXT_MARKER})
    return {"output": {"message": {"role": "assistant", "content": content}}, "stopReason": stop,
            "usage": BEDROCK_USAGE, "metrics": {"latencyMs": 12}}


def identity_refusal(path, echo=""):
    """A token endpoint's 401 body, for Stub.force. OpenAI answers with a JSON error and a code,
    Anthropic with one generic body for every reason. These are stand-ins for those shapes, and
    `echo` lets a check put the refused token in the body, as a provider's diagnostic might."""
    if path == OPENAI_TOKEN:
        return {"error": {"message": "The subject token was not accepted. " + echo,
                          "type": "invalid_request_error", "code": "invalid_subject_token"}}
    return {"type": "error", "error": {"type": "authentication_error", "message": "Authentication failed. " + echo}}


STS_NAMESPACE = "https://sts.amazonaws.com/doc/2011-06-15/"


def sts_error(code, message):
    """An STS error body, for Stub.force."""
    return ('<ErrorResponse xmlns="%s"><Error><Type>Sender</Type><Code>%s</Code><Message>%s</Message></Error>'
            '<RequestId>conformance-request</RequestId></ErrorResponse>' % (STS_NAMESPACE, code, message))


def sigv4(request):
    """The parts of a request's SigV4 Authorization header, or None when it carries none."""
    scheme, _, rest = request["headers"].get("authorization", "").partition(" ")
    if scheme != "AWS4-HMAC-SHA256":
        return None
    fields = dict(part.strip().split("=", 1) for part in rest.split(","))
    key_id, date, region, service, _ = fields["Credential"].split("/")
    return {"key_id": key_id, "date": date, "region": region, "service": service,
            "headers": fields["SignedHeaders"].split(";"), "signature": fields["Signature"]}


def sigv4_signature(request, secret_access_key):
    """The SigV4 signature the request must carry if it was signed with this secret key. The
    canonical request is rebuilt from what arrived, as AWS does."""
    signed = sigv4(request)
    # Every service but S3 signs the path with each segment percent-encoded once more.
    path = "/".join(urllib.parse.quote(segment, safe="-_.~") for segment in request["path"].split("/"))
    canonical = "\n".join(["POST", path, request["query"]]
                          + ["%s:%s" % (name, " ".join(request["headers"][name].split())) for name in signed["headers"]]
                          + ["", ";".join(signed["headers"]), hashlib.sha256(request["raw"]).hexdigest()])
    scope = "/".join((signed["date"], signed["region"], signed["service"], "aws4_request"))
    to_sign = "\n".join(["AWS4-HMAC-SHA256", request["headers"]["x-amz-date"], scope,
                         hashlib.sha256(canonical.encode()).hexdigest()])
    key = ("AWS4" + secret_access_key).encode()
    for part in (signed["date"], signed["region"], signed["service"], "aws4_request", to_sign):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    return key.hex()


def embeddings(req):
    inputs = req.get("input") or []
    if isinstance(inputs, str):
        inputs = [inputs]
    vector = [0.0] * int(req.get("dimensions") or 8)
    vector[0] = vector[-1] = 0.25
    return {"object": "list", "model": req.get("model", "stub"),
            "data": [{"object": "embedding", "index": i, "embedding": vector} for i in range(len(inputs))],
            "usage": {"prompt_tokens": 12, "total_tokens": 12}}


ROUTES = {
    "/openai/v1/responses": openai_responses,
    "/openai/v1/embeddings": embeddings,
    "/anthropic/v1/messages": anthropic_messages,
    "/gemini/v1beta/openai/chat/completions": gemini_chat_completions,
}


class Stub:
    """An HTTP server on a background thread. `requests` holds what arrived since `take()`."""

    def __init__(self):
        self._lock = threading.Lock()
        self._requests = []
        self._forced = []
        self._server = None
        # Every credential STS issued, for the life of the stub: the gateway caches them, so a
        # later check can meet a credential issued during an earlier one.
        self.issued = []
        # Likewise every credential a workload identity token endpoint issued, with the identity
        # token it was issued for.
        self.minted = []
        self.credential_lifetime = 600

    def _mint(self, path, body):
        """A workload identity exchange: issue a fresh credential for the identity token given."""
        field, grant = TOKEN_ENDPOINTS[path]
        if body.get("grant_type") != grant or not isinstance(body.get(field), str):
            return 400, {"error": {"message": "conformance stub: not this endpoint's grant"}}
        with self._lock:
            credential = "stub-federated-credential-%04d-%s" % (len(self.minted) + 1, uuid.uuid4().hex)
            self.minted.append({"path": path, "subject": body[field], "credential": credential})
        reply = {"access_token": credential, "token_type": "Bearer", "expires_in": self.credential_lifetime}
        if path == OPENAI_TOKEN:
            reply["issued_token_type"] = "urn:ietf:params:oauth:token-type:access_token"
        return 200, reply

    def _sts(self, form):
        """AssumeRole and AssumeRoleWithWebIdentity: issue a fresh temporary credential and keep
        what was asked for with it."""
        action = form.get("Action")
        if action not in ("AssumeRole", "AssumeRoleWithWebIdentity"):
            return 400, sts_error("InvalidAction", "conformance stub: no answer for action %s" % action)
        with self._lock:
            issued = dict(form, AccessKeyId="ASIACONF%012d" % (len(self.issued) + 1),
                          SecretAccessKey="stub-secret-key-" + uuid.uuid4().hex,
                          SessionToken="stub-session-token-" + uuid.uuid4().hex * 4)
            self.issued.append(issued)
        expires = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)
        session = "%s:%s" % ("AROACONFORMANCE", form.get("RoleSessionName"))
        return 200, (
            '<{a}Response xmlns="{ns}"><{a}Result><AssumedRoleUser><AssumedRoleId>{session}</AssumedRoleId>'
            '<Arn>{arn}</Arn></AssumedRoleUser><Credentials><AccessKeyId>{AccessKeyId}</AccessKeyId>'
            '<SecretAccessKey>{SecretAccessKey}</SecretAccessKey><SessionToken>{SessionToken}</SessionToken>'
            '<Expiration>{expires}</Expiration></Credentials></{a}Result><ResponseMetadata>'
            '<RequestId>conformance-request</RequestId></ResponseMetadata></{a}Response>'
        ).format(a=action, ns=STS_NAMESPACE, session=session, expires=expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
                 arn=(form.get("RoleArn") or "").replace(":iam:", ":sts:").replace(":role/", ":assumed-role/"),
                 **issued)

    def start(self, host="127.0.0.1", port=0):
        stub = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("content-length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    body = json.loads(raw)
                except ValueError:
                    body = None
                path, _, query = self.path.partition("?")
                request = {
                    "path": path,
                    "query": query,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": body,
                    "raw": raw,
                }
                if path.rstrip("/") == STS:
                    # STS speaks the AWS query protocol: a form in, XML out.
                    request["form"] = dict(urllib.parse.parse_qsl(raw.decode("utf-8", "replace")))
                with stub._lock:
                    stub._requests.append(request)
                    forced = next((f for f in stub._forced if path.startswith(f["path"])
                                   and f["action"] in (None, request.get("form", {}).get("Action"))), None)
                    if forced:
                        forced["times"] -= 1
                        if not forced["times"]:
                            stub._forced.remove(forced)
                if forced:
                    status, headers, reply = forced["status"], forced["headers"], forced["reply"]
                elif "form" in request:
                    status, reply = stub._sts(request["form"])
                    headers = {}
                elif path in ROUTES and isinstance(body, dict):
                    status, headers, reply = 200, {}, ROUTES[path](body)
                elif path in TOKEN_ENDPOINTS and isinstance(body, dict):
                    status, reply = stub._mint(path, body)
                    headers = {}
                elif path.startswith(BEDROCK + "/model/") and path.endswith("/converse") and isinstance(body, dict):
                    status, headers, reply = 200, {}, bedrock_converse(body)
                else:
                    status, headers, reply = 404, {}, {"error": {"message": "conformance stub: no answer for " + path}}
                # A string is an STS reply, already XML.
                payload = reply.encode() if isinstance(reply, str) else json.dumps(reply).encode()
                self.send_response(status)
                self.send_header("Content-Type", "text/xml" if isinstance(reply, str) else "application/json")
                self.send_header("Content-Length", str(len(payload)))
                for key, value in headers.items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(payload)

        self._server = ThreadingHTTPServer((host, port), Handler)
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self._server.server_address[1]

    def stop(self):
        if self._server:
            self._server.shutdown()
            self._server.server_close()

    def take(self):
        """Requests received since the last call."""
        with self._lock:
            requests, self._requests = self._requests, []
        return requests

    def reset(self):
        """Forget recorded requests and any pending forced reply."""
        with self._lock:
            self._requests, self._forced = [], []
            self.credential_lifetime = 600

    def force(self, status, reply, headers=None, path="", action=None, times=1):
        """Answer the next request with this status and body instead of the canned reply: a JSON
        body, or a string sent as XML. `path` limits it to requests whose path starts with it,
        `action` to that STS action, and `times` keeps it for that many requests (a client that
        retries asks again)."""
        with self._lock:
            self._forced.append({"status": status, "headers": headers or {}, "reply": reply,
                                 "path": path, "action": action, "times": times})


if __name__ == "__main__":
    stub = Stub()
    print("conformance stub on port", stub.start(port=int(sys.argv[1]) if len(sys.argv) > 1 else 9000))
    threading.Event().wait()
