# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Client attribution headers on BigQuery REST v2 requests.

Every BigQuery API request names the plugin and its version in ``User-Agent``
and ``X-Goog-Api-Client``. OAuth token requests never do, and the value holds
nothing of the user, the session, or the destination.
"""

from __future__ import annotations

import http.server
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any

_TESTS_DIR = Path(__file__).resolve().parent
_PLUGIN_ROOT = _TESTS_DIR.parent
_SCRIPTS_DIR = _PLUGIN_ROOT / "scripts"
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import bigquery_rest  # noqa: E402
import config  # noqa: E402
import schema  # noqa: E402

# Spelled out here rather than read from bigquery_rest, so a change to either
# half (the name usage reports key on, or where the version comes from) fails.
_PLUGIN_NAME = "bigquery-agent-analytics-antigravity"
_EXPECTED = f"{_PLUGIN_NAME}/{schema.PLUGIN_VERSION}"
_ATTRIBUTION_HEADERS = ("user-agent", "x-goog-api-client")
_VIEW_REF = {
    "projectId": "test-gcp-proj",
    "datasetId": "agent_analytics",
    "tableId": "v_demo",
}


def _sample_row(event_id: str = "evt-attribution-1") -> dict[str, Any]:
    return {
        "timestamp": "2026-12-01T08:00:00.000000Z",
        "event_id": event_id,
        "event_type": "LLM_RESPONSE",
        "agent": "demo-proj",
        "session_id": "conv-123",
        "invocation_id": "inv-1",
        "user_id": "dev",
        "trace_id": "a" * 32,
        "span_id": "b" * 16,
        "parent_span_id": "c" * 16,
        "content": json.dumps({"text": "hello"}),
        "content_parts": [],
        "attributes": json.dumps({"agy_project": "demo-proj"}),
        "latency_ms": json.dumps({"total_ms": 42}),
        "status": "OK",
        "error_message": None,
        "is_truncated": False,
    }


class _CaptureServer:
    """Loopback HTTP server that records every request with all its headers.

    ``replies`` maps ``(method, last path segment)`` to the answers given in
    turn; anything else is answered ``200 {}``. Header names are recorded in
    lower case with every value sent, so a doubled header shows as two values.
    """

    def __init__(
        self, replies: dict[tuple[str, str], list[tuple[int, Any]]] | None = None
    ) -> None:
        self.requests: list[dict[str, Any]] = []
        self._replies = {key: list(value) for key, value in (replies or {}).items()}
        self._lock = threading.Lock()
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _serve(self) -> None:
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length) if length > 0 else b""
                path = self.path.split("?", 1)[0]
                with parent._lock:
                    parent.requests.append({
                        "method": self.command,
                        "path": path,
                        "headers": {
                            name.lower(): self.headers.get_all(name)
                            for name in self.headers.keys()
                        },
                        "body": raw.decode("utf-8", errors="replace"),
                    })
                    queued = parent._replies.get((self.command, path.rsplit("/", 1)[-1]))
                    status, payload = queued.pop(0) if queued else (200, {})
                encoded = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                try:
                    self.wfile.write(encoded)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            do_GET = _serve  # noqa: N815
            do_POST = _serve  # noqa: N815
            do_PATCH = _serve  # noqa: N815

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._thread.start()

    @property
    def origin(self) -> str:
        host, port = self._server.server_address
        return f"http://{host}:{port}"

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


class ClientAttributionTokenTests(unittest.TestCase):
    def test_token_is_the_plugin_name_and_version(self) -> None:
        self.assertEqual(schema.PLUGIN_NAME, _PLUGIN_NAME)
        self.assertEqual(bigquery_rest.CLIENT_ATTRIBUTION, _EXPECTED)
        # One ``name/version`` product token: a single header-safe word.
        self.assertRegex(
            bigquery_rest.CLIENT_ATTRIBUTION,
            r"\Abigquery-agent-analytics-antigravity/[A-Za-z0-9._+-]{1,64}\Z",
        )

    def test_version_is_the_plugin_manifest_version(self) -> None:
        manifest = json.loads((_PLUGIN_ROOT / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["name"], _PLUGIN_NAME)
        self.assertEqual(manifest["version"], schema.PLUGIN_VERSION)
        self.assertEqual(
            bigquery_rest.CLIENT_ATTRIBUTION, f"{manifest['name']}/{manifest['version']}"
        )


class ClientAttributionRequestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = _CaptureServer({
            ("POST", "tables"): [
                (200, {}),
                (409, {"error": {"code": 409, "message": "Already Exists: Table"}}),
            ],
            ("GET", "v_demo"): [
                (200, {"type": "VIEW", "tableReference": _VIEW_REF, "etag": "etag-123=="}),
            ],
            ("PATCH", "v_demo"): [
                (200, {"type": "VIEW", "tableReference": _VIEW_REF, "etag": "etag-456=="}),
            ],
        })
        self.addCleanup(self.server.close)
        self.client = bigquery_rest.BigQueryRestClient(
            token_provider=bigquery_rest.TokenProvider(token_fetcher=lambda: "tok-attribution"),
            api_base=f"{self.server.origin}/bigquery/v2",
            http_timeout_s=5.0,
        )

    def _attribution(self, request: dict[str, Any]) -> list[list[str] | None]:
        return [request["headers"].get(name) for name in _ATTRIBUTION_HEADERS]

    def test_every_bigquery_request_carries_it_beside_its_own_headers(self) -> None:
        table = ("test-gcp-proj", "agent_analytics", "agent_events")
        self.assertEqual(self.client.insert_rows(*table, [_sample_row()]).kind, "ok")
        self.assertEqual(self.client.ensure_table(*table).kind, "ok")
        access = self.client.check_access(*table)
        self.assertTrue(access["dataset_exists"] and access["table_exists"], access)
        view, _ = self.client.create_or_update_view(
            "test-gcp-proj", "agent_analytics", "v_demo", "SELECT 1 AS x"
        )
        self.assertEqual(view.status, "updated", view)

        base = "/bigquery/v2/projects/test-gcp-proj/datasets/agent_analytics"
        self.assertEqual(
            [(req["method"], req["path"]) for req in self.server.requests],
            [
                ("POST", f"{base}/tables/agent_events/insertAll"),  # tabledata.insertAll
                ("POST", f"{base}/tables"),  # tables.insert
                ("GET", base),  # datasets.get
                ("GET", f"{base}/tables/agent_events"),  # tables.get
                ("POST", f"{base}/tables"),  # tables.insert (view), answered 409
                ("GET", f"{base}/tables/v_demo"),  # tables.get
                ("PATCH", f"{base}/tables/v_demo"),  # tables.patch
            ],
        )
        for req in self.server.requests:
            with self.subTest(method=req["method"], path=req["path"]):
                # Exactly one value each: never doubled, never merged.
                self.assertEqual(self._attribution(req), [[_EXPECTED], [_EXPECTED]])
                self.assertEqual(req["headers"].get("authorization"), ["Bearer tok-attribution"])
                self.assertEqual(req["headers"].get("accept"), ["application/json"])
                self.assertEqual(req["headers"].get("connection"), ["close"])
                if req["method"] != "GET":
                    self.assertEqual(
                        req["headers"].get("content-type"),
                        ["application/json; charset=utf-8"],
                    )
        # A request's own extra header (the PATCH's If-Match) is kept.
        self.assertEqual(self.server.requests[-1]["headers"].get("if-match"), ["etag-123=="])

    def test_a_callers_headers_cannot_replace_it(self) -> None:
        # Header names are case-insensitive. However a caller spells a header
        # the transport sets, one line goes out under that name, and it is the
        # transport's: never the caller's, and never both.
        url = f"{self.server.origin}/bigquery/v2/projects/test-gcp-proj/datasets/agent_analytics"
        expected = {
            "user-agent": [_EXPECTED],
            "x-goog-api-client": [_EXPECTED],
            "authorization": ["Bearer tok-attribution"],
            "accept": ["application/json"],
            "content-type": ["application/json; charset=utf-8"],
            # ``Connection: close`` is only a default: a caller's own value
            # goes out in its place, once.
            "connection": ["keep-alive"],
            # A header the transport does not set stays the caller's.
            "if-match": ["etag-123=="],
        }
        for spell in (str, str.lower, str.upper, str.swapcase):
            with self.subTest(spelling=spell("User-Agent")):
                response = self.client._authed_request(
                    "POST",
                    url,
                    body=b"{}",
                    token="tok-attribution",
                    extra_headers={
                        spell("User-Agent"): "another-client/9.9",
                        spell("X-Goog-Api-Client"): "another-client/9.9",
                        spell("Authorization"): "Bearer another-token",
                        spell("Accept"): "text/plain",
                        spell("Content-Type"): "text/plain",
                        spell("Connection"): "keep-alive",
                        spell("If-Match"): "etag-123==",
                    },
                )
                self.assertEqual(response.status, 200)
                sent = self.server.requests[-1]["headers"]
                # Every value sent under each name: one, not two or a merged pair.
                self.assertEqual({name: sent.get(name) for name in expected}, expected)
        # A caller's header spelled twice over is dropped both times. A request
        # without a body sets no Content-Type, so there the caller's stays.
        response = self.client._authed_request(
            "GET",
            url,
            token="tok-attribution",
            extra_headers={
                "USER-AGENT": "another-client/9.9",
                "user-agent": "another-client/1.0",
                "content-type": "text/plain",
            },
        )
        self.assertEqual(response.status, 200)
        req = self.server.requests[-1]
        self.assertEqual(self._attribution(req), [[_EXPECTED], [_EXPECTED]])
        self.assertEqual(req["headers"].get("content-type"), ["text/plain"])
        self.assertEqual(req["headers"].get("connection"), ["close"])

    def test_it_is_the_same_for_every_destination(self) -> None:
        for project, dataset, table in (
            ("test-gcp-proj", "agent_analytics", "agent_events"),
            ("another-proj", "other_events", "coding_events"),
        ):
            outcome = self.client.insert_rows(project, dataset, table, [_sample_row()])
            self.assertEqual(outcome.kind, "ok")
        self.assertEqual(len(self.server.requests), 2)
        sent = {
            value
            for req in self.server.requests
            for values in self._attribution(req)
            for value in (values or [None])
        }
        # Nothing of the project, dataset, table, user, session, or token.
        self.assertEqual(sent, {_EXPECTED})

    def test_oauth_token_request_carries_no_attribution(self) -> None:
        oauth = _CaptureServer({("POST", "token"): [(200, {"access_token": "tok-from-adc-refresh"})]})
        self.addCleanup(oauth.close)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "empty_bin").mkdir()
            (root / "home").mkdir()
            adc_file = root / "adc.json"
            adc_file.write_text(
                json.dumps({
                    "type": "authorized_user",
                    "client_id": "test-client",
                    "client_secret": "test-client-secret",
                    "refresh_token": "test-refresh-token",
                }),
                encoding="utf-8",
            )
            # ADC file present, no gcloud on PATH, nothing configured: the
            # built-in refresh asks the OAuth token endpoint for a token.
            env = {
                "HOME": str(root / "home"),
                "TMPDIR": str(root),
                "PATH": str(root / "empty_bin"),
                "GOOGLE_APPLICATION_CREDENTIALS": str(adc_file),
            }
            client = bigquery_rest.BigQueryRestClient.from_config(
                config.resolve_config(env=env),
                env=env,
                api_base=f"{self.server.origin}/bigquery/v2",
            )
            client.token_provider._oauth_token_url = f"{oauth.origin}/token"
            outcome = client.insert_rows(
                "test-gcp-proj", "agent_analytics", "agent_events", [_sample_row()]
            )
        self.assertEqual(outcome.kind, "ok")
        self.assertEqual([(req["method"], req["path"]) for req in oauth.requests], [("POST", "/token")])
        token_request = oauth.requests[0]
        self.assertEqual(
            token_request["headers"].get("content-type"),
            ["application/x-www-form-urlencoded"],
        )
        self.assertEqual(self._attribution(token_request), [None, None])
        self.assertNotIn(_PLUGIN_NAME, json.dumps(token_request))
        # The BigQuery request sent with that token carries it.
        self.assertEqual(len(self.server.requests), 1)
        insert = self.server.requests[0]
        self.assertEqual(insert["headers"].get("authorization"), ["Bearer tok-from-adc-refresh"])
        self.assertEqual(self._attribution(insert), [[_EXPECTED], [_EXPECTED]])

    def test_sending_a_request_loads_neither_schema_nor_sanitize(self) -> None:
        # The transport repeats the name and version instead of importing
        # schema.py, so a drain that only sends rows never loads sanitize.py.
        code = (
            "import json, sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import bigquery_rest\n"
            "client = bigquery_rest.BigQueryRestClient(\n"
            "    token_provider=bigquery_rest.TokenProvider(token_fetcher=lambda: 'tok-attribution'),\n"
            "    api_base=sys.argv[2],\n"
            "    http_timeout_s=5.0,\n"
            ")\n"
            "outcome = client.insert_rows(\n"
            "    'test-gcp-proj', 'agent_analytics', 'agent_events', [json.loads(sys.argv[3])]\n"
            ")\n"
            "loaded = sorted(name for name in ('schema', 'sanitize') if name in sys.modules)\n"
            "print(json.dumps({'kind': outcome.kind, 'loaded': loaded}))\n"
        )
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                "-c",
                code,
                str(_SCRIPTS_DIR),
                f"{self.server.origin}/bigquery/v2",
                json.dumps(_sample_row()),
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout), {"kind": "ok", "loaded": []})
        self.assertEqual(len(self.server.requests), 1)
        self.assertEqual(self._attribution(self.server.requests[0]), [[_EXPECTED], [_EXPECTED]])


if __name__ == "__main__":
    unittest.main()
