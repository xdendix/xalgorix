#!/usr/bin/env python3
import gzip
import json
import sys
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import auth_diff  # noqa: E402

_counter = 0
_lock = threading.Lock()


class ChaosFPHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _send(self, code, raw, content_type="application/json", extra_headers=None):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _json(self, code, obj, **kwargs):
        self._send(code, json.dumps(obj).encode("utf-8"), **kwargs)

    def do_GET(self):
        global _counter
        auth = self.headers.get("Authorization", "")
        cookie = self.headers.get("Cookie", "")
        with _lock:
            _counter += 1
            n = _counter
        p = self.path
        if p == "/api/public/plans":
            self._json(200, {"plans": [{"id": 1, "name": "Free"}, {"id": 2, "name": "Pro"}]})
        elif p == "/api/soft-error":
            self._json(200, {"status": "error", "message": "unauthorized"})
        elif p == "/api/error-with-payload":
            if auth in ("Bearer ADMIN", "Bearer USERB"):
                self._json(200, {"error": "rate_warning", "orders": [{"id": 1, "total": 500}]})
            else:
                self._json(401, {"error": "unauth"})
        elif p == "/api/html-login-200":
            if auth == "Bearer ADMIN":
                self._json(200, {"secret": "alice-data", "email": "alice@example.test"})
            else:
                html = b"<html><head><title>Sign in</title></head><body><form action='/login'><input type='password'/></form></body></html>"
                self._send(200, html, content_type="text/html; charset=utf-8")
        elif p == "/api/dynamic-leak":
            if auth in ("Bearer ADMIN", "Bearer USERB"):
                self._json(200, {
                    "id": 1042, "owner": "alice", "amount": 500000,
                    "request_id": f"req-{n}-xyz",
                    "timestamp": f"2026-12-17T13:00:{n % 60:02d}Z",
                    "epoch": int(time.time()) + n,
                })
            else:
                self._json(401, {"error": "unauth"})
        elif p == "/api/gzip-leak":
            if auth in ("Bearer ADMIN", "Bearer USERB"):
                raw = gzip.compress(json.dumps({"id": 1042, "email": "alice@example.test", "secret": "gz-alice"}).encode("utf-8"))
                self._send(200, raw, extra_headers={"Content-Encoding": "gzip"})
            else:
                self._json(401, {"error": "unauth"})
        elif p == "/api/partial-benign":
            if auth == "Bearer ADMIN":
                self._json(200, {"id": 1042, "role": "admin", "status": "ok", "email": "support@example.test"})
            elif auth == "Bearer USERB":
                self._json(200, {"id": 9999, "role": "user", "status": "ok", "email": "support@example.test"})
            else:
                self._json(401, {"error": "unauth"})
        elif p == "/api/empty-json":
            self._json(200, {})
        elif p == "/api/redirect-check":
            if auth == "Bearer ADMIN":
                self._json(200, {"order": 1042, "owner": "alice"})
            elif auth == "Bearer USERB":
                self.send_response(302)
                self.send_header("Location", "/api/v2/orders/1042")
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                self.send_response(302)
                self.send_header("Location", "/login")
                self.send_header("Content-Length", "0")
                self.end_headers()
        elif p == "/api/echo-encoded-secret":
            if auth in ("Bearer ADMIN", "Bearer USERB"):
                self._json(200, {
                    "id": 77,
                    "echo_enc": urllib.parse.quote(auth, safe=""),
                    "echo_lower": urllib.parse.quote(auth, safe="").lower(),
                    "echo_plus": urllib.parse.quote_plus(auth),
                    "echo_cookie": cookie,
                    "owner": "alice" if auth == "Bearer ADMIN" else "bob",
                })
            else:
                self._json(401, {"error": "unauth"})
        elif p == "/api/orders/1042":
            self._json(200, {"order_id": 1042, "email": "alice@example.test", "amount": 500000})
        else:
            self._json(404, {"error": "not found"})


class AuthDiffFPRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), ChaosFPHandler)
        cls.port = cls.srv.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.thread.join(timeout=3)

    def test_chaos_fp_fn_and_encoded_redaction(self):
        paths = [
            "/api/public/plans", "/api/soft-error", "/api/error-with-payload",
            "/api/html-login-200", "/api/dynamic-leak", "/api/gzip-leak",
            "/api/partial-benign", "/api/empty-json", "/api/redirect-check",
            "/api/echo-encoded-secret", "/api/orders/1042",
        ]
        eps = [auth_diff.EndpointSpec(method="GET", url=self.base + p) for p in paths]
        roles = [
            auth_diff.RoleSpec(name="admin", headers={"Authorization": "Bearer ADMIN", "Cookie": "sid=adm_secret_12345"}),
            auth_diff.RoleSpec(name="user-b", headers={"Authorization": "Bearer USERB", "Cookie": "sid=sid_secret_98765"}),
            auth_diff.RoleSpec(name="anonymous", headers={}, is_anonymous=True),
        ]
        report = auth_diff.run_diff(
            eps, roles, "admin", {"X-Bug-Bounty": "xdendix"},
            rps=0, timeout=5, verify_tls=True, allow_mutating=False, proxy=None, trust_env=False,
        )
        by_path = {
            r["url"].replace(self.base, ""): {c["role"]: c for c in r["comparisons"]}
            for r in report["results"]
        }
        self.assertEqual(by_path["/api/public/plans"]["anonymous"]["verdict"], "LIKELY_PUBLIC")
        self.assertEqual(by_path["/api/soft-error"]["user-b"]["verdict"], "SOFT_ERROR_2XX")
        self.assertEqual(by_path["/api/error-with-payload"]["user-b"]["verdict"], "LIKELY_BROKEN")
        self.assertEqual(by_path["/api/html-login-200"]["user-b"]["verdict"], "RESTRICTED_LOGIN_PAGE")
        self.assertEqual(by_path["/api/dynamic-leak"]["user-b"]["verdict"], "LIKELY_BROKEN")
        self.assertEqual(by_path["/api/gzip-leak"]["user-b"]["verdict"], "LIKELY_BROKEN")
        self.assertEqual(by_path["/api/partial-benign"]["user-b"]["verdict"], "PARTIAL_OVERLAP")
        self.assertEqual(by_path["/api/empty-json"]["anonymous"]["verdict"], "VERIFY_EMPTY_2XX")
        self.assertEqual(by_path["/api/redirect-check"]["user-b"]["verdict"], "VERIFY_REDIRECT")
        self.assertEqual(by_path["/api/redirect-check"]["anonymous"]["verdict"], "RESTRICTED_REDIRECT")
        self.assertEqual(by_path["/api/orders/1042"]["anonymous"]["verdict"], "LIKELY_BROKEN")
        self.assertIn("also accessible anonymously", by_path["/api/orders/1042"]["anonymous"]["note"])

        raw_json = json.dumps(report)
        for needle in (
            "Bearer ADMIN", "Bearer USERB", "Bearer%20USERB",
            "bearer%20userb", "Bearer+USERB", "sid_secret_98765", "adm_secret_12345",
        ):
            self.assertNotIn(needle, raw_json, f"secret leaked: {needle}")

    def test_direct_gunzip_helpers(self):
        gz_a = gzip.compress(json.dumps({"id": 10, "email": "alice@example.test", "epoch": 100}).encode("utf-8"))
        gz_b = gzip.compress(json.dumps({"id": 10, "email": "alice@example.test", "epoch": 999}).encode("utf-8"))
        self.assertEqual(auth_diff.canonical_body(gz_a), auth_diff.canonical_body(gz_b))
        shared, sensitive = auth_diff.shared_json_fields(gz_a, gz_b)
        self.assertIn("email", shared)
        self.assertIn("email", sensitive)


if __name__ == "__main__":
    unittest.main()
