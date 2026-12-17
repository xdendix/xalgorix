#!/usr/bin/env python3
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import auth_diff


class MockAuthzHandler(BaseHTTPRequestHandler):
    state = "open"
    seen_orders = []
    seen_headers = []
    lock = threading.Lock()

    def log_message(self, format, *args):
        return

    def _send_json(self, code, payload):
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        with self.lock:
            self.seen_headers.append((self.path, auth, self.headers.get("X-Bug-Bounty", "")))
        if self.path == "/api/orders/1042":
            if auth in ("Bearer ADMIN", "Bearer USERB", "Bearer READC"):
                self._send_json(200, {"id": 1042, "owner": "alice", "amount": 500000, "request_id": auth})
            else:
                self._send_json(401, {"error": "unauth"})
            return
        if self.path == "/api/admin/stats":
            if auth == "Bearer ADMIN":
                self._send_json(200, {"users": 99})
            elif auth == "":
                self.send_response(302)
                self.send_header("Location", "/login")
                self.end_headers()
            else:
                self._send_json(403, {"error": "forbidden"})
            return
        if self.path == "/api/users/1042":
            if auth == "Bearer ADMIN":
                self._send_json(200, {"id": 1042, "email": "alice@example.test", "phone": "081234", "viewer": "alice"})
            elif auth == "Bearer USERB":
                self._send_json(200, {"id": 1042, "email": "alice@example.test", "phone": "081234", "viewer": "bob"})
            else:
                self._send_json(401, {"error": "unauth"})
            return
        if self.path == "/api/me":
            if auth == "Bearer ADMIN":
                self._send_json(200, {"name": "Alice"})
            elif auth == "Bearer USERB":
                self._send_json(200, {"name": "Bob"})
            else:
                self._send_json(401, {"error": "unauth"})
            return
        if self.path == "/api/empty":
            self.send_response(204)
            self.end_headers()
            return
        if self.path == "/api/item/7":
            with self.lock:
                st = self.state
            self._send_json(200, {"id": 7, "status": st})
            return
        self._send_json(404, {"error": "not found"})

    def do_PUT(self):
        auth = self.headers.get("Authorization", "")
        with self.lock:
            self.seen_orders.append(auth)
            if self.path == "/api/item/7" and auth == "Bearer ADMIN":
                type(self).state = "closed"
        if self.path == "/api/item/7":
            if auth in ("Bearer ADMIN", "Bearer USERB"):
                self._send_json(200, {"ok": True})
            else:
                self._send_json(401, {"error": "unauth"})
            return
        self._send_json(404, {"error": "not found"})


class AuthDiffTests(unittest.TestCase):
    def setUp(self):
        MockAuthzHandler.state = "open"
        MockAuthzHandler.seen_orders = []
        MockAuthzHandler.seen_headers = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), MockAuthzHandler)
        self.port = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def test_multi_role_batch_and_redaction(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "roles.json"
            out_json = Path(tmp) / "report.json"
            out_md = Path(tmp) / "report.md"
            cfg.write_text(json.dumps({
                "allow_hosts": ["127.0.0.1"],
                "baseline_role": "admin",
                "common_headers": {"X-Bug-Bounty": "xdendix"},
                "roles": [
                    {"name": "admin", "headers": {"Authorization": "Bearer ADMIN"}},
                    {"name": "user-b", "headers": {"Authorization": "Bearer USERB"}},
                    {"name": "read-c", "headers": {"Authorization": "Bearer READC"}},
                ],
            }), encoding="utf-8")
            rc = auth_diff.main([
                "--config", str(cfg),
                "--url", f"{self.base}/api/orders/1042",
                "--url", f"{self.base}/api/admin/stats",
                "--url", f"{self.base}/api/users/1042",
                "--url", f"{self.base}/api/me",
                "--url", f"{self.base}/api/empty",
                "--url", "https://evil.example.org/steal",
                "--rps", "0",
                "--out", str(out_json),
                "--out-md", str(out_md),
                "--fail-on-finding",
            ])
            self.assertEqual(rc, 2)
            raw_report = out_json.read_text(encoding="utf-8")
            raw_md = out_md.read_text(encoding="utf-8")
            report = json.loads(raw_report)

            self.assertEqual(report["summary"]["endpoints_tested"], 5)
            self.assertEqual(report["summary"]["endpoints_skipped_out_of_scope"], 1)
            self.assertEqual(report["summary"]["likely_broken"], 2)  # user-b & read-c on /api/orders/1042
            self.assertEqual(report["summary"]["partial_overlap_sensitive"], 1)  # user-b on /api/users/1042

            # Secrets must not appear in headers OR echoed response bodies
            for secret in ("Bearer ADMIN", "Bearer USERB", "Bearer READC"):
                self.assertNotIn(secret, raw_report)
                self.assertNotIn(secret, raw_md)
            self.assertIn("xdendix", raw_report)
            self.assertIn("PARTIAL_OVERLAP_SENSITIVE", raw_md)

            # Reflected request_id token inside JSON preview must be redacted
            orders_res = next(r for r in report["results"] if r["url"].endswith("/api/orders/1042"))
            user_b_orders = next(c for c in orders_res["comparisons"] if c["role"] == "user-b")
            self.assertIn("<redacted>", user_b_orders["body_preview"])

            # Anonymous must truly send zero credential headers and hit the 302 redirect on /api/admin/stats
            admin_res = next(r for r in report["results"] if r["url"].endswith("/api/admin/stats"))
            anon_admin = next(c for c in admin_res["comparisons"] if c["role"] == "anonymous")
            self.assertEqual(anon_admin["status"], 302)
            self.assertEqual(anon_admin["verdict"], "RESTRICTED_REDIRECT")
            self.assertNotIn("authorization", {k.lower() for k in anon_admin["request_headers_redacted"]})

            # Verify custom header sent on all roles and anonymous sent empty auth
            self.assertTrue(any(p == "/api/admin/stats" and a == "" and h == "xdendix" for p, a, h in MockAuthzHandler.seen_headers))

    def test_common_headers_rejects_credentials_and_anonymous_strips(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "bad.json"
            cfg.write_text(json.dumps({
                "allow_hosts": ["127.0.0.1"],
                "common_headers": {"authorization": "Bearer LEAK"},
                "roles": [{"name": "admin", "headers": {"Authorization": "Bearer ADMIN"}}],
            }), encoding="utf-8")
            args = auth_diff.build_parser().parse_args(["--config", str(cfg), "--url", f"{self.base}/api/me"])
            with self.assertRaises(ValueError):
                auth_diff.load_roles_and_config(args)

        anon = auth_diff.RoleSpec(name="anonymous", headers={}, is_anonymous=True)
        merged = auth_diff.headers_for_role({"X-Bug-Bounty": "xdendix"}, {"Cookie": "sid=leak123"}, anon)
        self.assertEqual(merged, {"X-Bug-Bounty": "xdendix"})

    def test_merge_headers_case_insensitive_override(self):
        merged = auth_diff.merge_headers({"authorization": "Bearer OLD"}, {"Authorization": "Bearer NEW"})
        self.assertEqual(merged, {"Authorization": "Bearer NEW"})

    def test_mutating_skipped_by_default_and_safe_order_when_allowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            ep_file = Path(tmp) / "eps.txt"
            ep_file.write_text("# comment\nPUT /api/item/7 {\"status\":\"closed\"}\n", encoding="utf-8")
            rc = auth_diff.main([
                "--base-url", self.base,
                "--endpoints", str(ep_file),
                "--role-a-header", "Authorization: Bearer ADMIN",
                "--role-b-header", "Authorization: Bearer USERB",
                "--rps", "0",
            ])
            self.assertEqual(rc, 0)
            self.assertEqual(MockAuthzHandler.seen_orders, [])

            out_json = Path(tmp) / "mut.json"
            rc = auth_diff.main([
                "--base-url", self.base,
                "--endpoints", str(ep_file),
                "--role-a-header", "Authorization: Bearer ADMIN",
                "--role-b-header", "Authorization: Bearer USERB",
                "--allow-mutating",
                "--rps", "0",
                "--out", str(out_json),
            ])
            self.assertEqual(rc, 0)
            self.assertEqual(MockAuthzHandler.seen_orders, ["", "Bearer USERB", "Bearer ADMIN"])
            report = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(report["summary"]["likely_broken"], 0)
            verdicts = {c["role"]: c["verdict"] for c in report["results"][0]["comparisons"]}
            self.assertEqual(verdicts["role-b"], "SOFT_DENIED_NO_STATE_CHANGE")
            self.assertEqual(verdicts["anonymous"], "RESTRICTED")

    def test_har_skips_static_dedups_and_enforces_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            har_path = Path(tmp) / "traffic.har"
            har_path.write_text(json.dumps({
                "log": {"entries": [
                    {"request": {"method": "GET", "url": f"{self.base}/static/app.js"}},
                    {"request": {"method": "OPTIONS", "url": f"{self.base}/api/orders/1042"}},
                    {"request": {"method": "GET", "url": f"{self.base}/api/orders/1042?foo=1"}},
                    {"request": {"method": "GET", "url": f"{self.base}/api/orders/1042?foo=2"}},
                    {"request": {"method": "GET", "url": "https://other.example.com/api/me"}},
                ]}
            }), encoding="utf-8")
            args = auth_diff.build_parser().parse_args(["--har", str(har_path), "--allow-host", "127.0.0.1"])
            eps, oos = auth_diff.load_endpoints(args, ["127.0.0.1"])
            self.assertEqual(len(eps), 1)
            self.assertEqual(oos, 1)

    def test_uuid_v7_and_wildcard_host_matching(self):
        a = b"record 0193c4d5-6789-7abc-8def-0123456789ab ok"
        b = b"record 0193c4d5-9999-7abc-8def-000000000000 ok"
        self.assertEqual(auth_diff.canonical_body(a), auth_diff.canonical_body(b))
        self.assertTrue(auth_diff.is_host_allowed("https://api.example.com/x", ["*.example.com"]))
        self.assertFalse(auth_diff.is_host_allowed("https://evil-example.com/x", ["*.example.com"]))
        self.assertFalse(auth_diff.is_host_allowed("https://example.com/x", ["*.example.com"]))


if __name__ == "__main__":
    unittest.main()
