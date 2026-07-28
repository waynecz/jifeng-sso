import http.client
import io
import json
import threading
import time
import unittest
from contextlib import redirect_stdout
from http.server import ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlparse

import server


TEST_USER = {
    "id": "user-1",
    "email": "user@example.test",
    "display_name": "Test User",
    "role": "viewer",
    "tags": [],
    "feishu": {"open_id": "open-1"},
}


class GatewayServerTest(unittest.TestCase):
    def setUp(self):
        self.originals = {
            "SESSION_STORE": server.SESSION_STORE,
            "APPS": server.APPS,
            "COOKIE_SECRET": server.COOKIE_SECRET,
            "ALLOWED_PUBLIC_ORIGINS": server.ALLOWED_PUBLIC_ORIGINS,
            "ALLOWED_RETURN_HOSTS": server.ALLOWED_RETURN_HOSTS,
            "DOMAIN_COOKIE_DOMAIN": server.DOMAIN_COOKIE_DOMAIN,
            "DOMAIN_GATEWAY_HOSTS": server.DOMAIN_GATEWAY_HOSTS,
            "exchange_code": server.exchange_code,
            "fetch_userinfo": server.fetch_userinfo,
            "provision_global_user": server.provision_global_user,
        }
        server.SESSION_STORE = "memory"
        server.APPS = {
            "test-app": {
                "return_to": [
                    "http://dm.jifeng.com/",
                    "http://192.168.31.12:5178/",
                ]
            }
        }
        server.COOKIE_SECRET = "test-secret"
        server.ALLOWED_PUBLIC_ORIGINS = {
            "http://sso.jifeng.com",
            "https://sso.jifeng.com",
            "http://192.168.31.22:8800",
        }
        server.ALLOWED_RETURN_HOSTS = {
            "dm.jifeng.com",
            "192.168.31.12",
        }
        server.DOMAIN_COOKIE_DOMAIN = "jifeng.com"
        server.DOMAIN_GATEWAY_HOSTS = {"sso.jifeng.com"}
        server.SESSIONS.clear()
        server.TICKETS.clear()
        server.LAST_SESSION_CLEANUP = time.time()
        server.exchange_code = lambda code, redirect_uri: {"access_token": f"{code}:{redirect_uri}"}
        server.fetch_userinfo = lambda _token: {"data": {"open_id": "open-1", "name": "Test User"}}
        server.provision_global_user = lambda _user: TEST_USER

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)
        for key, value in self.originals.items():
            setattr(server, key, value)
        server.SESSIONS.clear()
        server.TICKETS.clear()

    def request(self, path, host="sso.jifeng.com", cookie=""):
        connection = http.client.HTTPConnection("127.0.0.1", self.httpd.server_port, timeout=3)
        headers = {"Host": host}
        if cookie:
            headers["Cookie"] = cookie
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        body = response.read()
        result = {
            "status": response.status,
            "headers": response.getheaders(),
            "body": body,
        }
        connection.close()
        return result

    @staticmethod
    def headers(result, name):
        return [value for key, value in result["headers"] if key.lower() == name.lower()]

    def create_gateway_session(self):
        now = time.time()
        session_id = "session-1"
        server.SESSIONS[session_id] = {
            "created_at": now,
            "last_seen_at": now,
            "expires_at": now + 3600,
            "absolute_expires_at": now + 7200,
            "user": TEST_USER,
            "app_id": "test-app",
        }
        return f"{server.SESSION_COOKIE}={session_id}; {server.SIGNATURE_COOKIE}={server.sign(session_id)}"

    def oauth_start(self, return_to, host="sso.jifeng.com"):
        result = self.request(
            f"/login?app_id=test-app&return_to={quote(return_to, safe='')}",
            host=host,
        )
        self.assertEqual(result["status"], 302)
        location = self.headers(result, "Location")[0]
        state = parse_qs(urlparse(location).query)["state"][0]
        set_cookie = self.headers(result, "Set-Cookie")[0]
        cookie_pair = set_cookie.split(";", 1)[0]
        return state, cookie_pair, result

    def test_domain_and_ip_session_cookie_scopes(self):
        domain_headers = server.session_cookie_headers("session", "http://sso.jifeng.com")
        domain_values = [value for _, value in domain_headers]
        self.assertTrue(all("Domain=jifeng.com" in value for value in domain_values))
        self.assertTrue(all("Secure" not in value for value in domain_values))

        ip_headers = server.session_cookie_headers("session", "http://192.168.31.22:8800")
        self.assertTrue(all("Domain=" not in value for _, value in ip_headers))

        https_headers = server.session_cookie_headers("session", "https://sso.jifeng.com")
        self.assertTrue(all("Secure" in value for _, value in https_headers))

        expired = server.expire_cookie(server.SESSION_COOKIE, origin="http://sso.jifeng.com")
        self.assertIn("Domain=jifeng.com", expired)
        self.assertIn("Max-Age=0", expired)

    def test_state_cookie_is_host_only_and_unique_per_flow(self):
        first, first_cookie, first_result = self.oauth_start("http://dm.jifeng.com/")
        second, second_cookie, second_result = self.oauth_start("http://dm.jifeng.com/")
        self.assertNotEqual(first, second)
        self.assertNotEqual(server.state_cookie_name(first), server.state_cookie_name(second))
        self.assertNotIn("Domain=", self.headers(first_result, "Set-Cookie")[0])
        self.assertIn("Path=/callback", self.headers(second_result, "Set-Cookie")[0])
        self.assertNotEqual(first_cookie.split("=", 1)[0], second_cookie.split("=", 1)[0])

    def test_callback_accepts_concurrent_state_cookies(self):
        first, first_cookie, _ = self.oauth_start("http://dm.jifeng.com/")
        second, second_cookie, _ = self.oauth_start("http://dm.jifeng.com/")
        combined = f"{first_cookie}; {second_cookie}"

        first_result = self.request(
            f"/callback?code=code-1&state={quote(first, safe='')}",
            cookie=combined,
        )
        self.assertEqual(first_result["status"], 302)
        self.assertTrue(self.headers(first_result, "Location")[0].startswith("http://dm.jifeng.com/"))
        session_cookies = self.headers(first_result, "Set-Cookie")
        self.assertTrue(any("Domain=jifeng.com" in value for value in session_cookies))
        self.assertTrue(any(server.state_cookie_name(first) in value and "Max-Age=0" in value for value in session_cookies))

        second_result = self.request(
            f"/callback?code=code-2&state={quote(second, safe='')}",
            cookie=combined,
        )
        self.assertEqual(second_result["status"], 302)

    def test_callback_uses_ip_cookie_scope_for_ip_entry(self):
        state, state_cookie, _ = self.oauth_start(
            "http://192.168.31.12:5178/",
            host="192.168.31.22:8800",
        )
        result = self.request(
            f"/callback?code=code-ip&state={quote(state, safe='')}",
            host="192.168.31.22:8800",
            cookie=state_cookie,
        )
        self.assertEqual(result["status"], 302)
        self.assertTrue(all("Domain=" not in value for value in self.headers(result, "Set-Cookie")))

    def test_existing_session_skips_feishu_oauth_and_issues_ticket(self):
        result = self.request(
            "/login?app_id=test-app&return_to=http%3A%2F%2Fdm.jifeng.com%2F",
            cookie=self.create_gateway_session(),
        )
        self.assertEqual(result["status"], 302)
        location = self.headers(result, "Location")[0]
        self.assertTrue(location.startswith("http://dm.jifeng.com/"))
        ticket = parse_qs(urlparse(location).query)["jf_sso_ticket"][0]
        self.assertIn(ticket, server.TICKETS)

    def test_ticket_is_one_time_and_bound_to_app(self):
        ticket = server.issue_ticket(TEST_USER, "test-app")
        output = io.StringIO()
        with redirect_stdout(output):
            mismatch = self.request(f"/api/ticket?ticket={ticket}&app_id=other-app")
        self.assertEqual(mismatch["status"], 403)
        self.assertIn(ticket, server.TICKETS)
        self.assertNotIn(ticket, output.getvalue())

        accepted = self.request(f"/api/ticket?ticket={ticket}&app_id=test-app")
        self.assertEqual(accepted["status"], 200)
        self.assertEqual(json.loads(accepted["body"])["app_id"], "test-app")

        replay = self.request(f"/api/ticket?ticket={ticket}&app_id=test-app")
        self.assertEqual(replay["status"], 401)

    def test_forged_gateway_host_and_unregistered_return_are_rejected(self):
        forged = self.request(
            "/login?app_id=test-app&return_to=http%3A%2F%2Fdm.jifeng.com%2F",
            host="evil.example",
        )
        self.assertEqual(forged["status"], 400)
        self.assertEqual(json.loads(forged["body"])["error"], "invalid_gateway_origin")

        unregistered = self.request(
            "/login?app_id=test-app&return_to=http%3A%2F%2Fevil.jifeng.com%2F"
        )
        self.assertEqual(unregistered["status"], 400)
        self.assertEqual(json.loads(unregistered["body"])["error"], "return_to_not_allowed")


if __name__ == "__main__":
    unittest.main()
