import base64
import hashlib
import hmac
import html
import json
import os
import secrets
import time
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urlparse
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parent


def load_env():
    env_file = ROOT / ".env.local"
    if not env_file.exists():
        return
    for line in env_file.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


load_env()

HOST = os.environ.get("SSO_HOST", "0.0.0.0")
PORT = int(os.environ.get("SSO_PORT", "8800"))
PUBLIC_BASE_URL = os.environ.get("SSO_PUBLIC_BASE_URL", "http://127.0.0.1:8800").rstrip("/")
DOMAIN_COOKIE_DOMAIN = os.environ.get("SSO_DOMAIN_COOKIE_DOMAIN", "").strip().lstrip(".").lower()
DOMAIN_GATEWAY_HOSTS = {
    value.strip().lower()
    for value in os.environ.get("SSO_DOMAIN_GATEWAY_HOSTS", "").split(",")
    if value.strip()
}

FEISHU_APP_ID = os.environ.get("FEISHU_APP_ID", "")
FEISHU_APP_SECRET = os.environ.get("FEISHU_APP_SECRET", "")
COOKIE_SECRET = os.environ.get("COOKIE_SECRET", FEISHU_APP_SECRET or secrets.token_urlsafe(32))

AUTH_URL = "https://open.feishu.cn/open-apis/authen/v1/authorize"
TOKEN_URLS = (
    "https://accounts.feishu.cn/oauth/v3/token",
    "https://open.feishu.cn/open-apis/authen/v2/oauth/token",
)
USERINFO_URL = "https://open.feishu.cn/open-apis/authen/v1/user_info"
SCOPES = "contact:user.base:readonly contact:user.email:readonly contact:user.employee_id:readonly"
SESSION_IDLE_TTL_SECONDS = int(os.environ.get("SESSION_IDLE_TTL_SECONDS", os.environ.get("SESSION_TTL_SECONDS", str(7 * 24 * 60 * 60))))
SESSION_ABSOLUTE_TTL_SECONDS = int(os.environ.get("SESSION_ABSOLUTE_TTL_SECONDS", str(90 * 24 * 60 * 60)))
SESSION_REFRESH_WINDOW_SECONDS = int(os.environ.get("SESSION_REFRESH_WINDOW_SECONDS", str(24 * 60 * 60)))
SESSION_COOKIE = os.environ.get("SESSION_COOKIE", "jifeng_sso_session")
SIGNATURE_COOKIE = os.environ.get("SIGNATURE_COOKIE", "jifeng_sso_sig")
STATE_COOKIE = os.environ.get("STATE_COOKIE", "jifeng_sso_state")
STATE_TTL_SECONDS = int(os.environ.get("STATE_TTL_SECONDS", "600"))

SESSIONS = {}
TICKETS = {}
TICKET_TTL_SECONDS = int(os.environ.get("TICKET_TTL_SECONDS", "120"))
LAST_SESSION_CLEANUP = 0
SESSION_CLEANUP_INTERVAL_SECONDS = int(os.environ.get("SESSION_CLEANUP_INTERVAL_SECONDS", "300"))


def canonical_origin(value):
    parsed = urlparse(str(value or "").strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return ""
    if parsed.username or parsed.password or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        return ""
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}".rstrip("/")


ALLOWED_PUBLIC_ORIGINS = {
    origin
    for origin in (
        canonical_origin(value)
        for value in os.environ.get(
            "SSO_ALLOWED_PUBLIC_ORIGINS",
            PUBLIC_BASE_URL,
        ).split(",")
    )
    if origin
}
if canonical_origin(PUBLIC_BASE_URL):
    ALLOWED_PUBLIC_ORIGINS.add(canonical_origin(PUBLIC_BASE_URL))


DEFAULT_APPS = {
    "default": {
        "name": "Default",
        "return_to": [
            "http://127.0.0.1/",
            "http://localhost/",
        ],
    }
}


def load_apps():
    apps_file = ROOT / "apps.json"
    if not apps_file.exists():
        return DEFAULT_APPS
    with apps_file.open() as handle:
        apps = json.load(handle)
    return apps or DEFAULT_APPS


SUPABASE_REST_URL = os.environ.get("SUPABASE_REST_URL", "").rstrip("/")
SUPABASE_SERVICE_ROLE_KEY = os.environ.get("SUPABASE_SERVICE_ROLE_KEY", "")
SESSION_STORE = os.environ.get(
    "SESSION_STORE",
    "supabase" if SUPABASE_REST_URL and SUPABASE_SERVICE_ROLE_KEY else "memory",
).strip().lower()
APPS = load_apps()


def json_request(url, payload=None, headers=None, method="GET"):
    data = None
    final_headers = {"Accept": "application/json"}
    if headers:
        final_headers.update(headers)
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        final_headers["Content-Type"] = "application/json"
        if method == "GET":
            method = "POST"
    request = Request(url, data=data, headers=final_headers, method=method)
    try:
        with urlopen(request, timeout=12) as response:
            body = response.read().decode("utf-8")
            return response.status, json.loads(body) if body else None
    except HTTPError as error:
        body = error.read().decode("utf-8")
        try:
            return error.code, json.loads(body) if body else None
        except json.JSONDecodeError:
            return error.code, {"error": body}


def pick_payload(payload):
    if isinstance(payload, dict) and isinstance(payload.get("data"), dict):
        return payload["data"]
    return payload if isinstance(payload, dict) else {}


def extract_token(payload):
    data = pick_payload(payload)
    return data.get("access_token") or data.get("user_access_token")


def normalize_user(userinfo):
    data = pick_payload(userinfo)
    display_name = data.get("name") or data.get("en_name") or data.get("open_id") or "Feishu User"
    return {
        "id": data.get("union_id") or data.get("open_id") or data.get("user_id"),
        "email": data.get("email") or "",
        "display_name": display_name,
        "role": "viewer",
        "tags": [],
        "feishu": {
            "open_id": data.get("open_id"),
            "union_id": data.get("union_id"),
            "user_id": data.get("user_id"),
            "employee_id": data.get("employee_id"),
            "name": data.get("name"),
            "en_name": data.get("en_name"),
            "avatar_url": data.get("avatar_url"),
        },
    }


def provision_global_user(user):
    if not SUPABASE_REST_URL or not SUPABASE_SERVICE_ROLE_KEY:
        raise RuntimeError("global user directory is not configured")
    stable_id = user.get("feishu", {}).get("union_id") or user.get("id")
    if not stable_id:
        raise RuntimeError("global user identity is missing")

    status, payload = json_request(
        f"{SUPABASE_REST_URL}/rpc/ensure_jifeng_sso_user",
        {
            "p_sso_id": stable_id,
            "p_email": user.get("email") or None,
            "p_display_name": user.get("display_name") or None,
            "p_feishu": user.get("feishu") or {},
        },
        headers={
            "apikey": SUPABASE_SERVICE_ROLE_KEY,
            "Authorization": f"Bearer {SUPABASE_SERVICE_ROLE_KEY}",
        },
    )
    if status >= 400 or not isinstance(payload, list) or not payload:
        raise RuntimeError(f"global user provisioning failed with status {status}")

    row = payload[0]
    global_user_id = row.get("user_id")
    if not global_user_id:
        raise RuntimeError("global user provisioning returned no user id")
    return {
        **user,
        "global_user_id": global_user_id,
        "email": row.get("email") or user.get("email") or "",
        "username": row.get("username") or "",
        "display_name": row.get("display_name") or user.get("display_name") or "Feishu User",
        "role": row.get("role") or "viewer",
        "tags": row.get("tags") if isinstance(row.get("tags"), list) else [],
    }


def exchange_code(code, redirect_uri):
    body = {
        "grant_type": "authorization_code",
        "client_id": FEISHU_APP_ID,
        "client_secret": FEISHU_APP_SECRET,
        "code": code,
        "redirect_uri": redirect_uri,
    }
    last = None
    for url in TOKEN_URLS:
        status, payload = json_request(url, body)
        if status < 400 and extract_token(payload):
            return payload
        last = {"status": status, "payload": payload, "url": url}
    raise RuntimeError(json.dumps(last, ensure_ascii=False))


def fetch_userinfo(access_token):
    status, payload = json_request(
        USERINFO_URL,
        headers={"Authorization": f"Bearer {access_token}"},
    )
    if status >= 400:
        raise RuntimeError(json.dumps({"status": status, "payload": payload}, ensure_ascii=False))
    return payload


def sign(value):
    digest = hmac.new(COOKIE_SECRET.encode("utf-8"), value.encode("utf-8"), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def session_id_hash(session_id):
    return hashlib.sha256(session_id.encode("utf-8")).hexdigest()


def supabase_headers(prefer=None):
    headers = {
        "apikey": SUPABASE_SERVICE_ROLE_KEY,
        "Authorization": f"Bearer {SUPABASE_SERVICE_ROLE_KEY}",
    }
    if prefer:
        headers["Prefer"] = prefer
    return headers


def use_supabase_sessions():
    return SESSION_STORE == "supabase" and bool(SUPABASE_REST_URL and SUPABASE_SERVICE_ROLE_KEY)


def normalize_session_row(row):
    return {
        "created_at": float(row.get("created_at") or 0),
        "last_seen_at": float(row.get("last_seen_at") or 0),
        "expires_at": float(row.get("expires_at") or 0),
        "absolute_expires_at": float(row.get("absolute_expires_at") or 0),
        "user": row.get("user_payload") or {},
        "app_id": row.get("app_id") or "default",
    }


def get_session(session_id):
    if not session_id:
        return None
    if not use_supabase_sessions():
        return SESSIONS.get(session_id)

    status, payload = json_request(
        f"{SUPABASE_REST_URL}/jifeng_sso_sessions?session_id_hash=eq.{session_id_hash(session_id)}&select=*",
        headers=supabase_headers(),
    )
    if status >= 400:
        raise RuntimeError(f"session lookup failed with status {status}")
    if not payload:
        return None
    return normalize_session_row(payload[0])


def save_session(session_id, session):
    if not use_supabase_sessions():
        SESSIONS[session_id] = session
        return

    status, payload = json_request(
        f"{SUPABASE_REST_URL}/jifeng_sso_sessions",
        {
            "session_id_hash": session_id_hash(session_id),
            "user_payload": session["user"],
            "app_id": session.get("app_id") or "default",
            "created_at": session["created_at"],
            "last_seen_at": session["last_seen_at"],
            "expires_at": session["expires_at"],
            "absolute_expires_at": session["absolute_expires_at"],
        },
        headers=supabase_headers("resolution=merge-duplicates"),
    )
    if status >= 400:
        raise RuntimeError(f"session save failed with status {status}: {payload}")


def refresh_session(session_id, session):
    if not use_supabase_sessions():
        SESSIONS[session_id] = session
        return

    status, payload = json_request(
        f"{SUPABASE_REST_URL}/jifeng_sso_sessions?session_id_hash=eq.{session_id_hash(session_id)}",
        {
            "last_seen_at": session["last_seen_at"],
            "expires_at": session["expires_at"],
        },
        headers=supabase_headers(),
        method="PATCH",
    )
    if status >= 400:
        raise RuntimeError(f"session refresh failed with status {status}: {payload}")


def delete_session(session_id):
    if not session_id:
        return
    if not use_supabase_sessions():
        SESSIONS.pop(session_id, None)
        return

    status, payload = json_request(
        f"{SUPABASE_REST_URL}/jifeng_sso_sessions?session_id_hash=eq.{session_id_hash(session_id)}",
        headers=supabase_headers(),
        method="DELETE",
    )
    if status >= 400:
        raise RuntimeError(f"session delete failed with status {status}: {payload}")


def cleanup_supabase_sessions(now):
    status, payload = json_request(
        f"{SUPABASE_REST_URL}/jifeng_sso_sessions?or=(expires_at.lt.{now},absolute_expires_at.lt.{now})",
        headers=supabase_headers(),
        method="DELETE",
    )
    if status >= 400:
        raise RuntimeError(f"session cleanup failed with status {status}: {payload}")


def cookie_domain_for_origin(origin):
    parsed = urlparse(origin)
    hostname = (parsed.hostname or "").lower()
    if not DOMAIN_COOKIE_DOMAIN or hostname not in DOMAIN_GATEWAY_HOSTS:
        return ""
    if hostname != DOMAIN_COOKIE_DOMAIN and not hostname.endswith("." + DOMAIN_COOKIE_DOMAIN):
        return ""
    return DOMAIN_COOKIE_DOMAIN


def secure_cookie_for_origin(origin):
    return urlparse(origin).scheme == "https"


def make_cookie(name, value, max_age=SESSION_IDLE_TTL_SECONDS, origin="", path="/", domain_cookie=True):
    morsel = cookies.SimpleCookie()
    morsel[name] = value
    morsel[name]["path"] = path
    morsel[name]["httponly"] = True
    morsel[name]["samesite"] = "Lax"
    morsel[name]["max-age"] = str(max_age)
    if domain_cookie:
        domain = cookie_domain_for_origin(origin)
        if domain:
            morsel[name]["domain"] = domain
    if secure_cookie_for_origin(origin):
        morsel[name]["secure"] = True
    return morsel.output(header="").strip()


def expire_cookie(name, origin="", path="/", domain_cookie=True):
    return make_cookie(name, "", 0, origin=origin, path=path, domain_cookie=domain_cookie)


def session_cookie_headers(session_id, origin, max_age=SESSION_IDLE_TTL_SECONDS):
    return [
        ("Set-Cookie", make_cookie(SESSION_COOKIE, session_id, max_age, origin=origin)),
        ("Set-Cookie", make_cookie(SIGNATURE_COOKIE, sign(session_id), max_age, origin=origin)),
    ]


def parse_cookie(header):
    jar = cookies.SimpleCookie()
    if header:
        jar.load(header)
    return {key: morsel.value for key, morsel in jar.items()}


def cleanup_sessions():
    global LAST_SESSION_CLEANUP
    now = time.time()
    if use_supabase_sessions():
        if now - LAST_SESSION_CLEANUP >= SESSION_CLEANUP_INTERVAL_SECONDS:
            LAST_SESSION_CLEANUP = now
            try:
                cleanup_supabase_sessions(now)
            except Exception as error:
                print(f"session cleanup failed: {error}", flush=True)
    else:
        expired = [
            key
            for key, value in SESSIONS.items()
            if value.get("expires_at", 0) < now or value.get("absolute_expires_at", 0) < now
        ]
        for session_id in expired:
            SESSIONS.pop(session_id, None)
    for ticket in [key for key, value in TICKETS.items() if value.get("expires_at", 0) < now]:
        TICKETS.pop(ticket, None)


ALLOWED_RETURN_HOSTS = {
    host.strip().lower()
    for host in os.environ.get(
        "SSO_ALLOWED_RETURN_HOSTS",
        "localhost,127.0.0.1",
    ).split(",")
    if host.strip()
}


def host_matches_pattern(host, pattern):
    host = (host or "").lower()
    pattern = (pattern or "").lower()
    if pattern.startswith("*."):
        suffix = pattern[1:]
        return host.endswith(suffix) and host != pattern[2:]
    return host == pattern


def canonical_return_to(return_to):
    if not return_to:
        return ""
    parsed = urlparse(return_to)
    if parsed.scheme not in ("http", "https"):
        return ""
    if parsed.username or parsed.password:
        return ""
    if not any(host_matches_pattern(parsed.hostname, host) for host in ALLOWED_RETURN_HOSTS):
        return ""
    return return_to


def append_query_param(url, key, value):
    parsed = urlparse(url)
    query = parse_qs(parsed.query, keep_blank_values=True)
    query[key] = [value]
    encoded = urlencode(query, doseq=True)
    return parsed._replace(query=encoded).geturl()


def return_to_matches_prefix(return_to, prefix):
    if "*." not in prefix:
        return return_to.startswith(prefix)
    parsed_return = urlparse(return_to)
    parsed_prefix = urlparse(prefix)
    if parsed_return.scheme != parsed_prefix.scheme:
        return False
    if not host_matches_pattern(parsed_return.hostname, parsed_prefix.hostname):
        return False
    return (parsed_return.path or "/").startswith(parsed_prefix.path or "/")


def is_return_allowed(app_id, return_to):
    return_to = canonical_return_to(return_to)
    if not return_to:
        return False
    app = APPS.get(app_id) or APPS.get("default", {})
    prefixes = app.get("return_to") or []
    return any(return_to_matches_prefix(return_to, prefix) for prefix in prefixes)


def forwarded_value(headers, name):
    return str(headers.get(name, "") or "").split(",")[0].strip()


def gateway_origin_from_headers(headers):
    forwarded_host = forwarded_value(headers, "X-Forwarded-Host")
    forwarded_proto = forwarded_value(headers, "X-Forwarded-Proto")
    host = forwarded_host or forwarded_value(headers, "Host")
    proto = forwarded_proto or "http"
    candidate = canonical_origin(f"{proto}://{host}")
    return candidate if candidate in ALLOWED_PUBLIC_ORIGINS else ""


def state_cookie_name(state):
    digest = hashlib.sha256(state.encode("utf-8")).hexdigest()[:20]
    return f"{STATE_COOKIE}_{digest}"


def encode_state(app_id, return_to, redirect_uri, now=None):
    payload = json.dumps(
        {
            "nonce": secrets.token_urlsafe(16),
            "app_id": app_id,
            "return_to": return_to,
            "redirect_uri": redirect_uri,
            "issued_at": int(time.time() if now is None else now),
        },
        separators=(",", ":"),
    )
    return base64.urlsafe_b64encode(payload.encode("utf-8")).decode("ascii").rstrip("=")


def decode_state(state, now=None):
    padding = "=" * (-len(state) % 4)
    payload = json.loads(base64.urlsafe_b64decode(state + padding).decode("utf-8"))
    issued_at = int(payload.get("issued_at") or 0)
    current = int(time.time() if now is None else now)
    if not payload.get("nonce") or issued_at < current - STATE_TTL_SECONDS or issued_at > current + 60:
        raise ValueError("oauth_state_expired")
    return payload


def issue_ticket(user, app_id):
    ticket = secrets.token_urlsafe(32)
    TICKETS[ticket] = {
        "expires_at": time.time() + TICKET_TTL_SECONDS,
        "user": user,
        "app_id": app_id,
    }
    return ticket


def consume_ticket(ticket, expected_app_id=""):
    payload = TICKETS.get(ticket)
    if not payload or payload.get("expires_at", 0) < time.time():
        TICKETS.pop(ticket, None)
        return None, "invalid_or_expired"
    if expected_app_id and payload.get("app_id") != expected_app_id:
        return None, "app_mismatch"
    TICKETS.pop(ticket, None)
    return payload, ""


def audit_event(event, app_id="", entry="", outcome=""):
    print(
        json.dumps(
            {
                "event": event,
                "app_id": app_id,
                "entry": entry,
                "outcome": outcome,
            },
            ensure_ascii=False,
            separators=(",", ":"),
        ),
        flush=True,
    )


def render_login(origin, return_to="", app_id="default"):
    callback = html.escape(f"{origin}/callback")
    target = html.escape(return_to or "")
    login_href = "/login?" + urlencode({"app_id": app_id, "return_to": return_to or origin + "/"})
    return f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Jifeng SSO</title>
  <style>
    body {{ margin: 0; font: 15px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #edf1f6; color: #18202f; }}
    main {{ width: min(900px, calc(100vw - 32px)); margin: 48px auto; }}
    section {{ border: 1px solid #d9dee8; border-radius: 8px; background: #fff; padding: 24px; box-shadow: 0 14px 36px rgba(24,32,47,.08); }}
    h1 {{ margin: 0 0 8px; font-size: 34px; }}
    p {{ margin: 0 0 18px; color: #667085; }}
    dl {{ display: grid; gap: 10px; }}
    div.row {{ display: grid; grid-template-columns: 120px minmax(0,1fr); gap: 12px; }}
    dt {{ color: #667085; font-weight: 700; }}
    dd {{ margin: 0; overflow-wrap: anywhere; }}
    a {{ display: inline-flex; min-height: 40px; align-items: center; justify-content: center; border-radius: 7px; padding: 0 16px; background: #0f766e; color: #fff; text-decoration: none; }}
    pre {{ padding: 14px; background: #f7f9fc; overflow: auto; }}
  </style>
</head>
<body>
  <main>
    <section>
      <h1>Jifeng SSO</h1>
      <p>统一飞书登录网关。</p>
      <dl>
        <div class="row"><dt>App</dt><dd>{html.escape(app_id)}</dd></div>
        <div class="row"><dt>Return To</dt><dd>{target or "-"}</dd></div>
        <div class="row"><dt>Callback</dt><dd>{callback}</dd></div>
      </dl>
      <p style="margin-top:20px"><a href="{html.escape(login_href)}">飞书登录</a></p>
      <pre>飞书后台需要允许回调地址：
{callback}</pre>
    </section>
  </main>
</body>
</html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "JifengSSO/2.0"

    def log_message(self, fmt, *args):
        # BaseHTTPRequestHandler includes the full request target in its default
        # access log. OAuth callbacks and ticket redemption carry short-lived
        # credentials in the query string, so those request lines must never be
        # emitted. Security-relevant outcomes are recorded by audit_event().
        if fmt == '"%s" %s %s':
            return
        print("%s - %s" % (self.address_string(), fmt % args), flush=True)

    def write_json(self, status, payload, headers=None):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", self.headers.get("Origin", "*"))
        self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Content-Length", str(len(body)))
        for key, value in headers or []:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def write_html(self, status, body, headers=None):
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(payload)))
        for key, value in headers or []:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(payload)

    def redirect(self, location, headers=None):
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Cache-Control", "no-store")
        for key, value in headers or []:
            self.send_header(key, value)
        self.end_headers()

    def gateway_origin(self):
        return gateway_origin_from_headers(self.headers)

    def session(self, origin):
        cleanup_sessions()
        jar = parse_cookie(self.headers.get("Cookie"))
        session_id = jar.get(SESSION_COOKIE)
        signature = jar.get(SIGNATURE_COOKIE)
        if not session_id or not signature or not hmac.compare_digest(signature, sign(session_id)):
            return None, []

        try:
            session = get_session(session_id)
        except Exception as error:
            self.log_message("session lookup failed: %s", error)
            return None, []
        if not session:
            return None, []

        now = time.time()
        if session.get("expires_at", 0) < now or session.get("absolute_expires_at", 0) < now:
            try:
                delete_session(session_id)
            except Exception as error:
                self.log_message("session delete failed: %s", error)
            return None, [
                ("Set-Cookie", expire_cookie(SESSION_COOKIE, origin=origin)),
                ("Set-Cookie", expire_cookie(SIGNATURE_COOKIE, origin=origin)),
            ]

        headers = []
        if session["expires_at"] - now < SESSION_REFRESH_WINDOW_SECONDS:
            session["last_seen_at"] = now
            session["expires_at"] = min(now + SESSION_IDLE_TTL_SECONDS, session["absolute_expires_at"])
            max_age = max(0, int(session["expires_at"] - now))
            try:
                refresh_session(session_id, session)
                headers = session_cookie_headers(session_id, origin, max_age)
            except Exception as error:
                self.log_message("session refresh failed: %s", error)

        return session, headers

    def do_OPTIONS(self):
        self.write_json(204, {})

    def do_GET(self):
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        origin = self.gateway_origin()

        if parsed.path == "/health":
            self.write_json(200, {
                "ok": True,
                "service": "jifeng-sso",
                "version": "2.0",
                "user_directory_configured": bool(SUPABASE_REST_URL and SUPABASE_SERVICE_ROLE_KEY),
                "session_store": "supabase" if use_supabase_sessions() else "memory",
                "allowed_public_origins": sorted(ALLOWED_PUBLIC_ORIGINS),
                "domain_cookie": DOMAIN_COOKIE_DOMAIN,
            })
            return

        if not origin:
            self.write_json(400, {"error": "invalid_gateway_origin"})
            return

        if parsed.path == "/api/session":
            session, headers = self.session(origin)
            if not session:
                self.write_json(401, {"authenticated": False}, headers=headers)
                return
            self.write_json(
                200,
                {
                    "authenticated": True,
                    "user": session["user"],
                    "expires_at": session.get("expires_at"),
                    "absolute_expires_at": session.get("absolute_expires_at"),
                },
                headers=headers,
            )
            return

        if parsed.path == "/api/verify":
            session, headers = self.session(origin)
            if not session:
                self.write_json(401, {"authenticated": False}, headers=headers)
                return
            self.write_json(
                200,
                {
                    "authenticated": True,
                    "user": session["user"],
                    "expires_at": session.get("expires_at"),
                    "absolute_expires_at": session.get("absolute_expires_at"),
                },
                headers=headers,
            )
            return

        if parsed.path == "/api/ticket":
            cleanup_sessions()
            ticket = query.get("ticket", [""])[0]
            expected_app_id = query.get("app_id", [""])[0]
            payload, error = consume_ticket(ticket, expected_app_id)
            if not payload:
                status = 403 if error == "app_mismatch" else 401
                self.write_json(status, {"authenticated": False, "error": f"ticket_{error}"})
                return
            self.write_json(200, {"authenticated": True, "user": payload["user"], "app_id": payload.get("app_id")})
            return

        if parsed.path == "/logout":
            jar = parse_cookie(self.headers.get("Cookie"))
            try:
                delete_session(jar.get(SESSION_COOKIE))
            except Exception as error:
                self.log_message("logout session delete failed: %s", error)
            return_to = canonical_return_to(query.get("return_to", [""])[0]) or origin + "/"
            self.redirect(
                return_to,
                headers=[
                    ("Set-Cookie", expire_cookie(SESSION_COOKIE, origin=origin)),
                    ("Set-Cookie", expire_cookie(SIGNATURE_COOKIE, origin=origin)),
                ],
            )
            audit_event("logout", entry=origin, outcome="ok")
            return

        if parsed.path == "/login":
            app_id = query.get("app_id", ["default"])[0] or "default"
            return_to = canonical_return_to(query.get("return_to", [origin + "/"])[0])
            if not is_return_allowed(app_id, return_to):
                audit_event("login", app_id=app_id, entry=origin, outcome="return_to_not_allowed")
                self.write_json(400, {"error": "return_to_not_allowed", "app_id": app_id, "return_to": return_to})
                return

            session, headers = self.session(origin)
            if session:
                ticket = issue_ticket(session["user"], app_id)
                audit_event("login", app_id=app_id, entry=origin, outcome="session_reused")
                self.redirect(append_query_param(return_to, "jf_sso_ticket", ticket), headers=headers)
                return

            redirect_uri = f"{origin}/callback"
            state = encode_state(app_id, return_to, redirect_uri)
            auth_url = AUTH_URL + "?" + urlencode(
                {
                    "client_id": FEISHU_APP_ID,
                    "redirect_uri": redirect_uri,
                    "response_type": "code",
                    "scope": SCOPES,
                    "state": state,
                }
            )
            state_name = state_cookie_name(state)
            audit_event("login", app_id=app_id, entry=origin, outcome="oauth_started")
            self.redirect(
                auth_url,
                headers=[
                    (
                        "Set-Cookie",
                        make_cookie(
                            state_name,
                            sign(state),
                            STATE_TTL_SECONDS,
                            origin=origin,
                            path="/callback",
                            domain_cookie=False,
                        ),
                    )
                ],
            )
            return

        if parsed.path == "/callback":
            code = query.get("code", [""])[0]
            state = query.get("state", [""])[0]
            state_name = state_cookie_name(state) if state else STATE_COOKIE
            jar = parse_cookie(self.headers.get("Cookie"))
            if not code or not state or not hmac.compare_digest(jar.get(state_name, ""), sign(state)):
                audit_event("callback", entry=origin, outcome="invalid_oauth_callback")
                self.write_json(400, {"error": "invalid_oauth_callback"})
                return
            try:
                state_data = decode_state(state)
                return_to = state_data["return_to"]
                app_id = state_data.get("app_id", "default")
                redirect_uri = state_data["redirect_uri"]
                if redirect_uri != f"{origin}/callback":
                    raise ValueError("callback_origin_mismatch")
                if canonical_origin(redirect_uri.rsplit("/callback", 1)[0]) not in ALLOWED_PUBLIC_ORIGINS:
                    raise ValueError("redirect_uri_not_allowed")
                if not is_return_allowed(app_id, return_to):
                    raise ValueError("return_to_not_allowed")
                token_payload = exchange_code(code, redirect_uri)
                userinfo = fetch_userinfo(extract_token(token_payload))
                user = provision_global_user(normalize_user(userinfo))
            except Exception as error:
                audit_event("callback", entry=origin, outcome="oauth_exchange_failed")
                self.write_json(500, {"error": "oauth_exchange_failed", "detail": str(error)})
                return

            session_id = secrets.token_urlsafe(32)
            now = time.time()
            session = {
                "created_at": now,
                "last_seen_at": now,
                "expires_at": now + SESSION_IDLE_TTL_SECONDS,
                "absolute_expires_at": now + SESSION_ABSOLUTE_TTL_SECONDS,
                "user": user,
                "app_id": app_id,
            }
            try:
                save_session(session_id, session)
            except Exception as error:
                self.write_json(500, {"error": "session_save_failed", "detail": str(error)})
                return
            ticket = issue_ticket(user, app_id)
            redirect_to = append_query_param(return_to, "jf_sso_ticket", ticket)
            audit_event("callback", app_id=app_id, entry=origin, outcome="ok")
            self.redirect(
                redirect_to,
                headers=[
                    *session_cookie_headers(session_id, origin),
                    (
                        "Set-Cookie",
                        expire_cookie(
                            state_name,
                            origin=origin,
                            path="/callback",
                            domain_cookie=False,
                        ),
                    ),
                ],
            )
            return

        app_id = query.get("app_id", ["default"])[0] or "default"
        return_to = canonical_return_to(query.get("return_to", [""])[0])
        self.write_html(200, render_login(origin, return_to, app_id))


if __name__ == "__main__":
    if not FEISHU_APP_ID or not FEISHU_APP_SECRET:
        raise SystemExit("FEISHU_APP_ID and FEISHU_APP_SECRET are required in environment or .env.local")
    print(f"Serving Jifeng SSO on {HOST}:{PORT} ({','.join(sorted(ALLOWED_PUBLIC_ORIGINS))})", flush=True)
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
