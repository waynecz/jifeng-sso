# Gateway deployment

The tracked gateway is environment-neutral. A deployment supplies:

- `.env.local`, copied from `.env.example` and populated outside Git;
- `apps.json`, copied from `apps.example.json` and restricted to exact
  application return URL prefixes;
- a persistent session store when sessions must survive restarts.

For dual browser entry points, configure both exact gateway origins in
`SSO_ALLOWED_PUBLIC_ORIGINS`. Set `SSO_DOMAIN_GATEWAY_HOSTS` to the named
gateway host and `SSO_DOMAIN_COOKIE_DOMAIN` to its parent domain. Requests
through any other allowed origin receive Host-only session cookies.

The Feishu application must allow `/callback` on every configured gateway
origin. OAuth state records the selected callback URL, and the same URL is used
during code exchange.

Run:

```bash
python3 -m unittest discover -s gateway -p 'test_*.py'
```

before deployment. Preserve `.env.local` and `apps.json` when installing a new
gateway release.
