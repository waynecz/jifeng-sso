# Jifeng SSO

Browser and Node SDKs plus the generic gateway source for applications that use
the shared Jifeng SSO service.

The repository contains no production allowlist, app secrets, Feishu
credentials, internal addresses, or runtime session data. Those remain in the
deployment environment.

## Install

```bash
npm install git+ssh://git@github.com/waynecz/jifeng-sso.git#v0.2.0
```

## Browser Usage

```js
import { createSSOClient } from "@jifeng/sso/browser";

const sso = createSSOClient({
  ssoBaseUrl: "https://sso.example.internal",
  domainBaseUrl: "https://sso.example.internal",
  ipBaseUrl: "http://10.0.0.10:8800",
  domainSuffix: ".example.internal",
  appId: "my-app",
});

const user = await sso.requireLogin();
console.log(user.display_name);
```

Use `sso.getSession()` when a page should check login state without redirecting
automatically.

## Node Usage

```js
import express from "express";
import { createSSOMiddleware } from "@jifeng/sso/node";

const app = express();

app.use(createSSOMiddleware({
  ssoBaseUrl: "https://sso.example.internal",
  internalBaseUrl: "http://sso-backend.example.internal:8800",
  domainBaseUrl: "https://sso.example.internal",
  ipBaseUrl: "http://10.0.0.10:8800",
  domainSuffix: ".example.internal",
  appId: "my-app",
  publicBaseUrl: "https://app.example.internal",
  allowedPublicOrigins: [
    "https://app.example.internal",
    "http://10.0.0.11:8080",
  ],
}));

app.get("/", (req, res) => {
  res.json({ user: req.user });
});
```

The Node SDK exports `exchangeTicket`, `loginUrlForRequest`,
`logoutUrlForRequest`, `requestPublicOrigin`, and
`browserBaseUrlForRequest` for applications that manage their own local
sessions.

## Options

- `ssoBaseUrl`: Legacy all-in-one gateway URL; retained for v0.1 compatibility.
- `internalBaseUrl`: Server-to-server URL used by `/api/verify` and ticket exchange.
- `domainBaseUrl`: Browser login URL for requests on the configured domain suffix.
- `ipBaseUrl`: Browser login URL for IP, localhost, and other non-domain requests.
- `domainSuffix`: Shared application suffix, such as `.example.internal`.
- `appId`: App ID registered in the gateway allowlist.
- `publicBaseUrl`: Safe fallback application origin.
- `allowedPublicOrigins`: Exact browser-visible origins accepted when deriving `return_to`.

## Gateway

`gateway/server.py` supports two simultaneous browser entry classes:

- a named gateway host can issue a parent-domain session cookie;
- an IP gateway entry issues a Host-only session cookie.

Both entries use the same server-side session store. OAuth state cookies remain
Host-only and are unique per authorization flow. Copy `gateway/.env.example`
and `gateway/apps.example.json` into deployment-specific runtime files, then
configure exact gateway origins and application return URL prefixes.

Run the complete checks with:

```bash
npm test
npm run check
```

## Security Notes

- Do not commit Feishu app secrets, cookie secrets, gateway `.env.local` files,
  or deployment-specific `apps.json` allowlists.
- Keep the gateway responsible for validating return URLs.
- Prefer installing a pinned tag in production applications.
