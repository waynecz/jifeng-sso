# @jifeng/sso-node

Node SDK and Express-style middleware for Jifeng internal SSO.

## Install

Install the root GitHub package:

```bash
npm install git+ssh://git@github.com/waynecz/jifeng-sso.git
```

## Express Usage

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
  allowedPublicOrigins: ["https://app.example.internal"],
}));

app.get("/", (req, res) => {
  res.json({ user: req.user });
});
```

For local development, add the exact local origin to `allowedPublicOrigins` and
the gateway application's return URL allowlist.

## Manual Usage

```js
import { verifyRequest } from "@jifeng/sso/node";

const user = await verifyRequest(req, {
  ssoBaseUrl: "https://sso.example.internal",
  internalBaseUrl: "http://sso-backend.example.internal:8800",
  appId: "my-app",
});
```

Use `exchangeTicket(ticket, options)` for cross-host handoff. It sends the
expected `app_id` and rejects a ticket issued for a different application.
