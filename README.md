# Jifeng SSO SDK

Small browser and Node SDKs for applications that use a shared Jifeng SSO gateway.

This repository intentionally contains SDK code only. Gateway deployment config, app secrets, Feishu credentials, internal IPs, and NAS paths should live outside this public repository.

## Install

```bash
npm install git+ssh://git@github.com/waynecz/jifeng-sso.git
```

You can pin a release tag or branch:

```bash
npm install git+ssh://git@github.com/waynecz/jifeng-sso.git#v0.1.0
```

## Browser Usage

```js
import { createSSOClient } from "@jifeng/sso/browser";

const sso = createSSOClient({
  ssoBaseUrl: "https://sso.example.com",
  appId: "my-app",
});

const user = await sso.requireLogin();
console.log(user.display_name);
```

Use `sso.getSession()` when a page should check login state without redirecting automatically.

## Node Usage

```js
import express from "express";
import { createSSOMiddleware } from "@jifeng/sso/node";

const app = express();

app.use(createSSOMiddleware({
  ssoBaseUrl: "https://sso.example.com",
  appId: "my-app",
  publicBaseUrl: "https://app.example.com",
}));

app.get("/", (req, res) => {
  res.json({ user: req.user });
});
```

For local development, set `publicBaseUrl` to your local app URL and add that local URL prefix to the SSO gateway allowlist.

## Required Options

- `ssoBaseUrl`: Public URL of the SSO gateway.
- `appId`: App ID registered in the SSO gateway allowlist.
- `publicBaseUrl`: Node middleware option used to build the post-login return URL when the app sits behind a proxy.

## Security Notes

- Do not commit Feishu app secrets, cookie secrets, gateway `.env` files, or deployment-specific allowlists to this repository.
- Keep the SSO gateway responsible for validating return URLs.
- Prefer installing a pinned tag in production apps.
