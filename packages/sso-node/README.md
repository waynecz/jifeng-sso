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
  ssoBaseUrl: "https://sso.example.com",
  appId: "my-app",
  publicBaseUrl: "https://app.example.com",
}));

app.get("/", (req, res) => {
  res.json({ user: req.user });
});
```

For local development, set `publicBaseUrl` to your local app URL and add that URL prefix to the SSO gateway allowlist.

## Manual Usage

```js
import { verifyRequest } from "@jifeng/sso/node";

const user = await verifyRequest(req, {
  ssoBaseUrl: "https://sso.example.com",
  appId: "my-app",
});
```
