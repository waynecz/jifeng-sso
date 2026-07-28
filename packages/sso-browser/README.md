# @jifeng/sso-browser

Browser SDK for Jifeng internal SSO.

## Install

Install the root GitHub package:

```bash
npm install git+ssh://git@github.com/waynecz/jifeng-sso.git
```

## Usage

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

Use `sso.getSession()` if the page should not redirect automatically.
