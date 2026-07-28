import assert from "node:assert/strict";
import test from "node:test";

import {
  browserBaseUrlForRequest,
  exchangeTicket,
  loginUrlForRequest,
  requestPublicOrigin,
  verifyRequest,
} from "../packages/sso-node/src/index.js";
import { createSSOClient } from "../packages/sso-browser/src/index.js";


const baseOptions = {
  ssoBaseUrl: "http://legacy-sso.test",
  internalBaseUrl: "http://192.0.2.10:8800",
  domainBaseUrl: "http://sso.example.test",
  ipBaseUrl: "http://192.0.2.10:8800",
  domainSuffix: ".example.test",
  appId: "test-app",
  allowedPublicOrigins: [
    "http://dm.example.test",
    "http://192.0.2.11:5178",
  ],
};


test("Node SDK selects the domain or IP browser gateway from the request origin", () => {
  const domainRequest = {
    headers: {
      host: "127.0.0.1:3000",
      "x-forwarded-host": "dm.example.test",
      "x-forwarded-proto": "http",
    },
    url: "/inbox",
  };
  assert.equal(requestPublicOrigin(domainRequest, baseOptions), "http://dm.example.test");
  assert.equal(browserBaseUrlForRequest(domainRequest, baseOptions), "http://sso.example.test");
  assert.equal(
    new URL(loginUrlForRequest(domainRequest, baseOptions)).searchParams.get("return_to"),
    "http://dm.example.test/inbox",
  );

  const ipRequest = {
    headers: { host: "192.0.2.11:5178" },
    url: "/samples",
  };
  assert.equal(browserBaseUrlForRequest(ipRequest, baseOptions), "http://192.0.2.10:8800");
});


test("Node SDK rejects an unlisted forwarded origin", () => {
  const request = {
    headers: {
      host: "127.0.0.1:3000",
      "x-forwarded-host": "evil.example.test",
      "x-forwarded-proto": "http",
    },
  };
  assert.throws(() => requestPublicOrigin(request, {
    ...baseOptions,
    publicBaseUrl: "",
  }), /not allowed/);
});


test("verifyRequest uses the internal back-channel URL and forwards cookies", async () => {
  const calls = [];
  const user = { id: "user-1" };
  const result = await verifyRequest(
    { headers: { cookie: "jifeng_sso_session=session" } },
    {
      ...baseOptions,
      async fetch(url, init) {
        calls.push({ url: String(url), init });
        return new Response(JSON.stringify({ authenticated: true, user }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
    },
  );
  assert.deepEqual(result, user);
  assert.equal(calls[0].url, "http://192.0.2.10:8800/api/verify");
  assert.equal(calls[0].init.headers.Cookie, "jifeng_sso_session=session");
});


test("exchangeTicket binds the exchange to the expected app", async () => {
  let requestedUrl = "";
  const user = await exchangeTicket("ticket-1", {
    ...baseOptions,
    async fetch(url) {
      requestedUrl = String(url);
      return new Response(JSON.stringify({
        authenticated: true,
        app_id: "test-app",
        user: { id: "user-1" },
      }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    },
  });
  assert.equal(user.id, "user-1");
  assert.equal(new URL(requestedUrl).searchParams.get("app_id"), "test-app");

  await assert.rejects(
    exchangeTicket("ticket-2", {
      ...baseOptions,
      async fetch() {
        return new Response(JSON.stringify({
          authenticated: true,
          app_id: "other-app",
          user: { id: "user-1" },
        }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
    }),
    /did not match/,
  );
});


test("Browser SDK selects the gateway from the visible hostname", () => {
  const domainClient = createSSOClient({
    ssoBaseUrl: "http://legacy.test",
    domainBaseUrl: "http://sso.example.test",
    ipBaseUrl: "http://192.0.2.10:8800",
    domainSuffix: ".example.test",
    appId: "test-app",
    location: { hostname: "dm.example.test", href: "http://dm.example.test/", assign() {} },
    async fetch() {
      return new Response("", { status: 401 });
    },
  });
  assert.equal(domainClient.currentBaseUrl(), "http://sso.example.test");

  const ipClient = createSSOClient({
    ssoBaseUrl: "http://legacy.test",
    domainBaseUrl: "http://sso.example.test",
    ipBaseUrl: "http://192.0.2.10:8800",
    domainSuffix: ".example.test",
    appId: "test-app",
    location: { hostname: "192.0.2.11", href: "http://192.0.2.11:5178/", assign() {} },
    async fetch() {
      return new Response("", { status: 401 });
    },
  });
  assert.equal(ipClient.currentBaseUrl(), "http://192.0.2.10:8800");
});
