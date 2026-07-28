export function createSSOMiddleware(options = {}) {
  const config = normalizeOptions(options);

  return async function ssoMiddleware(req, res, next) {
    try {
      const user = await verifyRequest(req, config);
      if (user) {
        req.user = user;
        return next();
      }

      const returnTo = absoluteRequestUrl(req, config);
      redirectToLogin(res, config, returnTo, req);
    } catch (error) {
      next(error);
    }
  };
}

export async function requireUser(req, res, options = {}) {
  const config = normalizeOptions(options);
  const user = await verifyRequest(req, config);
  if (user) return user;
  redirectToLogin(res, config, absoluteRequestUrl(req, config), req);
  return null;
}

export async function verifyRequest(req, options = {}) {
  const config = normalizeOptions(options);
  const response = await config.fetch(`${config.internalBaseUrl}/api/verify`, {
    headers: {
      Accept: "application/json",
      Cookie: req.headers.cookie || "",
    },
  });

  if (response.status === 401) {
    return null;
  }
  if (!response.ok) {
    throw new Error(`SSO verify failed: ${response.status}`);
  }

  const payload = await response.json();
  return payload.authenticated ? payload.user : null;
}

export async function exchangeTicket(ticket, options = {}) {
  const config = normalizeOptions(options);
  const value = String(ticket || "");
  if (!value) throw new Error("ticket is required");

  const url = new URL(`${config.internalBaseUrl}/api/ticket`);
  url.searchParams.set("ticket", value);
  url.searchParams.set("app_id", config.appId);
  const response = await config.fetch(url, {
    headers: { Accept: "application/json" },
  });
  if (!response.ok) {
    throw new Error(`SSO ticket exchange failed: ${response.status}`);
  }
  const payload = await response.json();
  if (!payload.authenticated || !payload.user || payload.app_id !== config.appId) {
    throw new Error("SSO ticket did not match the application");
  }
  return payload.user;
}

export function loginUrlForRequest(req, options = {}, returnTo = "") {
  const config = normalizeOptions(options);
  const browserBaseUrl = browserBaseUrlForRequest(req, config);
  const url = new URL(`${browserBaseUrl}/login`);
  url.searchParams.set("app_id", config.appId);
  url.searchParams.set("return_to", returnTo || absoluteRequestUrl(req, config));
  return url.toString();
}

export function logoutUrlForRequest(req, options = {}, returnTo = "") {
  const config = normalizeOptions(options);
  const browserBaseUrl = browserBaseUrlForRequest(req, config);
  const url = new URL(`${browserBaseUrl}/logout`);
  if (returnTo) url.searchParams.set("return_to", returnTo);
  return url.toString();
}

export function redirectToLogin(res, options = {}, returnTo = "", req = null) {
  const config = normalizeOptions(options);
  const browserBaseUrl = req
    ? browserBaseUrlForRequest(req, config)
    : config.browserBaseUrl;
  const url = new URL(`${browserBaseUrl}/login`);
  url.searchParams.set("app_id", config.appId);
  url.searchParams.set("return_to", returnTo || config.defaultReturnTo);
  res.redirect(url.toString());
}

export function requestPublicOrigin(req, options = {}) {
  const config = normalizeOptions(options);
  const forwardedProto = firstHeader(req.headers["x-forwarded-proto"]);
  const forwardedHost = firstHeader(req.headers["x-forwarded-host"]);
  const proto = forwardedProto || (req.socket?.encrypted ? "https" : "http");
  const host = forwardedHost || firstHeader(req.headers.host);
  const candidate = canonicalOrigin(`${proto}://${host}`);
  if (candidate && (!config.allowedPublicOrigins.length || config.allowedPublicOrigins.includes(candidate))) {
    return candidate;
  }
  if (config.publicBaseUrl) return canonicalOrigin(config.publicBaseUrl);
  throw new Error("request origin is not allowed");
}

export function browserBaseUrlForRequest(req, options = {}) {
  const config = normalizeOptions(options);
  const origin = requestPublicOrigin(req, config);
  const hostname = new URL(origin).hostname.toLowerCase();
  return hostname.endsWith(config.domainSuffix)
    ? config.domainBaseUrl
    : config.ipBaseUrl;
}

export function hasRole(user, role) {
  return Boolean(user && user.role === role);
}

export function hasTag(user, tag) {
  return Boolean(user && Array.isArray(user.tags) && user.tags.includes(tag));
}

function normalizeOptions(options = {}) {
  if (options.__normalizedSsoOptions) return options;
  const fetchImpl = options.fetch || globalThis.fetch;
  if (!fetchImpl) {
    throw new Error("fetch is required. Use Node 18+ or pass options.fetch.");
  }

  const legacyBaseUrl = stripTrailingSlash(requiredOption(
    options.ssoBaseUrl || options.internalBaseUrl,
    "ssoBaseUrl or internalBaseUrl",
  ));
  const internalBaseUrl = stripTrailingSlash(options.internalBaseUrl || legacyBaseUrl);
  const browserBaseUrl = stripTrailingSlash(options.browserBaseUrl || legacyBaseUrl);
  const publicBaseUrl = stripTrailingSlash(options.publicBaseUrl || "");
  const allowedPublicOrigins = normalizeOrigins(
    options.allowedPublicOrigins || (publicBaseUrl ? [publicBaseUrl] : []),
  );

  return {
    __normalizedSsoOptions: true,
    ssoBaseUrl: legacyBaseUrl,
    internalBaseUrl,
    browserBaseUrl,
    domainBaseUrl: stripTrailingSlash(options.domainBaseUrl || browserBaseUrl),
    ipBaseUrl: stripTrailingSlash(options.ipBaseUrl || browserBaseUrl),
    domainSuffix: normalizeDomainSuffix(options.domainSuffix || ".jifeng.com"),
    appId: requiredOption(options.appId, "appId"),
    publicBaseUrl,
    allowedPublicOrigins,
    defaultReturnTo: options.defaultReturnTo || "",
    fetch: fetchImpl,
  };
}

function absoluteRequestUrl(req, config) {
  return requestPublicOrigin(req, config) + (req.originalUrl || req.url || "/");
}

function normalizeOrigins(value) {
  const values = Array.isArray(value)
    ? value
    : String(value || "").split(",");
  return [...new Set(values.map(canonicalOrigin).filter(Boolean))];
}

function canonicalOrigin(value) {
  try {
    return new URL(String(value || "")).origin;
  } catch {
    return "";
  }
}

function normalizeDomainSuffix(value) {
  const result = String(value || "").trim().toLowerCase();
  return result.startsWith(".") ? result : `.${result}`;
}

function firstHeader(value) {
  return String(value || "").split(",")[0].trim();
}

function stripTrailingSlash(value) {
  return String(value || "").replace(/\/+$/, "");
}

function requiredOption(value, name) {
  if (!value) {
    throw new Error(`${name} is required`);
  }
  return value;
}
