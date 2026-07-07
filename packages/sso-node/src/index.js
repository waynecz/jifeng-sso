export function createSSOMiddleware(options = {}) {
  const config = normalizeOptions(options);

  return async function ssoMiddleware(req, res, next) {
    try {
      const user = await verifyRequest(req, config);
      if (user) {
        req.user = user;
        return next();
      }

      const returnTo = absoluteRequestUrl(req, config.publicBaseUrl);
      redirectToLogin(res, config, returnTo);
    } catch (error) {
      next(error);
    }
  };
}

export async function requireUser(req, res, options = {}) {
  const config = normalizeOptions(options);
  const user = await verifyRequest(req, config);
  if (user) return user;
  redirectToLogin(res, config, absoluteRequestUrl(req, config.publicBaseUrl));
  return null;
}

export async function verifyRequest(req, options = {}) {
  const config = normalizeOptions(options);
  const response = await config.fetch(`${config.ssoBaseUrl}/api/verify`, {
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

export function redirectToLogin(res, options = {}, returnTo = "") {
  const config = normalizeOptions(options);
  const url = new URL(`${config.ssoBaseUrl}/login`);
  url.searchParams.set("app_id", config.appId);
  url.searchParams.set("return_to", returnTo || config.defaultReturnTo);
  res.redirect(url.toString());
}

export function hasRole(user, role) {
  return Boolean(user && user.role === role);
}

export function hasTag(user, tag) {
  return Boolean(user && Array.isArray(user.tags) && user.tags.includes(tag));
}

function normalizeOptions(options = {}) {
  const fetchImpl = options.fetch || globalThis.fetch;
  if (!fetchImpl) {
    throw new Error("fetch is required. Use Node 18+ or pass options.fetch.");
  }

  return {
    ssoBaseUrl: stripTrailingSlash(requiredOption(options.ssoBaseUrl, "ssoBaseUrl")),
    appId: requiredOption(options.appId, "appId"),
    publicBaseUrl: stripTrailingSlash(options.publicBaseUrl || ""),
    defaultReturnTo: options.defaultReturnTo || "",
    fetch: fetchImpl,
  };
}

function absoluteRequestUrl(req, publicBaseUrl) {
  if (publicBaseUrl) {
    return publicBaseUrl + (req.originalUrl || req.url || "/");
  }

  const proto = req.headers["x-forwarded-proto"] || "http";
  const host = req.headers["x-forwarded-host"] || req.headers.host;
  return `${proto}://${host}${req.originalUrl || req.url || "/"}`;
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
