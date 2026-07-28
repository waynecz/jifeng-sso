export function createSSOClient(options = {}) {
  const legacyBaseUrl = stripTrailingSlash(requiredOption(
    options.ssoBaseUrl || options.domainBaseUrl || options.ipBaseUrl,
    "ssoBaseUrl, domainBaseUrl, or ipBaseUrl",
  ));
  const config = {
    appId: requiredOption(options.appId, "appId"),
    domainBaseUrl: stripTrailingSlash(options.domainBaseUrl || legacyBaseUrl),
    ipBaseUrl: stripTrailingSlash(options.ipBaseUrl || legacyBaseUrl),
    domainSuffix: normalizeDomainSuffix(options.domainSuffix || ".jifeng.com"),
    returnTo: options.returnTo || globalThis.location?.href,
    fetch: options.fetch || globalThis.fetch?.bind(globalThis),
    location: options.location || globalThis.location,
  };

  if (!config.fetch) {
    throw new Error("fetch is required");
  }

  function currentBaseUrl() {
    const hostname = String(config.location?.hostname || "").toLowerCase();
    return hostname.endsWith(config.domainSuffix)
      ? config.domainBaseUrl
      : config.ipBaseUrl;
  }

  async function getSession() {
    const response = await config.fetch(`${currentBaseUrl()}/api/session`, {
      credentials: "include",
      headers: {
        Accept: "application/json",
      },
    });

    if (response.status === 401) {
      return null;
    }
    if (!response.ok) {
      throw new Error(`SSO session request failed: ${response.status}`);
    }

    const payload = await response.json();
    return payload.authenticated ? payload.user : null;
  }

  function login(returnTo = config.returnTo) {
    const url = new URL(`${currentBaseUrl()}/login`);
    url.searchParams.set("app_id", config.appId);
    url.searchParams.set("return_to", returnTo || config.location?.href || "");
    config.location.assign(url.toString());
  }

  async function requireLogin(returnTo = config.returnTo) {
    const user = await getSession();
    if (user) return user;
    login(returnTo);
    return new Promise(() => {});
  }

  function logout(returnTo = config.returnTo) {
    const url = new URL(`${currentBaseUrl()}/logout`);
    if (returnTo) url.searchParams.set("return_to", returnTo);
    config.location.assign(url.toString());
  }

  function hasRole(user, role) {
    return Boolean(user && user.role === role);
  }

  function hasTag(user, tag) {
    return Boolean(user && Array.isArray(user.tags) && user.tags.includes(tag));
  }

  return {
    getSession,
    requireLogin,
    login,
    logout,
    currentBaseUrl,
    hasRole,
    hasTag,
  };
}

function normalizeDomainSuffix(value) {
  const result = String(value || "").trim().toLowerCase();
  return result.startsWith(".") ? result : `.${result}`;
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
