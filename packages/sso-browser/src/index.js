export function createSSOClient(options = {}) {
  const config = {
    ssoBaseUrl: stripTrailingSlash(requiredOption(options.ssoBaseUrl, "ssoBaseUrl")),
    appId: requiredOption(options.appId, "appId"),
    returnTo: options.returnTo || globalThis.location?.href,
    fetch: options.fetch || globalThis.fetch?.bind(globalThis),
  };

  if (!config.fetch) {
    throw new Error("fetch is required");
  }

  async function getSession() {
    const response = await config.fetch(`${config.ssoBaseUrl}/api/session`, {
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
    const url = new URL(`${config.ssoBaseUrl}/login`);
    url.searchParams.set("app_id", config.appId);
    url.searchParams.set("return_to", returnTo || globalThis.location?.href || "");
    globalThis.location.assign(url.toString());
  }

  async function requireLogin(returnTo = config.returnTo) {
    const user = await getSession();
    if (user) return user;
    login(returnTo);
    return new Promise(() => {});
  }

  function logout(returnTo = config.returnTo) {
    const url = new URL(`${config.ssoBaseUrl}/logout`);
    if (returnTo) url.searchParams.set("return_to", returnTo);
    globalThis.location.assign(url.toString());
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
    hasRole,
    hasTag,
  };
}

function stripTrailingSlash(value) {
  return String(value).replace(/\/+$/, "");
}

function requiredOption(value, name) {
  if (!value) {
    throw new Error(`${name} is required`);
  }
  return value;
}
