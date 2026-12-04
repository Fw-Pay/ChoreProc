// Cognito login using the authorization code flow with PKCE.
// The page never sees the user's password or MFA code: Cognito's login page handles both,
// then sends the browser back here with a one-time code that is swapped for tokens.

const auth = (() => {
  const cfg = window.CHOREPROC_CONFIG;
  const KEY = "choreproc_tokens";

  const b64url = (bytes) =>
    btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

  function randomString() {
    return b64url(crypto.getRandomValues(new Uint8Array(32)));
  }

  async function login() {
    const verifier = randomString();
    const state = randomString();
    sessionStorage.setItem("pkce_verifier", verifier);
    sessionStorage.setItem("oauth_state", state);
    const challenge = b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
    const params = new URLSearchParams({
      response_type: "code", client_id: cfg.clientId, redirect_uri: cfg.redirectUri,
      scope: "openid email profile", state, code_challenge: challenge, code_challenge_method: "S256",
    });
    location.assign(`${cfg.cognitoDomain}/oauth2/authorize?${params}`);
  }

  // Called on page load: if Cognito just sent us back with ?code=..., trade it for tokens.
  async function handleRedirect() {
    const url = new URL(location.href);
    const code = url.searchParams.get("code");
    if (!code) return;
    history.replaceState({}, "", cfg.redirectUri);          // remove the code from the address bar
    if (url.searchParams.get("state") !== sessionStorage.getItem("oauth_state")) {
      throw new Error("Login failed: state did not match");  // protects against forged login redirects
    }
    const res = await fetch(`${cfg.cognitoDomain}/oauth2/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code", client_id: cfg.clientId, code,
        redirect_uri: cfg.redirectUri, code_verifier: sessionStorage.getItem("pkce_verifier"),
      }),
    });
    sessionStorage.removeItem("pkce_verifier");
    sessionStorage.removeItem("oauth_state");
    if (!res.ok) throw new Error("Login failed. Please try again.");
    const tokens = await res.json();
    // sessionStorage is cleared when the tab closes. Tokens are short-lived (1 hour by default).
    sessionStorage.setItem(KEY, JSON.stringify({ idToken: tokens.id_token, expiresAt: Date.now() + tokens.expires_in * 1000 }));
  }

  function idToken() {
    const saved = JSON.parse(sessionStorage.getItem(KEY) || "null");
    if (!saved || Date.now() > saved.expiresAt - 60000) return null;
    return saved.idToken;
  }

  // Reads the name and ID out of the token for display only.
  // The API does its own check of the token's signature, so this is not a security decision.
  function user() {
    const token = idToken();
    if (!token) return null;
    const payload = JSON.parse(atob(token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")));
    return { id: payload.sub, name: payload.name || payload.email };
  }

  function logout() {
    sessionStorage.removeItem(KEY);
    const params = new URLSearchParams({ client_id: cfg.clientId, logout_uri: cfg.redirectUri });
    location.assign(`${cfg.cognitoDomain}/logout?${params}`);
  }

  return { login, logout, handleRedirect, idToken, user };
})();
