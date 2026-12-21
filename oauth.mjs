// Remote (Streamable HTTP) MCP servers: URL rules and an OAuth client whose state lives in the vault.
// Vault ids: oauth/<server>/tokens (access + refresh token), oauth/<server>/client (dynamically registered
// client). Sign-in runs from the dashboard (authorization code + PKCE, redirect to its /oauth/callback);
// the proxy's bridge (remote.mjs) only uses and refreshes the stored tokens.
import crypto from 'node:crypto';
import { deleteSecret, readSecrets, resolveEnv, setSecret } from './vault.mjs';

/** Upstream URLs must be https; plain http only to this machine. */
export function checkRemoteUrl(u) {
  let url;
  try { url = new URL(u); } catch { throw new Error(`"${u}" is not a URL`); }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) throw new Error('remote MCP servers must use https:// (http:// only for localhost)');
  if (url.username || url.password) throw new Error('put credentials in headers or OAuth, not in the URL');
  return url;
}

export const oauthIds = (name) => ({ tokens: `oauth/${name}/tokens`, client: `oauth/${name}/client` });
export const callbackUrl = (port) => `http://127.0.0.1:${port}/oauth/callback`;

/**
 * OAuthClientProvider (MCP TypeScript SDK) for server `name` (its config `s`, with `s.oauth` =
 * { clientId?, clientSecret?, scope? }; clientSecret may be a vault reference).
 * `onRedirect(url)` receives the authorization URL during sign-in; without it the bridge reports that
 * the user must sign in on the dashboard.
 */
export class VaultOAuthProvider {
  constructor(name, s, { port, onRedirect } = {}) {
    this.name = name;
    this.s = s;
    this.ids = oauthIds(name);
    this.port = port;
    this.onRedirect = onRedirect;
    this.stateValue = crypto.randomBytes(24).toString('base64url');
    this.verifier = null;
  }
  get redirectUrl() { return callbackUrl(this.port); }
  get clientMetadata() {
    const o = this.s.oauth || {};
    return {
      client_name: 'PeterGuard',
      redirect_uris: [this.redirectUrl],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: o.clientSecret ? 'client_secret_post' : 'none',
      ...(o.scope ? { scope: o.scope } : {}),
    };
  }
  state() { return this.stateValue; }
  #get(id) { const v = readSecrets([id])[id]; return v ? JSON.parse(v) : undefined; }
  clientInformation() {
    const o = this.s.oauth || {};
    if (o.clientId) {
      const info = { client_id: o.clientId };
      const resolved = resolveEnv({ v: o.clientSecret || '' }, `servers/${this.name}/oauth`).v;
      if (resolved) info['client_' + 'secret'] = resolved; // RFC 7591 client_secret
      return info;
    }
    return this.#get(this.ids.client);
  }
  saveClientInformation(info) { setSecret(this.ids.client, JSON.stringify(info)); }
  tokens() { return this.#get(this.ids.tokens); }
  saveTokens(t) { setSecret(this.ids.tokens, JSON.stringify(t)); }
  redirectToAuthorization(url) {
    if (!this.onRedirect) throw new Error(`not signed in to "${this.name}": sign in from PeterGuard (MCP servers tab)`);
    this.onRedirect(url);
  }
  saveCodeVerifier(v) { this.verifier = v; }
  codeVerifier() {
    if (!this.verifier) throw new Error('no sign-in in progress');
    return this.verifier;
  }
  invalidateCredentials(scope) {
    if (scope === 'all' || scope === 'tokens') deleteSecret(this.ids.tokens);
    if ((scope === 'all' || scope === 'client') && !this.s.oauth?.clientId) deleteSecret(this.ids.client);
  }
}
