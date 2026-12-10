// The app's only way to reach identity (ADR 0002, story #97).
//
// Sign-in starts through the identity interface (POST /v1/login/start on
// identity-core), so the app never builds an engine-specific URL. The rest is
// standard OpenID Connect against the issuer (discovery, token, end session),
// which both engines must pass the same contract suite for. Nothing here knows
// whether Keycloak or the own core is behind it.

import { randomString, s256Challenge } from './pkce';

export interface IdentityConfig {
  /** identity-core base URL, e.g. http://localhost:8081 */
  apiUrl: string;
  /** OpenID issuer as the browser reaches it */
  issuer: string;
  /** where the provider sends the browser back to */
  redirectUri: string;
  storage?: Storage;
  fetch?: typeof fetch;
  now?: () => number;
}

export interface Session {
  sub: string;
  username?: string;
  email?: string;
  idToken: string;
  accessToken: string;
  /** epoch ms */
  expiresAt: number;
}

interface Pending {
  state: string;
  nonce: string;
  verifier: string;
  clientId: string;
  redirectUri: string;
}

interface Discovery {
  issuer: string;
  token_endpoint: string;
  end_session_endpoint?: string;
}

const PENDING_KEY = 'identity.pendingLogin';

export class IdentityError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

const trim = (u: string) => u.replace(/\/+$/, '');
const store = (c: IdentityConfig) => c.storage ?? sessionStorage;
const http = (c: IdentityConfig) => c.fetch ?? fetch.bind(globalThis);
const now = (c: IdentityConfig) => (c.now ?? Date.now)();

async function errorFrom(res: Response): Promise<IdentityError> {
  let body: { code?: string; message?: string; error?: string; error_description?: string } = {};
  try {
    body = await res.json();
  } catch {
    /* not JSON */
  }
  return new IdentityError(body.code ?? body.error ?? `http_${res.status}`, body.message ?? body.error_description ?? `HTTP ${res.status}`);
}

/** Asks the identity interface where to send the browser, and remembers the PKCE verifier, state and nonce. */
export async function startLogin(c: IdentityConfig): Promise<string> {
  const pending = { state: randomString(), nonce: randomString(), verifier: randomString(), redirectUri: c.redirectUri };
  const res = await http(c)(`${trim(c.apiUrl)}/v1/login/start`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      redirectUri: pending.redirectUri,
      state: pending.state,
      nonce: pending.nonce,
      codeChallenge: await s256Challenge(pending.verifier),
      codeChallengeMethod: 'S256',
      scope: 'openid profile email',
    }),
  });
  if (!res.ok) throw await errorFrom(res);
  const { authorizationUrl } = (await res.json()) as { authorizationUrl: string };
  const url = new URL(authorizationUrl);
  // The interface must hand back exactly what was asked for.
  const q = url.searchParams;
  if (q.get('state') !== pending.state || q.get('code_challenge_method') !== 'S256' || q.get('redirect_uri') !== pending.redirectUri) {
    throw new IdentityError('bad_login_start', 'the authorization URL does not match the login request');
  }
  const clientId = q.get('client_id');
  if (!clientId) throw new IdentityError('bad_login_start', 'the authorization URL has no client_id');
  const p: Pending = { ...pending, clientId };
  store(c).setItem(PENDING_KEY, JSON.stringify(p));
  return url.toString();
}

/** True when the URL is the provider sending the browser back. */
export function isCallback(href: string): boolean {
  const q = new URL(href).searchParams;
  return q.has('state') && (q.has('code') || q.has('error'));
}

async function discover(c: IdentityConfig): Promise<Discovery> {
  const issuer = trim(c.issuer);
  const res = await http(c)(`${issuer}/.well-known/openid-configuration`);
  if (!res.ok) throw new IdentityError('discovery_failed', `discovery: HTTP ${res.status}`);
  const d = (await res.json()) as Discovery;
  // OpenID Connect Discovery 1.0 section 4.3
  if (d.issuer !== issuer) throw new IdentityError('discovery_failed', 'discovery issuer does not match');
  return d;
}

function decodeJwtPayload(jwt: string): Record<string, unknown> {
  const parts = jwt.split('.');
  if (parts.length !== 3) throw new IdentityError('invalid_id_token', 'ID token is not a JWT');
  const b64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
  const json = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
  return JSON.parse(new TextDecoder().decode(Uint8Array.from(json, (ch) => ch.charCodeAt(0))));
}

/**
 * Finishes the code flow on the callback URL: checks state, redeems the code
 * with the PKCE verifier and validates the ID token claims (OIDC Core
 * 3.1.3.7). The token comes straight from the token endpoint over TLS, so its
 * signature check is left to the provider (OIDC Core 3.1.3.7 item 6).
 */
export async function completeLogin(c: IdentityConfig, href: string): Promise<Session> {
  const raw = store(c).getItem(PENDING_KEY);
  // One use only, whatever happens next.
  store(c).removeItem(PENDING_KEY);
  const q = new URL(href).searchParams;
  if (!raw) throw new IdentityError('no_pending_login', 'no login was started in this tab');
  const p = JSON.parse(raw) as Pending;
  if (q.get('state') !== p.state) throw new IdentityError('state_mismatch', 'the response does not belong to this login');
  if (q.has('error')) throw new IdentityError(q.get('error')!, q.get('error_description') ?? 'the sign-in was not completed');
  const code = q.get('code');
  if (!code) throw new IdentityError('invalid_response', 'no authorization code');

  const d = await discover(c);
  const res = await http(c)(d.token_endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: p.redirectUri,
      client_id: p.clientId,
      code_verifier: p.verifier,
    }),
  });
  if (!res.ok) throw await errorFrom(res);
  const tok = (await res.json()) as { access_token?: string; id_token?: string; token_type?: string; expires_in?: number };
  if (!tok.access_token || !tok.id_token || tok.token_type?.toLowerCase() !== 'bearer') {
    throw new IdentityError('invalid_token_response', 'the token response is missing tokens');
  }
  const claims = decodeJwtPayload(tok.id_token);
  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  const t = now(c) / 1000;
  if (claims.iss !== d.issuer) throw new IdentityError('invalid_id_token', 'wrong issuer');
  if (!aud.includes(p.clientId)) throw new IdentityError('invalid_id_token', 'wrong audience');
  if (aud.length > 1 && claims.azp !== p.clientId) throw new IdentityError('invalid_id_token', 'wrong authorized party');
  if (claims.nonce !== p.nonce) throw new IdentityError('invalid_id_token', 'nonce mismatch');
  if (typeof claims.exp !== 'number' || claims.exp + 60 < t) throw new IdentityError('invalid_id_token', 'ID token expired');
  if (typeof claims.sub !== 'string' || !claims.sub) throw new IdentityError('invalid_id_token', 'no subject');
  return {
    sub: claims.sub,
    username: typeof claims.preferred_username === 'string' ? claims.preferred_username : undefined,
    email: typeof claims.email === 'string' ? claims.email : undefined,
    idToken: tok.id_token,
    accessToken: tok.access_token,
    expiresAt: now(c) + (tok.expires_in ?? 300) * 1000,
  };
}

/** The signed-in user's own roles, through the identity interface. */
export async function fetchRoles(c: IdentityConfig, s: Session): Promise<string[]> {
  const res = await http(c)(`${trim(c.apiUrl)}/v1/users/${encodeURIComponent(s.sub)}/roles`, {
    headers: { Authorization: `Bearer ${s.accessToken}` },
  });
  if (!res.ok) throw await errorFrom(res);
  return ((await res.json()) as { roles: string[] }).roles;
}

/** RP-initiated logout URL (OpenID Connect RP-Initiated Logout 1.0). */
export async function logoutUrl(c: IdentityConfig, s: Session, postLogoutRedirectUri: string): Promise<string> {
  const d = await discover(c);
  if (!d.end_session_endpoint) return postLogoutRedirectUri;
  const u = new URL(d.end_session_endpoint);
  u.searchParams.set('id_token_hint', s.idToken);
  u.searchParams.set('post_logout_redirect_uri', postLogoutRedirectUri);
  return u.toString();
}
