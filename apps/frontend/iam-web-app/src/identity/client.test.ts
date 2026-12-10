import { beforeEach, describe, expect, it } from 'vitest';
import { completeLogin, fetchRoles, IdentityError, isCallback, logoutUrl, startLogin, type IdentityConfig } from './client';
import { base64url, randomString, s256Challenge } from './pkce';

const ISSUER = 'http://localhost:8080/realms/iam-platform';
const API = 'http://localhost:8081';
const APP = 'http://localhost:5173/';
const NOW = 1_765_000_000_000;

class MemStorage implements Storage {
  private m = new Map<string, string>();
  get length() { return this.m.size; }
  clear() { this.m.clear(); }
  getItem(k: string) { return this.m.get(k) ?? null; }
  key(i: number) { return [...this.m.keys()][i] ?? null; }
  removeItem(k: string) { this.m.delete(k); }
  setItem(k: string, v: string) { this.m.set(k, v); }
}

const enc = (o: object) => base64url(new TextEncoder().encode(JSON.stringify(o)));
const jwt = (claims: object) => `${enc({ alg: 'RS256' })}.${enc(claims)}.c2ln`;
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

interface Calls { url: string; init?: RequestInit }

/** A fake identity-core plus OpenID provider. */
function setup(over: { idClaims?: Record<string, unknown>; token?: (body: URLSearchParams) => Response; discoveryIssuer?: string; loginStart?: (req: Record<string, string>) => Response } = {}) {
  const calls: Calls[] = [];
  const storage = new MemStorage();
  let lastNonce = '';
  const f = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    calls.push({ url, init });
    if (url === `${API}/v1/login/start`) {
      const req = JSON.parse(String(init!.body));
      lastNonce = req.nonce;
      if (over.loginStart) return over.loginStart(req);
      const u = new URL(`${ISSUER}/protocol/openid-connect/auth`);
      u.search = new URLSearchParams({
        response_type: 'code', client_id: 'iam-web-app', redirect_uri: req.redirectUri, scope: req.scope,
        state: req.state, nonce: req.nonce, code_challenge: req.codeChallenge, code_challenge_method: 'S256',
      }).toString();
      return json(200, { authorizationUrl: u.toString() });
    }
    if (url === `${ISSUER}/.well-known/openid-configuration`) {
      return json(200, {
        issuer: over.discoveryIssuer ?? ISSUER,
        token_endpoint: `${ISSUER}/protocol/openid-connect/token`,
        end_session_endpoint: `${ISSUER}/protocol/openid-connect/logout`,
      });
    }
    if (url === `${ISSUER}/protocol/openid-connect/token`) {
      const body = new URLSearchParams(String(init!.body));
      if (over.token) return over.token(body);
      return json(200, {
        access_token: 'at-123', token_type: 'Bearer', expires_in: 300,
        id_token: jwt({ iss: ISSUER, aud: 'iam-web-app', sub: 'user-1', nonce: lastNonce, exp: NOW / 1000 + 300, preferred_username: 'alice', email: 'a@example.com', ...over.idClaims }),
      });
    }
    if (url.startsWith(`${API}/v1/users/`)) return json(200, { roles: ['user'] });
    return json(404, {});
  }) as typeof fetch;
  const cfg: IdentityConfig = { apiUrl: API, issuer: ISSUER, redirectUri: APP, storage, fetch: f, now: () => NOW };
  return { cfg, calls, storage };
}

async function callbackFor(cfg: IdentityConfig, code = 'SplxlOBeZQQYbYS6WxSbIA') {
  const auth = new URL(await startLogin(cfg));
  return `${APP}?state=${auth.searchParams.get('state')}&code=${code}&session_state=x`;
}

describe('PKCE (RFC 7636)', () => {
  it('matches the Appendix B test vector', async () => {
    expect(await s256Challenge('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk')).toBe('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
  });
  it('encodes base64url without padding (RFC 4648 section 5)', () => {
    expect(base64url(new Uint8Array([0xfb, 0xff]))).toBe('-_8');
    expect(base64url(new Uint8Array([0x66, 0x6f]))).toBe('Zm8'); // RFC 4648 section 10: "fo"
  });
  it('rejects verifiers outside 43-128 unreserved characters (section 4.1)', async () => {
    await expect(s256Challenge('a'.repeat(42))).rejects.toThrow();
    await expect(s256Challenge('a'.repeat(129))).rejects.toThrow();
    await expect(s256Challenge('a'.repeat(42) + '+')).rejects.toThrow();
  });
  it('makes 43-character random verifiers', () => {
    const v = randomString();
    expect(v).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(randomString()).not.toBe(v);
  });
});

describe('startLogin', () => {
  it('asks the identity interface, sends only the challenge, and remembers the verifier', async () => {
    const { cfg, calls, storage } = setup();
    const url = new URL(await startLogin(cfg));
    expect(url.origin + url.pathname).toBe(`${ISSUER}/protocol/openid-connect/auth`);
    const req = JSON.parse(String(calls[0].init!.body));
    expect(req).toMatchObject({ redirectUri: APP, codeChallengeMethod: 'S256', scope: 'openid profile email' });
    const pending = JSON.parse(storage.getItem('identity.pendingLogin')!);
    expect(req.codeChallenge).toBe(await s256Challenge(pending.verifier));
    expect(JSON.stringify(req)).not.toContain(pending.verifier);
    expect(pending.clientId).toBe('iam-web-app');
  });
  it('rejects an authorization URL that does not match the request', async () => {
    const swap = (k: string, v: string | null) => (req: Record<string, string>) => {
      const u = new URL(`${ISSUER}/auth`);
      u.search = new URLSearchParams({ client_id: 'iam-web-app', redirect_uri: req.redirectUri, state: req.state, code_challenge_method: 'S256' }).toString();
      if (v === null) u.searchParams.delete(k); else u.searchParams.set(k, v);
      return json(200, { authorizationUrl: u.toString() });
    };
    for (const [k, v] of [['state', 'other'], ['code_challenge_method', 'plain'], ['redirect_uri', 'https://evil.example/'], ['client_id', null]] as const) {
      const { cfg, storage } = setup({ loginStart: swap(k, v) });
      await expect(startLogin(cfg)).rejects.toMatchObject({ code: 'bad_login_start' });
      expect(storage.getItem('identity.pendingLogin')).toBeNull();
    }
  });
  it('surfaces the interface error model', async () => {
    const { cfg } = setup({ loginStart: () => json(400, { code: 'invalid_argument', message: 'bad', field: 'redirectUri' }) });
    await expect(startLogin(cfg)).rejects.toMatchObject({ code: 'invalid_argument' });
  });
});

describe('completeLogin', () => {
  let s: ReturnType<typeof setup>;
  beforeEach(() => { s = setup(); });

  it('redeems the code with the verifier and returns the session', async () => {
    const cb = await callbackFor(s.cfg);
    expect(isCallback(cb)).toBe(true);
    const session = await completeLogin(s.cfg, cb);
    expect(session).toMatchObject({ sub: 'user-1', username: 'alice', accessToken: 'at-123', expiresAt: NOW + 300_000 });
    const tokenCall = s.calls.find((c) => c.url.endsWith('/token'))!;
    const body = new URLSearchParams(String(tokenCall.init!.body));
    expect(Object.fromEntries(body)).toMatchObject({ grant_type: 'authorization_code', code: 'SplxlOBeZQQYbYS6WxSbIA', redirect_uri: APP, client_id: 'iam-web-app' });
    const sentChallenge = JSON.parse(String(s.calls[0].init!.body)).codeChallenge;
    expect(await s256Challenge(body.get('code_verifier')!)).toBe(sentChallenge);
  });

  it('is single use: a replayed callback fails', async () => {
    const cb = await callbackFor(s.cfg);
    await completeLogin(s.cfg, cb);
    await expect(completeLogin(s.cfg, cb)).rejects.toMatchObject({ code: 'no_pending_login' });
  });

  it('rejects a state it did not issue (CSRF, RFC 6749 10.12)', async () => {
    await callbackFor(s.cfg);
    await expect(completeLogin(s.cfg, `${APP}?state=forged&code=x`)).rejects.toMatchObject({ code: 'state_mismatch' });
    expect(s.calls.some((c) => c.url.endsWith('/token'))).toBe(false);
  });

  it('reports a provider error response (RFC 6749 4.1.2.1)', async () => {
    const auth = new URL(await startLogin(s.cfg));
    const cb = `${APP}?state=${auth.searchParams.get('state')}&error=access_denied&error_description=denied`;
    await expect(completeLogin(s.cfg, cb)).rejects.toMatchObject({ code: 'access_denied' });
  });

  it('reports invalid_grant from the token endpoint (RFC 6749 5.2)', async () => {
    const t = setup({ token: () => json(400, { error: 'invalid_grant', error_description: 'Code not valid' }) });
    await expect(completeLogin(t.cfg, await callbackFor(t.cfg))).rejects.toMatchObject({ code: 'invalid_grant' });
  });

  const bad: [string, Record<string, unknown>][] = [
    ['wrong issuer', { iss: 'https://evil.example' }],
    ['wrong audience', { aud: 'other-app' }],
    ['several audiences without azp', { aud: ['iam-web-app', 'other'] }],
    ['nonce mismatch (replayed ID token)', { nonce: 'old' }],
    ['expired', { exp: NOW / 1000 - 3600 }],
    ['no subject', { sub: '' }],
  ];
  for (const [name, claims] of bad) {
    it(`rejects an ID token with ${name} (OIDC Core 3.1.3.7)`, async () => {
      const t = setup({ idClaims: claims });
      await expect(completeLogin(t.cfg, await callbackFor(t.cfg))).rejects.toMatchObject({ code: 'invalid_id_token' });
    });
  }

  it('accepts several audiences when azp is the client', async () => {
    const t = setup({ idClaims: { aud: ['iam-web-app', 'account'], azp: 'iam-web-app' } });
    await expect(completeLogin(t.cfg, await callbackFor(t.cfg))).resolves.toMatchObject({ sub: 'user-1' });
  });

  it('rejects discovery whose issuer does not match (Discovery 4.3)', async () => {
    const t = setup({ discoveryIssuer: 'https://evil.example/realms/iam-platform' });
    await expect(completeLogin(t.cfg, await callbackFor(t.cfg))).rejects.toMatchObject({ code: 'discovery_failed' });
  });

  it('rejects a token response without tokens', async () => {
    const t = setup({ token: () => json(200, { access_token: 'a', token_type: 'mac' }) });
    await expect(completeLogin(t.cfg, await callbackFor(t.cfg))).rejects.toMatchObject({ code: 'invalid_token_response' });
  });

  // Randomized: no forged callback (random state, code, params) may produce a session.
  it('never yields a session for random callbacks', async () => {
    const alphabet = 'abcXYZ019-._~%&=?#+/ ';
    const rnd = (n: number) => Array.from({ length: n }, () => alphabet[Math.floor(Math.random() * alphabet.length)]).join('');
    for (let i = 0; i < 300; i++) {
      const t = setup();
      await startLogin(t.cfg);
      const href = `${APP}?state=${encodeURIComponent(rnd(i % 50))}&code=${encodeURIComponent(rnd(10))}&${rnd(8)}`;
      await expect(completeLogin(t.cfg, href)).rejects.toBeInstanceOf(IdentityError);
    }
  });
});

describe('roles and logout', () => {
  it('reads the user’s own roles through the interface with a bearer token', async () => {
    const { cfg, calls } = setup();
    const roles = await fetchRoles(cfg, { sub: 'a/b', accessToken: 'at-123', idToken: 'x', expiresAt: 0 });
    expect(roles).toEqual(['user']);
    expect(calls[0].url).toBe(`${API}/v1/users/a%2Fb/roles`);
    expect((calls[0].init!.headers as Record<string, string>).Authorization).toBe('Bearer at-123');
  });
  it('builds an RP-initiated logout URL', async () => {
    const { cfg } = setup();
    const u = new URL(await logoutUrl(cfg, { sub: 's', accessToken: 'a', idToken: 'idt', expiresAt: 0 }, APP));
    expect(u.pathname).toBe('/realms/iam-platform/protocol/openid-connect/logout');
    expect(u.searchParams.get('id_token_hint')).toBe('idt');
    expect(u.searchParams.get('post_logout_redirect_uri')).toBe(APP);
  });
});
