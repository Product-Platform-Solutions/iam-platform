// PKCE (RFC 7636) and random values, with the Web Crypto API only.

/** base64url without padding (RFC 4648 section 5, RFC 7636 Appendix A). */
export function base64url(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** n random bytes as base64url. 32 bytes gives a 43-character PKCE verifier. */
export function randomString(n = 32): string {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return base64url(b);
}

const VERIFIER = /^[A-Za-z0-9\-._~]{43,128}$/;

/** code_challenge = BASE64URL(SHA256(ASCII(code_verifier))), method S256 only. */
export async function s256Challenge(verifier: string): Promise<string> {
  if (!VERIFIER.test(verifier)) {
    throw new Error('PKCE verifier must be 43-128 unreserved characters (RFC 7636 section 4.1)');
  }
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  return base64url(new Uint8Array(digest));
}
