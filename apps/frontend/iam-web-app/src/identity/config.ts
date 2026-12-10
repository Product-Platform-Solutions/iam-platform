import type { IdentityConfig } from './client';

// Local defaults; see .env.example.
export const identityConfig: IdentityConfig = {
  apiUrl: import.meta.env.VITE_IDENTITY_API_URL ?? 'http://localhost:8081',
  issuer: import.meta.env.VITE_OIDC_ISSUER ?? 'http://localhost:8080/realms/iam-platform',
  redirectUri: `${window.location.origin}/`,
};
