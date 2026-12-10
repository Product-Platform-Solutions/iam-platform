import { createContext, useContext } from 'react';
import type { Session } from './client';

export type IdentityState =
  | { status: 'loading' }
  | { status: 'signed-in'; session: Session; roles: string[] }
  | { status: 'error'; error: string };

export interface IdentityValue {
  state: IdentityState;
  login: () => Promise<void>;
  logout: () => Promise<void>;
}

export const IdentityContext = createContext<IdentityValue | null>(null);

export function useIdentity(): IdentityValue {
  const v = useContext(IdentityContext);
  if (!v) throw new Error('useIdentity must be used inside <IdentityProvider>');
  return v;
}
