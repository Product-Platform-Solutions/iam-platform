import { useEffect, useState, type ReactNode } from 'react';
import { completeLogin, fetchRoles, isCallback, logoutUrl, startLogin, type IdentityConfig, type Session } from './client';
import { IdentityContext, type IdentityState } from './context';

/**
 * Signs the user in on load (login required) and provides the session.
 * Tokens stay in memory only; a reload signs in again through the
 * provider's own session, without a password prompt.
 */
export function IdentityProvider({ config, children }: { config: IdentityConfig; children: ReactNode }) {
  const [state, setState] = useState<IdentityState>({ status: 'loading' });

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const href = window.location.href;
        if (!isCallback(href)) {
          window.location.assign(await startLogin(config));
          return;
        }
        // Drop code and state from the address bar and history.
        window.history.replaceState(null, '', config.redirectUri);
        const session: Session = await completeLogin(config, href);
        const roles = await fetchRoles(config, session);
        if (!cancelled) setState({ status: 'signed-in', session, roles });
      } catch (e) {
        if (!cancelled) setState({ status: 'error', error: e instanceof Error ? e.message : String(e) });
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [config]);

  const value = {
    state,
    login: async () => window.location.assign(await startLogin(config)),
    logout: async () => {
      if (state.status !== 'signed-in') return;
      window.location.assign(await logoutUrl(config, state.session, config.redirectUri));
    },
  };
  return <IdentityContext.Provider value={value}>{children}</IdentityContext.Provider>;
}
