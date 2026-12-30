import ReactDOM from 'react-dom/client';
import { IdentityProvider } from './identity/IdentityProvider';
import { identityConfig } from './identity/config';
import App from './App';
import './index.css';

ReactDOM.createRoot(document.getElementById('root')!).render(
  <IdentityProvider config={identityConfig}>
    <App />
  </IdentityProvider>
);
