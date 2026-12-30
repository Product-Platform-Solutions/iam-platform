import { useIdentity } from './identity/context';

function App() {
  const { state, login, logout } = useIdentity();

  if (state.status === 'loading') {
    return <div style={{ padding: '2rem' }}>Loading...</div>;
  }

  return (
    <div style={{ padding: '2rem', fontFamily: 'sans-serif' }}>
      <h1>IAM Platform</h1>
      {state.status === 'signed-in' ? (
        <div>
          <p>✅ Logged in as: <strong>{state.session.username ?? state.session.sub}</strong></p>
          <p>Email: {state.session.email}</p>
          <p>Roles: {state.roles.join(', ')}</p>
          <button onClick={() => void logout()}>Logout</button>
        </div>
      ) : (
        <div>
          <p>You are not logged in. ({state.error})</p>
          <button onClick={() => void login()}>Login with SSO</button>
        </div>
      )}
    </div>
  );
}

export default App;
