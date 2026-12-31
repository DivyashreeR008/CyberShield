import { useState, type FormEvent } from 'react';
import { api, ApiError } from '../lib/api';

export function LoginPage({ onLogin }: { onLogin: () => void }) {
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      await api.login(password);
      onLogin();
    } catch (e) {
      const code = e instanceof ApiError ? e.code : undefined;
      if (code === 'invalid_credentials') setError('Wrong password.');
      else if (code === 'rate_limited') setError('Too many attempts. Try again later.');
      else setError(e instanceof Error ? e.message : 'Login failed.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="mx-auto flex max-w-xs flex-col gap-3 py-24">
      <label htmlFor="password" className="text-sm text-slate-200">Admin password</label>
      <input
        id="password"
        type="password"
        autoComplete="current-password"
        required
        value={password}
        onChange={(e) => setPassword(e.target.value)}
        className="rounded-md border border-white/10 bg-white/[0.03] px-3 py-2 text-sm text-slate-200"
      />
      {error && <p role="alert" className="text-xs text-red-400">{error}</p>}
      <button type="submit" disabled={busy} className="btn btn-primary btn-sm">
        {busy ? 'Signing in…' : 'Sign in'}
      </button>
    </form>
  );
}
