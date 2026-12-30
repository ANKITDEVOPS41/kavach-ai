import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import { api, onUnauthorized } from '../api/client';
import type { AuthResponse, Role, User } from '../api/types';
import { useQueryClient } from '@tanstack/react-query';

type Auth = { token: string | null; user: User | null; demoToken: string; setDemoToken: (value: string) => void;
  launchDemo: (role: Role) => Promise<void>;
  login: (email: string, password: string) => Promise<void>; logout: () => void; switchRole: (role: Role) => Promise<void> };
const Context = createContext<Auth | null>(null);
export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [session, setSession] = useState<AuthResponse | null>(null);
  const [demoToken, setDemoToken] = useState('');
  const cache = useQueryClient();
  const logout = useCallback(() => { cache.clear(); setSession(null); setDemoToken(''); }, [cache]);
  const launchDemo = useCallback(async (role: Role) => {
    const result = await api<AuthResponse & { demo_token: string }>(null, '/auth/demo-launch', { body: { role } });
    cache.clear();
    setSession(result);
    setDemoToken(result.demo_token);
  }, [cache]);
  useEffect(() => { onUnauthorized((token) => { if (session?.access_token === token) logout(); }); return () => onUnauthorized(null); }, [session, logout]);
  const login = useCallback(async (email: string, password: string) => {
    const result = await api<AuthResponse>(null, '/auth/login', { method:'POST', body:{ email, password } }); setSession(result);
  }, []);
  const switchRole = useCallback(async (role: Role) => {
    if (!session || !demoToken) throw new Error('Enter the demo token first.');
    const result = await api<AuthResponse>(session.access_token, '/auth/demo-switch', { method:'POST', body:{role}, headers:{'X-Demo-Token':demoToken} });
    cache.clear();
    setSession(result);
  }, [session, demoToken, cache]);
  const value = useMemo(() => ({ token: session?.access_token ?? null, user: session?.user ?? null, demoToken, setDemoToken, login, logout, switchRole, launchDemo }), [session, demoToken, login, logout, switchRole, launchDemo]);
  return <Context.Provider value={value}>{children}</Context.Provider>;
}
export function useAuth() { const value = useContext(Context); if (!value) throw new Error('Authentication context missing'); return value; }
