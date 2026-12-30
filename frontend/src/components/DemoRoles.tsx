import { useState } from 'react';
import { useNavigate, useLocation } from 'react-router-dom';
import { Fingerprint, ScanEye, ShieldCheck } from 'lucide-react';
import { useAuth } from '../store/AuthContext';
import type { Role } from '../api/types';

const roles = [
  { role: 'EMPLOYEE', title: 'Security Operator', icon: ScanEye },
  { role: 'APPROVER', title: 'CFO / Trusted Approver', icon: ShieldCheck },
  { role: 'AUDITOR', title: 'Compliance Auditor', icon: Fingerprint },
] as const;

export default function DemoRoles() {
  const { user, launchDemo } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [pending, setPending] = useState<Role>();
  const [error, setError] = useState('');
  async function enter(role: Role) {
    setPending(role);
    setError('');
    try {
      await launchDemo(role);
      if (location.pathname !== '/firewall') navigate('/firewall');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Demo launch failed.');
    } finally {
      setPending(undefined);
    }
  }
  return <section aria-label="Demo roles" className="demo-roles">
    <span className="eyebrow">{user ? 'Demo role' : 'Launch the demo'}</span>
    {roles.map(({ role, title, icon: Icon }) => {
      const current = user?.is_demo && role === user.role;
      return <button key={role} aria-pressed={current} disabled={!!pending || current} onClick={() => void enter(role)}>
        <Icon size={15}/>{pending === role ? 'Opening…' : title}
      </button>;
    })}
    {error && <p className="error" role="alert">{error}</p>}
  </section>;
}
