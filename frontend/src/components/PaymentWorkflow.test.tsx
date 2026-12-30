import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { verifyScenario, type Scenario, type Transaction } from '../api/payments';
import { AuthProvider } from '../store/AuthContext';
import App from '../App';
import MuleGraph from './MuleGraph';

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

const scenario: Scenario = {
  id: 'agent', title: 'Swap',
  intent: { actor_type: 'ai_agent', actor_id: 'agent:checkout', currency: 'USD', protocol: 'FIDO_AP2',
    payee_id: 'merchant:original', max_amount: 1850, intent: 'push', ttl_seconds: 300, cart_hash: 'a'.repeat(64) },
  execution: { payee_id: 'merchant:redirected', amount: 1850, currency: 'USD', intent: 'push', cart_hash: 'a'.repeat(64) },
};
function renderApp() {
  const client = new QueryClient({ defaultOptions: {queries: {retry:false}} });
  render(<QueryClientProvider client={client}><MemoryRouter future={{v7_startTransition:true, v7_relativeSplatPath:true}} initialEntries={['/firewall?tx=older']}>
    <AuthProvider><App/></AuthProvider></MemoryRouter></QueryClientProvider>);
  return client;
}

describe('payment workflow', () => {
  it('signs the original mandate before submitting the redirected execution', async () => {
    const mandate = { ...scenario.intent, signature:'signed' };
    const fetch = vi.fn().mockResolvedValueOnce(Response.json({mandate})).mockResolvedValueOnce(Response.json({decision:'HARD_BLOCK'}));
    vi.stubGlobal('fetch', fetch);
    const result = await verifyScenario('session', scenario);
    expect(result.decision).toBe('HARD_BLOCK');
    expect(fetch.mock.calls.map(([url]) => url)).toEqual(['/api/v1/payments/mandates/issue', '/api/v1/payments/verify']);
    expect(JSON.parse(fetch.mock.calls[0][1].body)).toEqual(scenario.intent);
    expect(JSON.parse(fetch.mock.calls[1][1].body)).toEqual({mandate,execution:scenario.execution});
  });
  it('stops before verification if the mandate cannot be issued', async () => {
    const fetch = vi.fn().mockResolvedValue(Response.json({error:{code:'FORBIDDEN'}},{status:403}));
    vi.stubGlobal('fetch',fetch);
    await expect(verifyScenario('session',scenario)).rejects.toMatchObject({code:'FORBIDDEN'});
    expect(fetch).toHaveBeenCalledTimes(1);
  });
  it('keeps role launch disabled on a non-demo backend', async () => {
    vi.stubGlobal('fetch',vi.fn().mockResolvedValue(Response.json({enabled:false})));
    const client = renderApp();
    await waitFor(() => expect(client.getQueryData(['demo-status'])).toEqual({enabled:false}));
    expect(screen.queryByRole('button',{name:'Security Operator'})).toBeNull();
    expect(screen.getByLabelText('Password')).toBeDefined();
  });
  it('preserves a held transaction across demo roles and restricts release to approvers', async () => {
    const held = {
      tx_id:'older', decision:'STEP_UP_HOLD', risk_score:50, factors:{}, amount:1850, currency:'USD',
      protocol:'FIDO_AP2', stages:[], receipt:{seq:1}, reason_codes:['new_payee'],
      mandate:scenario.intent, payee_id:'merchant:redirected', expires_at_ms:Date.now()+60000, release_after_ms:Date.now()-1000,
    } as unknown as Transaction;
    const fetch = vi.fn(async (url: string, options: RequestInit) => {
      if (url.endsWith('/auth/demo-status')) return Response.json({enabled:true});
      if (url.endsWith('/auth/demo-launch')) {
        const {role}=JSON.parse(String(options.body));
        return Response.json({access_token:role, demo_token:'demo',user:{id:role,email:'demo@example.com',role,is_demo:true}});
      }
      if (url.endsWith('/health')) return Response.json({fastapi:'ONLINE',demo_mode:true});
      if (url.endsWith('/policies/active')) return Response.json({document:{profile_name:'Test'},policy_hash:'abc'});
      if (url.endsWith('/payments/metrics')) return Response.json({audit_valid:false});
      if (url.endsWith('/payments/transactions?tx_id=older')) return Response.json({items:[held]});
      if (url.endsWith('/payments/mule-graph')) return Response.json({nodes:[],edges:[]});
      return Response.json({items:[]});
    });
    vi.stubGlobal('fetch',fetch);
    renderApp();
    fireEvent.click(await screen.findByRole('button',{name:'Security Operator'}));
    await screen.findByText('STEP_UP_HOLD');
    expect(screen.queryByRole('button',{name:'Release hold'})).toBeNull();
    fireEvent.click(await screen.findByRole('button',{name:'CFO / Trusted Approver'}));
    const release = await screen.findByRole('button',{name:'Release hold'}) as HTMLButtonElement;
    expect(release.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText('Review note'),{target:{value:'Confirmed with payee'}});
    expect(release.disabled).toBe(false);
  });
  it('displays historical graph nodes without a kind and lets a user inspect the path', () => {
    const graph = JSON.parse('{"nodes":[{"id":"payer","risk":"low","label":"Alice"},{"id":"payee","risk":"medium","label":"Bob"}],"edges":[{"source":"payer","target":"payee","label":"Requested"}]}');
    render(<MuleGraph graph={graph} example={false}/>);
    const node=screen.getByRole('button',{name:'payee Bob'});
    fireEvent.click(node);
    expect(node.getAttribute('aria-pressed')).toBe('true');
  });
});
