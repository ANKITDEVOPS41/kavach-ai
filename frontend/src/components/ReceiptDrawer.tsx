import { useState } from 'react';
import { ChevronDown, Copy, Fingerprint } from 'lucide-react';
import type { Receipt } from '../api/types';

export default function ReceiptDrawer({ receipt }: { receipt: Receipt | null }) {
  const [message, setMessage] = useState('');
  if (!receipt) return null;
  async function copyReceipt() {
    try { await navigator.clipboard.writeText(JSON.stringify(receipt, null, 2)); setMessage('Receipt copied.'); }
    catch { setMessage('Clipboard unavailable. Select the receipt text to copy it.'); }
  }
  return <details className="ic-panel ic-receipt">
    <summary><span><Fingerprint size={17}/><span><strong>Signed decision receipt</strong><small>SHA-256 chain · Ed25519 signature</small></span></span><ChevronDown size={17}/></summary>
    <div className="ic-receipt-body">
      <div className="ic-meta-grid"><div><span>Receipt hash</span><strong className="mono">{receipt.receipt_hash}</strong></div><div><span>Ed25519 signature</span><strong className="mono">{receipt.ed25519_signature}</strong></div></div>
      <pre className="ic-json mono">{JSON.stringify(receipt, null, 2)}</pre>
      <button className="button" type="button" onClick={() => void copyReceipt()}><Copy size={14}/> Copy receipt</button> {message && <span className="muted small" role="status">{message}</span>}
    </div>
  </details>;
}
