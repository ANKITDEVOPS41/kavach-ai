import { useState } from 'react'
import type { Receipt } from '../api/types'

export default function ReceiptDrawer({ receipt }: { receipt: Receipt | null }) {
  const [message, setMessage] = useState('')
  if (!receipt) return null
  async function copyReceipt() {
    try {
      await navigator.clipboard.writeText(JSON.stringify(receipt, null, 2))
      setMessage('Receipt copied.')
    } catch {
      setMessage('Clipboard unavailable. Select the receipt text to copy it.')
    }
  }
  return <details className="panel">
    <summary><strong>Signed decision receipt</strong></summary>
    <dl className="timing-list">
      <div><dt>Receipt hash</dt><dd className="mono">{receipt.receipt_hash}</dd></div>
      <div><dt>Ed25519 signature</dt><dd className="mono">{receipt.ed25519_signature}</dd></div>
    </dl>
    <pre className="receipt-json mono">{JSON.stringify(receipt, null, 2)}</pre>
    <button className="button button-secondary" type="button" onClick={copyReceipt}>Copy receipt</button>
    {message && <span className="muted" role="status"> {message}</span>}
  </details>
}
