export const examples = {
  'Python · Tools + MCP': `# Install from the checkout with pip install ./sdk/python
import os
from kavach_sdk import KavachClient, MCPPaymentGuard

with KavachClient(os.environ["KAVACH_API_KEY"], base_url=os.environ["KAVACH_API"]) as client:
    # Resolve this from the authenticated order, outside the tool arguments.
    def issue():
        order = dict(actor_type="human_upi", actor_id="customer:42", protocol="UPI",
                     payee_id="metro@demo", currency="INR", max_amount=350,
                     cart_hash="a" * 64, intent="push")
        return client.issue_mandate(order)["mandate"]

    @client.guard_tool(mandate_provider=issue, rail="UPI", verify_receipt=True)
    def checkout_order(amount, payee_id, currency):
        return {"authorized": True, "amount": str(amount), "payee": payee_id}

    args = dict(amount="350.00", payee_id="metro@demo", currency="INR")
    print(checkout_order(**args))

    # MCP 2026-07-28 · separate tool call with its own one-use mandate
    guard = MCPPaymentGuard(client, mandate_provider=issue, rail="UPI", verify_receipt=True)
    request = {"jsonrpc":"2.0", "id":1, "method":"tools/call",
               "params":{"name":"checkout_order", "arguments":args}}
    def authorized(call):
        return {"jsonrpc":"2.0", "id":call["id"], "result":{
            "resultType":"complete", "content":[{"type":"text","text":"Authorized"}]}}
    print(guard.handle(request, authorized))`,

  'TypeScript · Express + x402': `// Node 20+, ESM. Install express and the built ./sdk/typescript package.
import express from 'express'
import { KavachClient, createCheckoutGuard, createX402Guard } from '@kavach/sdk'

const client = new KavachClient({
  baseUrl: process.env.KAVACH_API!, apiKey: process.env.KAVACH_API_KEY!
})
const app = express()
app.use(express.json({ limit: '16kb' }))
const checkout = createCheckoutGuard(client, {
  verifyReceipt: true,
  // Replace this synthetic order with authenticated server-side order data.
  mandateProvider: async () => (await client.issueMandate({
    protocol:'UPI', actor_type:'human_upi', actor_id:'customer:42',
    payee_id:'metro@demo', currency:'INR', max_amount:350,
    cart_hash:'a'.repeat(64), intent:'push'
  })).mandate
})
// POST {"amount":350,"currency":"INR","payee_id":"metro@demo"}
app.post('/checkout', checkout, (_, res) => { res.json({authorized:true}) })

// PAYMENT-SIGNATURE carries base64 JSON {mandate, execution} for X402_M2M.
// This example checks authorization only. Settlement is a separate step.
const machine = createX402Guard(client, {
  amount:10, currency:'USD', payee:'merchant:gpu-compute',
  scheme:'exact', ttlSeconds:300, cartHash:'b'.repeat(64), verifyReceipt:true
})
app.post('/compute', machine, (_, res) => { res.json({authorized:true}) })
app.listen(3000, '127.0.0.1')`,

  'Offline · Ed25519': `// Node 20+ · save as verify.mjs and run node verify.mjs proof.json jwks.json
// Download a complete Python backend payment proof. Pin its trusted JWKS separately.
import { readFileSync } from 'node:fs'
import { verifyReceiptOffline } from '@kavach/sdk'

const read = path => JSON.parse(readFileSync(path, 'utf8'))
const transaction = read(process.argv[2])
const jwks = read(process.argv[3])
verifyReceiptOffline(transaction, jwks)
console.log('Verified', transaction.receipt.kid, transaction.receipt.receipt_hash)`,
}
