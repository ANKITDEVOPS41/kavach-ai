import { createHash, createHmac, createPublicKey, timingSafeEqual, verify } from 'node:crypto'
import type { Jwks, ReceiptInput } from './types.js'
import { KavachSignatureError } from './errors.js'

// KAVACH sorts object keys by Unicode code point and emits compact UTF-8 JSON.
// Amounts on the wire are bounded to two decimals. Nanosecond stamps are strings.
function canonical(value:unknown):string {
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']'
  if (value !== null && typeof value === 'object') {
    const entries = Object.entries(value).sort(([a],[b])=>Buffer.compare(Buffer.from(a),Buffer.from(b)))
    return '{'+entries.map(([k,v])=>JSON.stringify(k)+':'+canonical(v)).join(',')+'}'
  }
  if (value === null || typeof value === 'boolean' || typeof value === 'string' ||
      (typeof value === 'number' && Number.isFinite(value) && Math.abs(value)<=Number.MAX_SAFE_INTEGER))
    return JSON.stringify(value)
  throw new KavachSignatureError('Invalid signed value')
}

export function digest(value:unknown) {
  return createHash('sha256').update(canonical(value)).digest('hex')
}

export function decode(value:string, size:number) {
  const raw = Buffer.from(value,'base64url')
  if (raw.length!==size || raw.toString('base64url')!==value)
    throw new KavachSignatureError('Invalid base64url encoding')
  return raw
}

export function checkBinding(input:ReceiptInput) {
  const receipt = 'receipt' in input ? input.receipt : input
  if ('receipt' in input) {
    let proof:unknown
    if ('policy' in input && receipt.event_type==='POLICY_UPDATE' && input.mode===input.policy.enforcement_mode &&
        Object.keys(input).length===3) proof=input.policy
    else if ('mandate' in input && receipt.event_type==='PAYMENT_ISSUE' && Object.keys(input).length===2)
      proof=input.mandate
    else proof=Object.fromEntries(Object.entries(input).filter(([k])=>
      !['receipt','latency_ms','integrity_ms','stages'].includes(k)))
    if (digest(proof)!==receipt.payload_hash) throw new KavachSignatureError('Payment proof mismatch')
  }
  const {receipt_hash,ed25519_signature,...signed}=receipt
  if (typeof receipt.kid!=='string' || !receipt.kid || digest(signed)!==receipt_hash)
    throw new KavachSignatureError('Receipt digest mismatch')
  return {receipt,signature:decode(ed25519_signature,64)}
}

export function verifyReceiptOffline(input:ReceiptInput, jwks:Jwks): true {
  try {
    const {receipt,signature}=checkBinding(input)
    const matches=jwks.keys.filter(k=>k.kid===receipt.kid)
    const key=matches[0]
    if (!key || matches.length!==1 || key.kty!=='OKP' || key.crv!=='Ed25519' || 'd' in key ||
        (key.use!==undefined && key.use!=='sig') || (key.alg!==undefined && key.alg!=='EdDSA') ||
        createHash('sha256').update(decode(key.x,32)).digest('hex')!==receipt.key_id) throw Error()
    const publicKey=createPublicKey({key:{...key},format:'jwk'})
    const message=Buffer.concat([Buffer.from('KAVACH-RECEIPT-v1\0'),Buffer.from(receipt.receipt_hash,'hex')])
    if (!verify(null,message,publicKey,signature)) throw Error()
    return true
  } catch {
    throw new KavachSignatureError('Invalid Ed25519 receipt, payment proof or key')
  }
}

export function verifyWebhookSignature(rawBody:Uint8Array|string, signatureHeader:string,
    secret:Uint8Array|string, toleranceSeconds=300): true {
  const invalid = new KavachSignatureError('Invalid or expired webhook signature')
  if (typeof signatureHeader!=='string' || !Number.isSafeInteger(toleranceSeconds) || toleranceSeconds<0 ||
      !(typeof secret==='string'||secret instanceof Uint8Array) || !secret.length ||
      !(typeof rawBody==='string'||rawBody instanceof Uint8Array)) throw invalid
  const [time,...signatures]=signatureHeader.split(',').map(v=>v.trim())
  if (!time || !/^t=\d{1,12}$/.test(time) || !signatures.length ||
      signatures.some(v=>!/^v1=[a-f0-9]{64}$/.test(v))) throw invalid
  const stamp=time.slice(2)
  if (Math.abs(Math.floor(Date.now()/1000)-Number(stamp))>toleranceSeconds) throw invalid
  const mac=createHmac('sha256',secret).update(stamp+'.').update(rawBody).digest()
  let matched=false
  for (const value of signatures)
    matched=timingSafeEqual(mac,Buffer.from(value.slice(3),'hex')) || matched
  if (!matched) throw invalid
  return true
}
