import { randomUUID } from 'node:crypto'
import { setTimeout as wait } from 'node:timers/promises'
import type { Intent, IssuedMandate, Mandate, Execution, PaymentResult, PaymentPolicy, PolicyPatch,
  PolicyUpdate, ReplayResult, SimulationRequest, SimulationResult, Jwks, ReceiptInput } from './types.js'
import { checkBinding, digest, verifyReceiptOffline, verifyWebhookSignature } from './crypto.js'
import { KavachError, KavachAuthError, KavachBlockedError, KavachConflictError, KavachSignatureError,
  KavachStepUpRequiredError, KavachUnavailableError, KavachValidationError } from './errors.js'

export interface ClientOptions {
  apiKey:string
  baseUrl:string
  timeoutMs?:number
  maxRetries?:number
  jwksTtlMs?:number
  failClosed?:boolean
  fetch?:typeof fetch
}
export interface RequestOptions { idempotencyKey?:string }
export interface VerifyOptions extends RequestOptions { enforceDecision?:boolean }
export interface UnavailableAllowance {
  decision:'ALLOW'; effective_action:'ALLOW'; enforcement_mode:'FAIL_OPEN_ON_TIMEOUT'
  reason_codes:['backend_unavailable']; receipt:null
}
const payments='/api/v1/payments/'
const transient=[502,503,504]

export class KavachClient {
  readonly failClosed:boolean
  readonly #key:string
  readonly #url:string
  readonly #timeout:number
  readonly #retries:number
  readonly #ttl:number
  readonly #fetch:typeof fetch
  #cache?:{keys:Jwks;expires:number}
  #pending:Promise<Jwks>|undefined
  readonly verifyWebhookSignature=verifyWebhookSignature

  constructor(options:ClientOptions) {
    const {apiKey,baseUrl,timeoutMs=5000,maxRetries=2,jwksTtlMs=300000,failClosed=true}=options
    if (!apiKey?.trim()) throw new KavachAuthError('API key required')
    let url:URL
    try { url=new URL(baseUrl) } catch { throw new KavachValidationError('Invalid base URL') }
    if ((url.protocol!=='https:' && !(url.protocol==='http:' && ['localhost','127.0.0.1','[::1]'].includes(url.hostname))) ||
        url.username || url.password || url.search || url.hash || !['/','/api/v1','/api/v1/'].includes(url.pathname))
      throw new KavachValidationError('Use an HTTPS origin or loopback development server')
    if (![timeoutMs,maxRetries,jwksTtlMs].every(Number.isSafeInteger) || timeoutMs<1 || timeoutMs>2147483647 ||
        maxRetries<0 || jwksTtlMs<0 || typeof failClosed!=='boolean') throw new KavachValidationError('Invalid client options')
    this.#key=apiKey
    this.#url=url.origin
    this.#timeout=timeoutMs
    this.#retries=maxRetries
    this.#ttl=jwksTtlMs
    this.failClosed=failClosed
    this.#fetch=options.fetch ?? globalThis.fetch
  }

  async #request<T>(path:string, payload?:unknown, options:RequestOptions={}):Promise<T> {
    const headers:Record<string,string>={Accept:'application/json'}
    if (path.startsWith('/api/')) headers['X-API-Key']=this.#key
    const body=JSON.stringify(payload)
    if (body!==undefined) {
      headers['Content-Type']='application/json'
      headers['Idempotency-Key']=options.idempotencyKey ?? randomUUID()
      if (!/^[!-~]{1,255}$/.test(headers['Idempotency-Key']!)) throw new KavachValidationError('Invalid idempotency key')
    }
    // Policy writes append audit receipts and have no server-side replay cache.
    const retries=body!==undefined && path===payments+'policy' ? 0 : this.#retries
    for (let attempt=0;;attempt++) {
      if (attempt) await wait(50*2**Math.min(attempt-1,5))
      const controller=new AbortController()
      const timer=setTimeout(()=>controller.abort(),this.#timeout)
      let response:Response|undefined
      let text:string
      try {
        response=await this.#fetch(this.#url+path,{headers,signal:controller.signal,redirect:'manual',
          ...(body===undefined?{}:{method:'POST',body})})
        text=await response.text()
      } catch {
        if (attempt<retries && (!response || response.ok || transient.includes(response.status))) continue
        throw new KavachUnavailableError('KAVACH transport failure',response?.status,'TRANSPORT')
      } finally { clearTimeout(timer) }
      const status=response.status
      if (transient.includes(status) && attempt<retries) continue
      let data
      try { data=JSON.parse(text) } catch { data=null }
      if (!response.ok) {
        const ErrorType=status===401 || status===403 ? KavachAuthError : status===409 ? KavachConflictError :
          status===400 || status===422 ? KavachValidationError : status>=500 ? KavachUnavailableError : KavachError
        const error=data?.error
        throw new ErrorType(error?.message ?? 'KAVACH request failed',status,error?.code ?? 'HTTP_ERROR',
          error?.request_id ?? response.headers.get('x-request-id') ?? undefined,error?.details)
      }
      if (!data || typeof data!=='object' || Array.isArray(data)) throw new KavachUnavailableError('Invalid JSON response')
      return data as T
    }
  }

  async issueMandate(intent:Intent,options?:RequestOptions) {
    const issued=await this.#request<IssuedMandate>(payments+'mandates/issue',intent,options)
    if (issued.receipt?.event_type!=='PAYMENT_ISSUE' || !issued.mandate?.signature)
      throw new KavachUnavailableError('Invalid mandate response')
    checkBinding(issued)
    return issued
  }

  async verifyPayment(mandate:Mandate, execution:Execution, options:VerifyOptions={}):Promise<PaymentResult|UnavailableAllowance> {
    const payload=structuredClone({mandate,execution})
    let tx:PaymentResult
    try { tx=await this.#request<PaymentResult>(payments+'verify',payload,options) }
    catch (error) {
      if (!this.failClosed && error instanceof KavachUnavailableError &&
          (error.status===undefined ? error.code==='TRANSPORT' : transient.includes(error.status)))
        return {decision:'ALLOW',effective_action:'ALLOW',enforcement_mode:'FAIL_OPEN_ON_TIMEOUT',
          reason_codes:['backend_unavailable'],receipt:null}
      throw error
    }
    const action=tx.effective_action ?? tx.decision
    if (!['ALLOW','STEP_UP_HOLD','HARD_BLOCK'].includes(tx.decision) ||
        !['ENFORCE','SHADOW','FAIL_OPEN_ON_TIMEOUT'].includes(tx.enforcement_mode) ||
        action!==(tx.enforcement_mode==='SHADOW'?'ALLOW':tx.decision) ||
        tx.receipt?.event_type!=='PAYMENT_VERIFY' || tx.receipt.decision!==tx.decision ||
        !tx.tx_id || !Array.isArray(tx.reason_codes) || !Number.isInteger(tx.risk_score) ||
        tx.amount!==payload.execution.amount || tx.payee_id!==payload.execution.payee_id ||
        tx.currency!==payload.execution.currency || digest(tx.mandate)!==digest(payload.mandate) ||
        digest(tx.execution)!==digest({intent:'push',...payload.execution}))
      throw new KavachUnavailableError('Malformed or unrelated payment decision')
    checkBinding(tx)
    if (options.enforceDecision!==false) {
      if (action==='STEP_UP_HOLD') throw new KavachStepUpRequiredError(tx)
      if (action!=='ALLOW') throw new KavachBlockedError(tx)
    }
    return tx
  }

  async getJwks(forceRefresh=false):Promise<Jwks> {
    if (!forceRefresh && this.#cache && performance.now()<this.#cache.expires)
      return structuredClone(this.#cache.keys)
    this.#pending ??= this.#request<Jwks>('/.well-known/jwks.json').then(keys=>{
      if (!Array.isArray(keys.keys) || !keys.keys.length || keys.keys.some(k=>!k?.kid))
        throw new KavachSignatureError('Invalid JWKS')
      this.#cache={keys,expires:performance.now()+this.#ttl}
      return keys
    }).finally(()=>{this.#pending=undefined})
    return structuredClone(await this.#pending)
  }

  async verifyReceiptOffline(input:ReceiptInput, jwks?:Jwks) {
    if (jwks!==undefined) return verifyReceiptOffline(input,jwks)
    const kid=('receipt' in input ? input.receipt : input)?.kid
    let ring=await this.getJwks()
    if (kid && !ring.keys.some(k=>k.kid===kid)) ring=await this.getJwks(true)
    return verifyReceiptOffline(input,ring)
  }

  getPolicy() { return this.#request<PaymentPolicy>(payments+'policy') }
  updatePolicy(policy:PolicyPatch) { return this.#request<PolicyUpdate>(payments+'policy',policy) }
  replayTransaction(id:string, policy:{ceiling_minor?:number}={}) {
    if (!/^[a-f0-9-]{36}$/.test(id)) throw new KavachValidationError('Invalid transaction ID')
    return this.#request<ReplayResult>(payments+'transactions/'+id+'/replay',policy)
  }
  simulatePolicy(request:SimulationRequest) {
    return this.#request<SimulationResult>('/api/v1/policies/simulate',request)
  }
}
