import type { PaymentResult } from './types.js'

export class KavachError extends Error {
  constructor(message:string, readonly status?:number, readonly code:string='KAVACH_ERROR',
    readonly requestId?:string, readonly details:unknown[] = []) {
    super(message)
    this.name = new.target.name
  }
}
export class KavachBlockedError extends KavachError {
  constructor(readonly result:PaymentResult) {
    super(result.effective_action ?? result.decision, undefined, result.effective_action ?? result.decision)
  }
  get decision() { return this.result.decision }
  get reasonCodes() { return this.result.reason_codes }
  get riskScore() { return this.result.risk_score }
  get receipt() { return this.result.receipt }
  get receiptId() { return this.receipt.receipt_hash }
}
export class KavachStepUpRequiredError extends KavachBlockedError {
  get approvalId() { return this.result.tx_id }
}
export class KavachAuthError extends KavachError {}
export class KavachConflictError extends KavachError {}
export class KavachValidationError extends KavachError {}
export class KavachUnavailableError extends KavachError {}
export class KavachSignatureError extends KavachError {}
