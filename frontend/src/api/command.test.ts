// @vitest-environment node
import { expect, it } from 'vitest'
import { verifyLocalHook } from './command'

it('checks raw UTF-8 webhook bytes, rotation and freshness locally', async()=>{
  const bytes=new TextEncoder()
  const secret='test-only-secret'
  const key=await crypto.subtle.importKey('raw',bytes.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign'])
  const body='{"amount":"₹350"}'
  const now=Math.floor(Date.now()/1000)
  async function header(t:number) {
    const mac=await crypto.subtle.sign('HMAC',key,bytes.encode(t+'.'+body))
    return 't='+t+',v1='+'0'.repeat(64)+',v1='+Array.from(new Uint8Array(mac),v=>v.toString(16).padStart(2,'0')).join('')
  }
  expect(await verifyLocalHook(body,await header(now),secret)).toBe(true)
  expect(await verifyLocalHook(body+' ',await header(now),secret)).toBe(false)
  for(const t of [now-600,now+600]) await expect(verifyLocalHook(body,await header(t),secret)).rejects.toThrow(/window/)
})
