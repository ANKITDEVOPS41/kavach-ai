import { expect, test } from '@playwright/test'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { createInterface } from 'node:readline'

async function withApi(mode: 'demo' | 'tenant', run: (key: string) => Promise<void>) {
  const server = spawn(process.env.KAVACH_TEST_PYTHON || 'python', ['-B', 'e2e/server.py', mode],
    { stdio: ['pipe', 'pipe', 'inherit'] })
  const exit = once(server, 'exit')
  const lines = createInterface({ input: server.stdout })
  try {
    const line = await lines[Symbol.asyncIterator]().next()
    if (line.done) throw Error('Test API exited before startup')
    await run(line.value)
  } finally {
    server.stdin.end('\n')
    await exit
  }
}

test('one-click operator, four signed decisions and policy dry run', async ({ page }) => {
  await withApi('demo', async () => {
    await page.goto('/')
    await page.getByRole('button', { name: 'Security Operator' }).click()
    const mode = page.getByLabel('Live enforcement mode')
    await expect(mode).toBeDisabled()
    await expect(mode).toHaveValue('ENFORCE')
    for (const [name, decision] of [
      ['UPI mule scam', 'STEP_UP_HOLD'], ['AI prompt injection', 'HARD_BLOCK'],
      ['M2M velocity breach', 'HARD_BLOCK'], ['Verified payment', 'ALLOW'],
    ]) {
      const reply = page.waitForResponse(r => r.url().endsWith('/payments/verify') && r.request().method() === 'POST')
      await page.getByRole('button', { name: 'Run ' + name }).click()
      expect(await (await reply).json()).toMatchObject({ decision, effective_action: decision })
      await expect(page.locator('.pay-pipeline [role=status]')).toHaveText(decision)
    }
    await page.getByRole('button', { name: 'Policy replay' }).click()
    await page.getByLabel('Candidate mode').selectOption('SHADOW')
    await page.getByText('Built-In Stress Batch').click()
    await page.getByRole('button', { name: 'Run simulation' }).click()
    await expect(page.getByText('DRY RUN — NO LIVE STATE MODIFIED')).toBeVisible()
    await expect(page.getByText('7 evaluated')).toBeVisible()
    await expect(page.getByText('Effective Action Changes')).toBeVisible()
    await expect(mode).toHaveValue('ENFORCE')
  })
})

test('scoped test tenant confirms SHADOW and restores ENFORCE', async ({ page }) => {
  await withApi('tenant', async key => {
    await page.goto('/')
    await page.getByRole('button', { name: 'Open tenant policy console' }).click()
    await page.getByLabel('Tenant key').fill(key)
    await page.getByRole('checkbox').check()
    await page.getByRole('button', { name: 'Connect tenant' }).click()
    const mode = page.getByLabel('Live enforcement mode')
    await expect(mode).toHaveValue('ENFORCE')
    for (const value of ['SHADOW', 'ENFORCE']) {
      await mode.selectOption(value)
      await page.getByRole('button', { name: 'Confirm live change' }).click()
      await expect(mode).toHaveValue(value)
      await expect(page.getByText(/SHADOW active/)).toHaveCount(value === 'SHADOW' ? 1 : 0)
    }
  })
})
