import { defineConfig } from '@playwright/test'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const baseURL = 'http://127.0.0.1:5198'
export default defineConfig({
  testDir: './e2e',
  outputDir: join(tmpdir(), 'kavach-e2e-' + process.pid),
  workers: 1,
  timeout: 60_000,
  reporter: 'line',
  use: { baseURL, channel: process.env.KAVACH_E2E_CHANNEL },
  webServer: {
    command: 'npx vite --host 127.0.0.1 --port 5198 --strictPort',
    url: baseURL,
    env: { VITE_API_BASE_URL: 'http://127.0.0.1:8138/api/v1' },
  },
})
