import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: './e2e',
  use: {
    browserName: 'chromium',
    baseURL: 'http://127.0.0.1:5178',
    launchOptions: {
      executablePath: process.env.PYH_BROWSER_CHROMIUM || undefined,
    },
  },
  webServer: [
    {
      command: '"$PYH_BROWSER_PYTHON" ../../tests/e2e/dashboard_server.py',
      // PYH_OFFLINE: browser tests must not depend on the live OSV API.
      env: { PYH_BROWSER_PYTHON: process.env.PYH_BROWSER_PYTHON || 'python3', PYH_OFFLINE: '1' },
      url: 'http://127.0.0.1:8012/health',
    },
    {
      command: 'npm run dev -- --host 127.0.0.1 --port 5178 --strictPort',
      env: { PYH_API_PORT: '8012' },
      url: 'http://127.0.0.1:5178',
    },
  ],
});
