import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: './tests/e2e',
  testMatch: '**/*.e2e.ts',
  workers: 1,
  timeout: 60_000,
  use: {
    baseURL: 'http://localhost:5173',
    headless: true,
    launchOptions: { executablePath: process.env.SETU_CHROMIUM || undefined, args: ['--disable-crash-reporter', '--disable-breakpad'] },
  },
  webServer: { command: 'npm run dev', url: 'http://127.0.0.1:3000/health/ready', timeout: 60_000, reuseExistingServer: false },
});
