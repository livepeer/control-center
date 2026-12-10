import { defineConfig } from '@playwright/test'
import { uiOrigin } from './tests/ui-origin'

// The tests mock the API on the page origin and these fixture services. The
// build allows only them, so the specs run under the enforced policy.
const connect = ['http://auth.test', 'https://secrets.test', 'https://controlcenter-secrets.livepeer.live']

export default defineConfig({
  testDir: './tests',
  use: { baseURL: uiOrigin, channel: 'chrome' },
  // A production build served with its generated _headers, rebuilt each run.
  webServer: {
    command: 'npx vite build --mode browser-test --outDir dist-browser-test && npx vite preview --mode browser-test --outDir dist-browser-test',
    url: uiOrigin,
    reuseExistingServer: false,
    timeout: 120_000,
    // The Grafana origin is a link target only, so the policy need not allow it.
    env: { CONTROLCENTER_CONNECT_SRC: connect.join(' '), VITE_CONTROLCENTER_GRAFANA_URL: 'https://grafana.test/' },
  },
})
