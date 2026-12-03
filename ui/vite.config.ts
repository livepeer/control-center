import { loadEnvFile } from 'node:process'
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import { connectOrigins, deploymentModes, securityHeaders } from './security-headers.ts'

// Browser-safe settings for deployed builds: `vite build` reads production.env
// and `vite build --mode staging` reads staging.env. Variables already set in
// the build environment take precedence.
export default defineConfig(({ mode }) => {
  if (deploymentModes.has(mode)) {
    loadEnvFile(new URL(`./${mode}.env`, import.meta.url))
  }
  const connect = connectOrigins(mode, process.env)

  return {
    envDir: false,
    // The console refuses runtime configuration naming other origins, which
    // its Content-Security-Policy would block. Development allows any.
    define: { __CONTROLCENTER_CONNECT_SRC__: JSON.stringify(connect) },
    plugins: [react(), securityHeaders(new URL('./_headers.template', import.meta.url), connect)],
    server: {
      port: 5173,
      strictPort: true,
      fs: {
        // Preserve Vite's default protections and deny visible env files.
        deny: [
          '.env', '.env.*', '*.env', '*.env.*',
          '*.{crt,pem,key,p12,pfx,cer,der}', '.npmrc', '.yarnrc.yml', '**/.git/**',
        ],
      },
      proxy: { '/api': 'http://localhost:41932' },
    },
    preview: { port: 4173, strictPort: true },
  }
})
