import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import type { Plugin } from 'vite'

// Deployed builds read <mode>.env and must name every origin the browser calls.
export const deploymentModes = new Set(['production', 'staging'])

const placeholder = '@CONTENT_SECURITY_POLICY@'

function connectOrigin(name: string, value: string | undefined, secure: boolean) {
  let url: URL
  try { url = new URL(value ?? '') }
  catch { throw new Error(`${name} must be a URL such as https://example.com, got ${JSON.stringify(value ?? '')}`) }
  if (url.protocol !== 'https:' && (secure || url.protocol !== 'http:')) throw new Error(`${name} must use ${secure ? 'HTTPS' : 'HTTP(S)'}: ${value}`)
  if (url.username || url.password || url.search || url.hash || url.hostname.includes('*')) throw new Error(`${name} must be an origin without credentials, wildcards, query or fragment: ${value}`)
  return url.origin
}

// The origins the console may fetch besides its own. Deployed builds take
// exactly their API, secrets service and Supabase project. Other builds (the
// browser tests) list origins in CONTROLCENTER_CONNECT_SRC.
export function connectOrigins(mode: string, env: Record<string, string | undefined>): string[] {
  if (deploymentModes.has(mode)) {
    return ['VITE_CONTROLCENTER_API_URL', 'VITE_CONTROLCENTER_SECRETS_URL', 'VITE_SUPABASE_URL']
      .map(name => connectOrigin(name, env[name], true))
  }
  return (env.CONTROLCENTER_CONNECT_SRC ?? '').split(/\s+/).filter(Boolean)
    .map(value => connectOrigin('CONTROLCENTER_CONNECT_SRC', value, false))
}

export function contentSecurityPolicy(connect: string[]) {
  const directives: [string, ...string[]][] = [
    ['default-src', "'self'"],
    ['script-src', "'self'"],
    // style.css loads Google Fonts.
    ['style-src', "'self'", 'https://fonts.googleapis.com'],
    ['img-src', "'self'", 'data:'],
    ['font-src', "'self'", 'https://fonts.gstatic.com'],
    ['connect-src', "'self'", ...new Set(connect)],
    ['frame-ancestors', "'none'"],
    ['base-uri', "'self'"],
    ['form-action', "'self'"],
    ['object-src', "'none'"],
  ]
  return directives.map(directive => directive.join(' ')).join('; ')
}

export function renderHeaders(template: string, policy: string) {
  if (template.split(placeholder).length !== 2) throw new Error(`The _headers template must contain ${placeholder} exactly once`)
  return template.replace(placeholder, policy)
}

type HeaderRule = { pattern: string; headers: [string, string][] }

// Parses the subset of the Workers Static Assets _headers format this
// console uses: unindented URL patterns, indented "Name: value" lines.
export function headerRules(text: string): HeaderRule[] {
  const rules: HeaderRule[] = []
  for (const line of text.split('\n')) {
    if (!line.trim() || line.trimStart().startsWith('#')) continue
    if (!/^\s/.test(line)) { rules.push({ pattern: line.trim(), headers: [] }); continue }
    const separator = line.indexOf(':'), rule = rules.at(-1)
    if (!rule || separator < 0) throw new Error(`Invalid _headers line: ${line}`)
    rule.headers.push([line.slice(0, separator).trim(), line.slice(separator + 1).trim()])
  }
  return rules
}

export function headersFor(rules: HeaderRule[], path: string) {
  return rules.filter(({ pattern }) => pattern.endsWith('*') ? path.startsWith(pattern.slice(0, -1)) : path === pattern)
    .flatMap(rule => rule.headers)
}

// Emits _headers with this build's policy. `vite preview` serves the built
// file's headers, so browser tests run under the policy that is deployed.
export function securityHeaders(template: URL, connect: string[]): Plugin {
  let outDir = ''
  return {
    name: 'controlcenter-security-headers',
    configResolved(config) { outDir = resolve(config.root, config.build.outDir) },
    generateBundle() {
      if (connect.length === 0) this.error(`Build with --mode ${[...deploymentModes].join(' or --mode ')}, or set CONTROLCENTER_CONNECT_SRC, so the Content-Security-Policy allows the API, secrets and Supabase origins`)
      this.emitFile({ type: 'asset', fileName: '_headers', source: renderHeaders(readFileSync(template, 'utf8'), contentSecurityPolicy(connect)) })
    },
    configurePreviewServer(server) {
      const rules = headerRules(readFileSync(join(outDir, '_headers'), 'utf8'))
      server.middlewares.use((request, response, next) => {
        for (const [name, value] of headersFor(rules, new URL(request.url ?? '/', 'http://preview').pathname)) response.setHeader(name, value)
        next()
      })
    },
  }
}
