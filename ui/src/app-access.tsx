import { useEffect, useState } from 'react'
import type { SupabaseClient } from '@supabase/supabase-js'
import { ArrowRight, ShieldCheck } from 'lucide-react'
import type { MCPConfig } from './mcp-access'

// The sign-in service sends a person here when another app, such as Grafana,
// asks to sign them in with their console account.
export const appAccessPath = '/oauth/consent'

// appAccessRequest is null on any other page, and the request's ID here. The
// ID is empty when the link does not carry a usable one.
export function appAccessRequest(location: Pick<Location, 'pathname' | 'search'> = window.location) {
  if (location.pathname !== appAccessPath) return null
  const id = new URLSearchParams(location.search).get('authorization_id') ?? ''
  return /^[A-Za-z0-9_-]{1,200}$/.test(id) ? id : ''
}

// The sign-in service names where the person goes next. Follow it only to a
// web address: an app's page, or a helper on this computer.
function destination(raw: string) {
  try {
    const url = new URL(raw)
    const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
    if (url.protocol === 'https:' || (url.protocol === 'http:' && local)) return url
  } catch { /* reported by the caller */ }
  return null
}

// What an app may ask to learn about the person, in the sign-in service's own
// terms, and how this page says it. "openid" asks for nothing beyond the fact
// that the person signed in. "offline_access" asks to stay signed in, which
// the sign-in service lets every app do, with or without it; MCP clients
// may ask for it by name.
const disclosures = new Map([
  ['openid', ''],
  ['offline_access', ''],
  ['email', 'your email address'],
  ['profile', 'your name and picture'],
  ['phone', 'your phone number'],
])

// learns lists what the requested scopes disclose, or returns null when the
// app asks for something this page has no words for: the person must not agree
// to more than they were shown.
function learns(scope: string) {
  const asked = scope.split(/\s+/).filter(Boolean)
  // The sign-in service gives an app that names no scope the email address.
  const scopes = asked.length ? asked : ['email']
  if (scopes.some(name => !disclosures.has(name))) return null
  return [...new Set(scopes.map(name => disclosures.get(name) ?? '').filter(Boolean))]
}

function sentence(items: string[]) {
  return items.length < 2 ? items.join('') : `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`
}

type Request = { app: string; host: string; email: string; learns: string[]; isMCP: boolean }

export function AppAccess({ client, request, mcp }: { client: SupabaseClient; request: string; mcp?: MCPConfig }) {
  const [details, setDetails] = useState<Request | null>(null)
  const [problem, setProblem] = useState(request ? '' : 'This sign-in link is incomplete. Go back to the app and start again.')
  const [busy, setBusy] = useState(false)
  const [leaving, setLeaving] = useState(false)

  // stop ends the request for good: the page shows why and how to carry on.
  const stop = (why: string) => { setDetails(null); setBusy(false); setProblem(why) }
  const leave = (raw: string) => {
    const url = destination(raw)
    if (!url) { stop('The sign-in service returned an address this console will not open. Go back to the app and start again.'); return }
    setLeaving(true)
    window.location.assign(url.href)
  }

  useEffect(() => {
    if (!request) return
    let active = true
    void client.auth.oauth.getAuthorizationDetails(request).then(({ data, error }) => {
      if (!active) return
      if (error || !data) { setProblem(error?.message || 'This sign-in request could not be loaded. Go back to the app and start again.'); return }
      // Someone who has already agreed is sent straight on.
      if (!('authorization_id' in data)) { leave(data.redirect_url); return }
      const back = destination(data.redirect_uri)
      if (!back) { setProblem('This app asks to be opened at an address this console will not open.'); return }
      const disclosed = learns(data.scope ?? '')
      if (!disclosed) { setProblem('This app asks for something this console cannot explain, so it will not ask you to agree. Go back to the app and start again.'); return }
      setDetails({ app: data.client.name || 'An app', host: back.host, email: data.user.email, learns: disclosed, isMCP: data.client.id === mcp?.client_id })
    })
    return () => { active = false }
  }, [client, request, mcp])

  async function decide(allow: boolean) {
    setBusy(true); setProblem('')
    const { data, error } = allow
      ? await client.auth.oauth.approveAuthorization(request, { skipBrowserRedirect: true })
      : await client.auth.oauth.denyAuthorization(request, { skipBrowserRedirect: true })
    if (error || !data) { setProblem(error?.message || 'Your answer could not be saved. Try again.'); setBusy(false); return }
    leave(data.redirect_url)
  }

  return <main className="loading-screen app-access">
    <div className="auth-form-wrap">
      <div className="small-icon"><ShieldCheck size={21} /></div>
      {details && !leaving ? <>
        <h2>Sign in to {details.app}?</h2>
        <p className="muted auth-description">{details.app} is asking to sign you in with your Control Center account, {details.email}.{details.learns.length > 0 && ` It will see ${sentence(details.learns)}.`}{!details.isMCP && ' It can read the metrics and logs of your orchestrators.'}</p>
        {details.isMCP && <p className="muted auth-description">It can list orchestrators you belong to, see member email addresses, check machine status, and change app policy. Denying an app can stop it on your machines.{mcp?.publisher_enabled && " It can create publisher catalogs, see their member email addresses and revision definitions, and publish or permanently retire revisions in your catalogs."}{mcp?.telemetry_enabled && " It can also read metrics and logs using your Grafana permissions, including fleet-wide access for administrators."}</p>}
        <p className="muted auth-description">You will go back to <strong>{details.host}</strong>.</p>
        {problem && <div className="notice error" role="alert">{problem}</div>}
        <button className="button primary" onClick={() => decide(true)} disabled={busy}>{busy ? 'Please wait…' : 'Allow'}<ArrowRight size={17} /></button>
        <p className="switch-auth"><button onClick={() => decide(false)} disabled={busy}>Cancel</button></p>
      </> : problem ? <>
        <h2>Sign-in stopped.</h2>
        <div className="notice error" role="alert">{problem}</div>
        <p className="switch-auth"><a href="/">Open Control Center</a></p>
      </> : <>
        <h2>{leaving ? 'Taking you back…' : 'Checking the request…'}</h2>
        <p className="muted auth-description" role="status">This takes a moment.</p>
      </>}
    </div>
  </main>
}
