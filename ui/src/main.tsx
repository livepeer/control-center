import React, { Suspense, useCallback, useEffect, useRef, useState } from 'react'
import ReactDOM from 'react-dom/client'
import { createClient } from '@supabase/supabase-js'
import type { Session, SupabaseClient } from '@supabase/supabase-js'
import { ArrowDown, ArrowLeft, ArrowRight, Check, CheckCheck, ChevronRight, Copy, Cpu, ExternalLink, LogOut, Plus, RefreshCw, Server, Terminal, X } from 'lucide-react'
import './style.css'
import { allowedOrigin, api, APIError, apiURL } from './api'
import { OperatorSecrets, enrollSecretsService, enrollmentEnvelope } from './operator-secrets'
import { bootstrapCommand } from './bootstrap'
import { Administration, fleetMachineView } from './administration'
import { OrchestratorWorkspace } from './orchestrators'
import { OrchestratorBlocklistPage, orchestratorBlocklistPath } from './orchestrator-blocklist'
import { OrchestratorRetirementPage, adminOrchestratorsPath, retiredOrchestratorsPath } from './orchestrator-retirement'
import { clearInvitation, pendingInvitation, publisherInvitePath } from './orchestrator-members'
import { MachineStatus, MachineReadinessBadge, type MachineReadinessSummary } from './machine-status'
import { FleetPerformance, FleetTelemetry, MachineTelemetry } from './telemetry-lazy'
import { AppAccess, appAccessPath, appAccessRequest } from './app-access'
import { grafanaDashboard, type GrafanaDashboard } from './grafana'
import { MCPAccess, type MCPConfig } from './mcp-access'
import { PublisherCatalogsPage, publisherPagePath } from './publisher-catalogs'

type AuthConfig = { supabase_url: string; supabase_publishable_key: string; mcp?: MCPConfig }
type OperatorConfig = { public_api_url: string; secrets_url: string }
type Machine = MachineReadinessSummary & { node_id: string; hostname: string; created_at: string }
type Enrollment = { token: string; expires_at: string }

const pendingMachinePageKey = 'lpcc-pending-machine-page'

function orchestratorMachineView(pathname: string) {
  const match = /^\/orchestrators\/(0x[a-fA-F0-9]{40})\/machines\/([a-z2-7]+)\/status\/?$/.exec(pathname)
  return match ? { address: match[1].toLowerCase(), nodeID: match[2] } : null
}

function orchestratorPerformanceView(pathname: string) {
  const match = /^\/orchestrators\/(0x[a-fA-F0-9]{40})\/performance\/?$/.exec(pathname)
  return match ? { address: match[1].toLowerCase() } : null
}

function consolePage(destination: string) {
  const path = destination.split('?')[0]
  return fleetMachineView(path) || orchestratorMachineView(path) || orchestratorPerformanceView(path) || path === retiredOrchestratorsPath || path === adminOrchestratorsPath || path === orchestratorBlocklistPath || path === appAccessPath || path === publisherPagePath || path === publisherInvitePath
}

function rememberConsolePage(destination = '') {
  try {
    if (consolePage(destination)) sessionStorage.setItem(pendingMachinePageKey, destination)
    else sessionStorage.removeItem(pendingMachinePageKey)
  } catch { /* Sign-in can fall back to the dashboard. */ }
}

function consumeConsolePage() {
  try {
    const pathname = sessionStorage.getItem(pendingMachinePageKey)
    sessionStorage.removeItem(pendingMachinePageKey)
    if (pathname && consolePage(pathname)) return pathname
  } catch { /* Sign-in can fall back to the dashboard. */ }
  return '/'
}

function Brand({ dark = false }: { dark?: boolean }) {
  return <a className={`brand ${dark ? 'brand-light' : ''}`} href="/" aria-label="Livepeer Control Center home"><span className="brand-mark" aria-hidden="true"><svg width="20" height="20" viewBox="0 0 24 24" fill="currentColor"><path d="M3 3h5v5H3zM3 10h5v5H3zM3 17h5v5H3zM10 10h5v5h-5zM10 17h5v5h-5zM17 17h5v5h-5z" /></svg></span><span className="brand-name">Livepeer<span>Control Center</span></span></a>
}

function GoogleIcon() {
  return <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true"><path fill="#4285F4" d="M21.6 12.23c0-.71-.06-1.39-.18-2.05H12v3.88h5.38a4.6 4.6 0 0 1-2 3.02v2.51h3.24c1.9-1.75 2.98-4.33 2.98-7.36Z"/><path fill="#34A853" d="M12 22c2.7 0 4.96-.9 6.62-2.41l-3.24-2.51c-.9.6-2.05.96-3.38.96-2.6 0-4.8-1.76-5.58-4.12H3.08v2.59A10 10 0 0 0 12 22Z"/><path fill="#FBBC05" d="M6.42 13.92a6 6 0 0 1 0-3.84V7.49H3.08a10 10 0 0 0 0 9.02l3.34-2.59Z"/><path fill="#EA4335" d="M12 5.96c1.47 0 2.79.51 3.83 1.51l2.88-2.88A9.6 9.6 0 0 0 12 2a10 10 0 0 0-8.92 5.49l3.34 2.59C7.2 7.72 9.4 5.96 12 5.96Z"/></svg>
}

function Notice({ children, kind = 'error' }: { children: React.ReactNode; kind?: 'error' | 'success' }) {
  return <div className={`notice ${kind}`} role={kind === 'error' ? 'alert' : 'status'}>{children}</div>
}

// A link to one Grafana dashboard, shown only where the deployment has a
// Grafana that orchestrators can sign in to.
function GrafanaLink({ dashboard, variables, children }: { dashboard: GrafanaDashboard; variables: Record<string, string>; children: React.ReactNode }) {
  const href = grafanaDashboard(dashboard, variables)
  return href ? <a className="button fleet-action" href={href} target="_blank" rel="noopener noreferrer">{children}<ExternalLink size={14} aria-hidden="true" /></a> : null
}

function Login({ client, purpose }: { client: SupabaseClient; purpose?: string }) {
  const [signup, setSignup] = useState(false)
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState('')
  const [message, setMessage] = useState('')
  async function submit(event: React.FormEvent) {
    event.preventDefault(); setBusy(true); setProblem(''); setMessage('')
    rememberConsolePage()
    try {
      const result = signup
        ? await client.auth.signUp({ email, password, options: { emailRedirectTo: `${window.location.origin}/auth/callback` } })
        : await client.auth.signInWithPassword({ email, password })
      if (result.error) throw result.error
      if (signup && !result.data.session) setMessage('Check your email to confirm your account, then come back to sign in.')
    } catch (error) { setProblem(error instanceof Error ? error.message : 'Could not sign in. Please try again.') }
    finally { setBusy(false) }
  }
  async function google() {
    setBusy(true); setProblem('')
    rememberConsolePage(window.location.pathname + window.location.search)
    try {
      const { error } = await client.auth.signInWithOAuth({ provider: 'google', options: { redirectTo: `${window.location.origin}/auth/callback` } })
      if (error) throw error
    } catch (error) {
      rememberConsolePage()
      setProblem(error instanceof Error ? error.message : 'Could not start Google sign-in.')
      setBusy(false)
    }
  }
  return <div className="auth-layout">
    <aside className="auth-story">
      <Brand dark />
      <div className="story-content"><span className="eyebrow"><span className="live-dot" /> BUILT FOR THE OPEN NETWORK</span>
        <h1>Your compute.<br /><span>Connected.</span></h1>
        <p>Bring your machines to Livepeer.<br />One command gets you started.</p>
        <div className="network-art" aria-hidden="true">
          <div className="network-line horizontal" /><div className="network-line vertical" />
          <div className="network-node node-one"><Server size={23} /></div>
          <div className="network-node node-two"><Cpu size={23} /></div>
          <div className="network-core"><span className="core-pixel" /><span className="core-pixel" /><span className="core-pixel" /><span className="core-pixel" /></div>
          <div className="network-node node-three"><Server size={23} /></div>
          <span className="network-caption">YOUR HARDWARE. A WORLD OF POSSIBILITIES.</span>
        </div>
      </div>
      <div className="story-footer"><span>INDEPENDENT MACHINES. SHARED POTENTIAL.</span><span>01 — ∞</span></div>
    </aside>
    <main className="auth-main">
      <span className="auth-top-label">THE LIVEPEER MACHINE CONSOLE</span>
      <div className="auth-form-wrap"><div className="small-icon"><Terminal size={21} /></div>
        <h2>{signup ? 'Make yourself at home.' : 'Welcome back.'}</h2>
        <p className="muted auth-description">{purpose || (signup ? 'Create an account to connect your first machine.' : 'Sign in to your machines and keep things moving.')}</p>
        <button className="button google-button" onClick={google} disabled={busy}><GoogleIcon />Continue with Google</button>
        <div className="divider"><span />or continue with email<span /></div>
        <form onSubmit={submit}>
          <label htmlFor="email">Email address</label><input id="email" name="email" type="email" autoComplete="email" placeholder="you@example.com" required value={email} onChange={e => setEmail(e.target.value)} />
          <label htmlFor="password">Password{signup && <span className="field-hint">At least 8 characters</span>}</label><input id="password" name="password" type="password" autoComplete={signup ? 'new-password' : 'current-password'} minLength={signup ? 8 : undefined} placeholder="Enter your password" required value={password} onChange={e => setPassword(e.target.value)} />
          {problem && <Notice>{problem}</Notice>}{message && <Notice kind="success">{message}</Notice>}
          <button className="button primary" type="submit" disabled={busy}>{busy ? 'Please wait…' : signup ? 'Create account' : 'Sign in'}<ArrowRight size={17} /></button>
        </form>
        <p className="switch-auth">{signup ? 'Already have an account?' : 'New here?'} <button onClick={() => { setSignup(!signup); setProblem(''); setMessage('') }}>{signup ? 'Sign in' : 'Create an account'}<ChevronRight size={14} /></button></p>
        <div className="auth-footnote"><Check size={14} />Your machines stay yours. Always.</div>
      </div>
      <span className="auth-bottom-label">A LITTLE SETUP. A LOT OF POSSIBILITY.</span>
    </main>
  </div>
}

function useOrchestratorMachines(session: Session, address: string, authorityFailure?: (error: unknown) => void) {
  const [machines, setMachines] = useState<Machine[] | null>(null)
  const [problem, setProblem] = useState('')
  useEffect(() => {
    const controller = new AbortController()
    let pending = false
    const refresh = async () => {
      if (pending || document.hidden) return
      pending = true
      const readinessRequestedAt = performance.now()
      try {
        const data = await api<{ machines: Machine[] }>(session, `/api/machines?orchestrator_address=${encodeURIComponent(address)}`, { signal: controller.signal })
        if (!controller.signal.aborted) { setMachines(data.machines.map(machine => ({ ...machine, readinessRequestedAt }))); setProblem('') }
      } catch (error) {
        if (controller.signal.aborted) return
        if (error instanceof APIError && [401, 403].includes(error.status)) setMachines(null)
        setProblem(error instanceof Error ? error.message : 'Could not load machines.')
        authorityFailure?.(error)
      } finally { pending = false }
    }
    void refresh()
    const interval = window.setInterval(refresh, 5000)
    document.addEventListener('visibilitychange', refresh)
    return () => { controller.abort(); window.clearInterval(interval); document.removeEventListener('visibilitychange', refresh) }
  }, [session.access_token, address, authorityFailure])
  return { machines, problem }
}

function OrchestratorMachineStatusPage({ session, address, nodeID }: { session: Session; address: string; nodeID: string }) {
  const { machines, problem } = useOrchestratorMachines(session, address)
  const machine = machines?.find(machine => machine.node_id === nodeID)
  return <>
    <p className="performance-entry"><a href={`/?orchestrator_address=${address}#machines`} className="button fleet-action"><ArrowLeft size={15} aria-hidden="true" />Back to your machines</a>
      <GrafanaLink dashboard="lp-machine" variables={{ orchestrator: address, node_id: nodeID }}>Open in Grafana</GrafanaLink></p>
    {problem && <Notice>{problem}</Notice>}
    {machine ? <>
      <MachineStatus standalone session={session} machine={machine} />
      <Suspense fallback={<p className="muted" role="status">Loading metrics and logs…</p>}>
        <MachineTelemetry session={session} machine={machine} />
      </Suspense>
    </> : !problem && (machines === null ? <p className="notice" role="status">Loading machine…</p> : <Notice>This enrollment is no longer listed for this orchestrator.</Notice>)}
  </>
}

function OrchestratorPerformancePage({ session, address }: { session: Session; address: string }) {
  const { machines, problem } = useOrchestratorMachines(session, address)
  return <>
    <a href={`/?orchestrator_address=${address}#machines`} className="button fleet-action"><ArrowLeft size={15} aria-hidden="true" />Back to your machines</a>
    {problem && <Notice>{problem}</Notice>}
    {machines ? <Suspense fallback={<p className="muted" role="status">Loading performance…</p>}>
      <FleetPerformance session={session} address={address} machines={machines} />
    </Suspense> : !problem && <p className="notice" role="status">Loading performance…</p>}
  </>
}

function MachineConsole({ session, address, authorityFailure }: { session: Session; address: string; authorityFailure: (error: unknown) => void }) {
  const [config, setConfig] = useState<OperatorConfig | null>(null)
  const [enrollment, setEnrollment] = useState<(Enrollment & OperatorConfig) | null>(null)
  const { machines, problem: machineProblem } = useOrchestratorMachines(session, address, authorityFailure)
  const [tokenProblem, setTokenProblem] = useState('')
  const [fleetOpen, setFleetOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [copied, setCopied] = useState(false)
  const [now, setNow] = useState(Date.now())
  const generation = useRef<AbortController | null>(null)
  useEffect(() => () => generation.current?.abort(), [])
  const focusMachines = useCallback((heading: HTMLHeadingElement | null) => {
    if (window.location.hash === '#machines' && new URLSearchParams(window.location.search).get('orchestrator_address') === address) heading?.focus()
  }, [address])
  const generate = useCallback(async () => {
    generation.current?.abort()
    const controller = new AbortController(); generation.current = controller
    const signal = controller.signal
    setBusy(true); setTokenProblem(''); setCopied(false)
    try {
      const settings = await api<OperatorConfig>(session, '/api/operator/config', { signal })
      if (signal.aborted) return
      allowedOrigin(settings.secrets_url, 'secrets service')
      setConfig(settings)
      const control = await api<Enrollment>(session, '/api/bootstrap-token', { method: 'POST', signal, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ orchestrator_address: address }) })
      const setup = await enrollSecretsService<Enrollment>(session, settings.secrets_url, address, signal)
      control.token = enrollmentEnvelope(control.token, setup.token)
      control.expires_at = new Date(Math.min(Date.parse(control.expires_at), Date.parse(setup.expires_at))).toISOString()
      if (!signal.aborted) setEnrollment({ ...control, ...settings })
    }
    catch (error) { if (!signal.aborted) { setTokenProblem(error instanceof Error ? error.message : 'Could not generate a command.'); authorityFailure(error) } }
    finally { if (!signal.aborted) setBusy(false) }
  }, [session.access_token, address, authorityFailure])
  useEffect(() => { void generate() }, [generate])
  useEffect(() => { const interval = window.setInterval(() => setNow(Date.now()), 1000); return () => window.clearInterval(interval) }, [])
  const seconds = enrollment ? Math.max(0, Math.floor((Date.parse(enrollment.expires_at) - now) / 1000)) : 0
  const command = enrollment ? bootstrapCommand(window.location.origin, enrollment.public_api_url, enrollment.token, enrollment.secrets_url) : ''
  async function copy() {
    try { await navigator.clipboard.writeText(command); setCopied(true); window.setTimeout(() => setCopied(false), 2500) }
    catch { setTokenProblem('Clipboard access is unavailable. Select and copy the command below.') }
  }
  return <>
      <div className="breadcrumb">ORCHESTRATOR<ChevronRight size={12} /><span>OVERVIEW</span></div>
      <div className="page-heading"><div><span className="eyebrow green">YOUR COMPUTE, CONNECTED</span><h1>Let’s put your machines to work.</h1><p className="muted">Connect a machine. We’ll take care of the configuration.</p></div><a href="#machines" className="text-link">View machines<ArrowDown size={15} /></a></div>
      <div className="onboarding-grid">
        <section className="connect-card" aria-labelledby="connect-title">
          <div className="connect-heading"><span className="terminal-badge"><Terminal size={19} /></span><span>CONNECT A MACHINE</span><span className="step-pill">01 / 02</span></div>
          <h2 id="connect-title">One command. You’re connected.</h2><p>Run this on your machine to enroll it with this orchestrator.</p>
          <div className="command-window"><div className="command-bar"><div className="window-dots"><i /><i /><i /></div><span>root@your-machine ~</span><span>POSIX SH</span></div><div className="command-body"><span className="prompt">$</span><code aria-label="Bootstrap command">{command || (busy ? 'Generating your command…' : 'Generate a command to get started.')}</code></div></div>
          {tokenProblem && <Notice>{tokenProblem}</Notice>}
          <div className="command-actions"><button className="button lime" onClick={copy} disabled={!enrollment || seconds === 0 || busy}>{copied ? <CheckCheck size={16} /> : <Copy size={16} />}{copied ? 'Command copied' : 'Copy command'}</button><button className="regenerate" onClick={generate} disabled={busy}><RefreshCw size={14} className={busy ? 'spin' : ''} />{seconds === 0 && enrollment ? 'Generate new token' : 'Refresh token'}</button><span className="expiry"><span className={`status-dot ${seconds > 0 ? 'active' : ''}`} />{enrollment ? seconds > 0 ? `Expires in ${Math.ceil(seconds / 60)} min` : 'Token expired' : 'One-hour enrollment window'}</span></div>
          <div className="connect-footer"><Check size={14} /><span>Use the same command on multiple machines before it expires.</span></div>
        </section>
        <aside className="before-card"><span className="eyebrow">BEFORE YOU RUN</span><h3>A quick preflight.</h3><ol className="preflight-list"><li><span>1</span><div><strong>Start with a Linux machine</strong><p>Debian or Ubuntu · amd64<br />2 CPUs · 4 GB RAM · 10 GB free</p></div></li><li><span>2</span><div><strong>Prepare the host tools</strong><p>Install curl, jq, nftables and the other <a href="https://github.com/livepeer/control-center/blob/main/runtime/README.md#prerequisites">prerequisite packages</a>. The API and image registries must be reachable from the host and its pods.</p></div></li><li><span>3</span><div><strong>Run as root</strong><p>Run the command on the target host. See the <a href="https://github.com/livepeer/control-center/blob/main/runtime/README.md">sudo instructions</a> if needed.</p></div></li></ol><div className="preflight-note"><Terminal size={15} /><span>Your machine handles the setup.<br />Keep the terminal open until it finishes.</span></div></aside>
      </div>
      <section id="machines" className="machines-section" aria-labelledby="machines-title"><div className="section-heading"><div><h2 id="machines-title" ref={focusMachines} tabIndex={-1}>Your machines<span className="count">{machines?.length ?? '—'}</span></h2><p className="muted">Every connected machine, in one place.</p></div><span className="auto-refresh"><span className="status-dot active" />Updates automatically</span></div>
        {machineProblem && <Notice>{machineProblem}</Notice>}
        <div className="machine-panel">{machines === null ? <div className="empty-state"><RefreshCw size={22} className="spin" /><h3>Loading your machines…</h3></div> : machines.length === 0 ? <div className="empty-state"><div className="empty-icon"><Server size={25} /><span><Plus size={12} /></span></div><h3>Your first machine starts here.</h3><p>Run the command above. Your machine will appear<br />here as soon as enrollment succeeds.</p><a href="#connect-title" className="text-link">Ready when you are<ArrowRight size={15} /></a></div> : <div className="table-scroll"><table><thead><tr><th>MACHINE</th><th>WORK READINESS</th><th>ENROLLED / RETIRED</th><th>LAST BUNDLE REQUEST</th><th>RUNTIME</th></tr></thead><tbody>{machines.map(machine => <tr key={machine.node_id}><td><div className="machine-name"><span className="machine-glyph"><Server size={17} /></span><div><strong>{machine.hostname}</strong><code>{machine.node_id}</code></div></div></td><td><MachineReadinessBadge machine={machine} /></td><td>{new Date(machine.created_at).toLocaleString()}</td><td>{machine.last_config_fetch_at ? new Date(machine.last_config_fetch_at).toLocaleString() : 'Awaiting first bundle request'}</td><td><a className="button fleet-action" href={`/orchestrators/${address}/machines/${machine.node_id}/status`} aria-label={`View status for ${machine.hostname}`}>View status</a></td></tr>)}</tbody></table></div>}</div>
        <p className="table-note">Open View status to check work readiness, deployment, apps, tunnel provisioning and discovery, with the machine's metrics and logs. Runtime reporting alone does not mean a node can receive work.</p>
        {!!machines?.length && <details className="machine-panel fleet-panel" onToggle={event => setFleetOpen(event.currentTarget.open)}><summary>Fleet metrics</summary>
          {fleetOpen && <Suspense fallback={<p className="muted" role="status">Loading fleet metrics…</p>}><FleetTelemetry session={session} address={address} machines={machines} authorityFailure={authorityFailure} /></Suspense>}
        </details>}
        {!!machines?.length && <p className="performance-entry"><a className="button fleet-action" href={`/orchestrators/${address}/performance`}>View app performance<ArrowRight size={15} aria-hidden="true" /></a><span className="table-note">Calls, failures and latency by app and machine, with the sessions behind them.</span></p>}
        {!!machines?.length && <p className="performance-entry"><GrafanaLink dashboard="lp-fleet" variables={{ orchestrator: address }}>Open in Grafana</GrafanaLink>{grafanaDashboard('lp-fleet', {}) && <span className="table-note">Your fleet's dashboards, where you can also build your own from your metrics and logs.</span>}</p>}
      </section>
      {config && <OperatorSecrets session={session} origin={config.secrets_url} address={address} authorityFailure={authorityFailure} />}
  </>
}

function Dashboard({ client, session, invitation, dismissInvitation, publisherInvitation, dismissPublisherInvitation, mcp }: {
  client: SupabaseClient; session: Session; invitation: string | null; dismissInvitation: () => void
  publisherInvitation: string | null; dismissPublisherInvitation: () => void; mcp?: MCPConfig
}) {
  const [logoutProblem, setLogoutProblem] = useState('')
  const machineView = fleetMachineView(window.location.pathname)
  const orchestratorMachine = orchestratorMachineView(window.location.pathname)
  const performancePage = orchestratorPerformanceView(window.location.pathname)
  const adminOrchestrators = window.location.pathname === adminOrchestratorsPath
  const retirementPage = adminOrchestrators || window.location.pathname === retiredOrchestratorsPath
  const blocklistPage = window.location.pathname === orchestratorBlocklistPath
  const path = window.location.pathname
  const publisherPage = path === publisherPagePath || path === publisherInvitePath ||
    (path === '/' && !invitation && !!publisherInvitation)
  async function logout() {
    const { error } = await client.auth.signOut()
    if (error) setLogoutProblem(error.message)
  }
  const header = (selector?: React.ReactNode) => <header className="topbar"><Brand />{selector && <><span className="header-divider" />{selector}</>}<div className="account">{!publisherPage && <a className="button" href={publisherPagePath}>Publisher catalogs</a>}<span className="avatar">{(session.user.email || 'U')[0].toUpperCase()}</span><span className="account-email">{session.user.email}</span><button className="icon-button" aria-label="Sign out" title="Sign out" onClick={logout}><LogOut size={17} /></button></div></header>
  const content = (overview?: React.ReactNode) => <main className="dashboard">
    {logoutProblem && <Notice>{logoutProblem}</Notice>}
    {overview}
    {publisherPage ? <PublisherCatalogsPage key={session.user.id} session={session} invitation={publisherInvitation} dismissInvitation={dismissPublisherInvitation} />
      : orchestratorMachine ? <OrchestratorMachineStatusPage key={session.user.id} session={session} {...orchestratorMachine} />
      : performancePage ? <OrchestratorPerformancePage key={session.user.id} session={session} {...performancePage} />
      : blocklistPage ? <OrchestratorBlocklistPage key={session.user.id} session={session} />
      : retirementPage ? <OrchestratorRetirementPage session={session} admin={adminOrchestrators} />
        : <Administration key={session.user.id} session={session} machineView={machineView} />}
    {mcp && <MCPAccess {...mcp} />}
    <footer className="dashboard-footer"><span>LIVEPEER / CONTROL CENTER</span><span>YOUR MACHINES. OPEN POSSIBILITIES.</span></footer>
  </main>
  return <div className="console">{machineView || orchestratorMachine || performancePage || retirementPage || blocklistPage || publisherPage ? <>{header()}{content()}</> :
    <OrchestratorWorkspace session={session} invitation={invitation} clearInvitation={dismissInvitation} header={header}>
      {(address, authorityFailure) => content(address && <MachineConsole key={`${session.user.id}:${address}`} session={session} address={address} authorityFailure={authorityFailure} />)}
    </OrchestratorWorkspace>
  }</div>
}

function App() {
  const [invitation, setInvitation] = useState(pendingInvitation)
  const dismissInvitation = () => { clearInvitation(); setInvitation(null) }
  const [publisherInvitation, setPublisherInvitation] = useState(() => pendingInvitation('publisher'))
  const dismissPublisherInvitation = () => { clearInvitation('publisher'); setPublisherInvitation(null) }
  useEffect(() => {
    const receive = () => {
      if (window.location.pathname === '/invite' && window.location.hash) setInvitation(pendingInvitation())
      if (window.location.pathname === publisherInvitePath && window.location.hash) setPublisherInvitation(pendingInvitation('publisher'))
    }
    window.addEventListener('hashchange', receive)
    return () => window.removeEventListener('hashchange', receive)
  }, [])
  const [client, setClient] = useState<SupabaseClient | null>(null)
  const [mcp, setMCP] = useState<MCPConfig>()
  const [session, setSession] = useState<Session | null>(null)
  const [ready, setReady] = useState(false)
  const [problem, setProblem] = useState('')
  useEffect(() => {
    let active = true
    let dispose: (() => void) | undefined
    async function load() {
      try {
        const unreachable = 'The console could not reach the API. Check your connection and try again.'
        const response = await fetch(apiURL('/api/config'), { cache: 'no-store', credentials: 'omit' }).catch(() => { throw new Error(unreachable) })
        if (!response.ok) throw new Error(unreachable)
        const settings = await response.json() as AuthConfig
        if (!active) return
        setMCP(settings.mcp)
        const callbackURL = new URL(window.location.href)
        const callbackError = [callbackURL.searchParams, new URLSearchParams(callbackURL.hash.slice(1))]
          .map(params => params.get('error_description') || params.get('error')).find(Boolean)
        const auth = createClient(allowedOrigin(settings.supabase_url, 'sign-in service'), settings.supabase_publishable_key, { auth: { flowType: 'pkce', detectSessionInUrl: true } })
        setClient(auth)
        const { data: { subscription } } = auth.auth.onAuthStateChange((_event, next) => { if (active) setSession(next) })
        dispose = () => subscription.unsubscribe()
        const initialized = await auth.auth.initialize()
        const { data, error } = await auth.auth.getSession()
        if (!active) return
        const authProblem = initialized.error?.message || callbackError
        if (callbackURL.pathname === '/auth/callback') {
          const destination = consumeConsolePage()
          window.history.replaceState({}, '', data.session && !error && !authProblem ? destination : '/')
        }
        if (error) throw error
        if (authProblem) setProblem(authProblem)
        setSession(data.session); setReady(true)
      } catch (error) { if (active) { setProblem(error instanceof Error ? error.message : 'Could not load the console.'); setReady(true) } }
    }
    void load()
    return () => { active = false; dispose?.() }
  }, [])
  if (!ready) return <div className="loading-screen"><Brand /><RefreshCw size={22} className="spin" /><p>Opening your workspace…</p></div>
  // Another app asking to sign the person in, rather than the console itself.
  // A link without a usable request is reported at once; only a usable one is
  // worth signing in for.
  const access = appAccessRequest()
  if (!client) return <div className="loading-screen"><Brand /><Notice>{problem || 'Configuration unavailable.'}</Notice><button className="button primary" onClick={() => window.location.reload()}>Try again<RefreshCw size={16} /></button></div>
  return <>{problem && <div className="callback-error"><span>{problem}</span><button className="icon-button" aria-label="Dismiss message" onClick={() => setProblem('')}><X size={16} /></button></div>}{access === '' || (access !== null && session) ? <AppAccess key={session?.user.id ?? 'signed-out'} client={client} request={access} mcp={mcp} />
    : session ? <Dashboard key={session.user.id} client={client} session={session} invitation={invitation} dismissInvitation={dismissInvitation} publisherInvitation={publisherInvitation} dismissPublisherInvitation={dismissPublisherInvitation} mcp={mcp} />
    : <Login client={client} purpose={access !== null ? 'Sign in to continue to the app that sent you here.' : undefined} />}</>
}

ReactDOM.createRoot(document.getElementById('root')!).render(<App />)
