import { useEffect, useMemo, useRef, useState, type FormEvent, type RefObject } from 'react'
import type { Session } from '@supabase/supabase-js'
import { Search, TrendingDown, TrendingUp } from 'lucide-react'
import {
  RangePicker, RefreshButton, TimeChart, chartSeries, formatValue, metricRanges, otherColor, slots, sourceNames, useTelemetry,
  type Authority, type ChartSeries, type ChartSpec, type Grid, type LogLine, type Panel, type Unit,
} from './telemetry'

// How an orchestrator's apps served calls, next to the period before, with
// the Node's events and log lines behind a session. Apps, runners and
// sessions are named by machines: the API cleans that text, and this module
// shows it only as React text or on a canvas, never as HTML.

type Stat = {
  calls: number | null; calls_previous: number | null
  failed: number | null; failed_previous: number | null
  first_response_p95_seconds: number | null; first_response_p95_seconds_previous: number | null
  duration_p95_seconds: number | null; duration_p95_seconds_previous: number | null
}
type PerformanceView = Grid & { orchestrator_address: string; app?: string; total: Stat; apps: (Stat & { app: string; selectable: boolean })[]; apps_truncated?: boolean; machines: (Stat & { node_id: string })[]; machines_truncated?: boolean; summary_error?: string; panels: Panel[] }
type NodeEvent = { time: string; node_id: string; level?: string; event: string; message?: string; operation?: string; outcome?: string; reason?: string; error_kind?: string; app?: string; app_id?: string; runner_id?: string; session_id?: string }
type EventsView = { range: string; start: number; end: number; app?: string; problems: boolean; events: NodeEvent[]; limit_reached: boolean; machines_truncated?: boolean; app_ids_incomplete?: boolean }
type SessionView = { session_id: string; start: number; end: number; lines: (LogLine & { node_id: string })[]; limit_reached: boolean; machines_truncated?: boolean }
const partial = 'This covers your 100 newest machines.'
type Machines = { node_id: string; hostname: string }[]

const periods = new Map([['1h', 'hour'], ['6h', '6 hours'], ['24h', '24 hours'], ['7d', '7 days']])
// Maps, not objects: machines choose these values.
const outcomeNames = new Map([['success', 'Succeeded'], ['error', 'Error'], ['stream_error', 'Stream error'], ['transport_error', 'Transport error'], ['client_cancelled', 'Cancelled by the client'],
  ['session_stopped', 'Session stopped'], ['payment_required', 'Payment required'], ['refresh_required', 'Refresh required'], ['no_payment_needed', 'No payment needed'], ['rejected', 'Rejected']])
const unnamed = 'Unnamed app'
// The Node's rule for session IDs, which clients may choose.
const sessionIDPattern = /^[A-Za-z0-9_-]{1,128}$/
const eventPeriods = new Map([['15m', 'the last 15 minutes'], ['1h', 'the last hour'], ['6h', 'the last 6 hours'], ['24h', 'the last 24 hours']])

// A change is marked as better or worse only from these sizes, so that a
// handful of calls does not raise a flag. Binary fractions put a change of
// exactly one point or one quarter a hair under it, hence the tolerance.
const sharePoints = 1, shareCalls = 5, latencyRatio = 0.25, latencySeconds = 0.05, tolerance = 1e-9

type Change = { text: string; tone: 'neutral' | 'worse' | 'better'; up: boolean }

function signed(value: number, digits: number, unit: string) {
  return `${value > 0 ? '+' : value < 0 ? '−' : ''}${Math.abs(value).toFixed(digits)}${unit}`
}

function share(failed: number | null, calls: number | null) {
  return failed == null || calls == null || calls <= 0 ? null : Math.min(1, failed / calls)
}

function callsChange(s: Stat): Change | null {
  // An app or machine that served calls before and none now has no count for
  // this range; say what it served before.
  if (s.calls == null && s.calls_previous != null && s.calls_previous >= 0.5) return { text: `${count(s.calls_previous)} before`, tone: 'neutral', up: false }
  if (s.calls == null || s.calls_previous == null) return null
  if (s.calls_previous < 0.5) return s.calls < 0.5 ? null : { text: 'None before', tone: 'neutral', up: true }
  const ratio = (s.calls - s.calls_previous) / s.calls_previous
  return { text: signed(ratio * 100, 0, '%'), tone: 'neutral', up: ratio > 0 }
}

function failedChange(s: Stat): Change | null {
  const now = share(s.failed, s.calls), before = share(s.failed_previous, s.calls_previous)
  if (now == null || before == null) return null
  const points = (now - before) * 100
  const marked = Math.abs(points) >= sharePoints - tolerance && Math.max(s.failed ?? 0, s.failed_previous ?? 0) >= shareCalls
  return { text: signed(points, 1, ' pts'), tone: !marked ? 'neutral' : points > 0 ? 'worse' : 'better', up: points > 0 }
}

function latencyChange(now: number | null, before: number | null): Change | null {
  if (now == null || before == null || before <= 0) return null
  const ratio = (now - before) / before
  const marked = Math.abs(ratio) >= latencyRatio - tolerance && Math.abs(now - before) >= latencySeconds - tolerance
  return { text: signed(ratio * 100, 0, '%'), tone: !marked ? 'neutral' : ratio > 0 ? 'worse' : 'better', up: ratio > 0 }
}

// The arrow gives the direction and the sign the amount; the colour only
// repeats whether that direction is good.
function Delta({ change, suffix }: { change: Change | null; suffix?: string }) {
  if (!change) return null
  const flat = /^[+−]?0(\.0)?( pts|%)$/.test(change.text)
  return <span className={`delta ${change.tone}`}>
    {!flat && (change.up ? <TrendingUp size={12} aria-hidden="true" /> : <TrendingDown size={12} aria-hidden="true" />)}
    {flat ? 'No change' : change.text}{suffix && ` ${suffix}`}
    {change.tone !== 'neutral' && <span className="visually-hidden"> ({change.tone})</span>}
  </span>
}

const count = (value: number | null) => formatValue(value == null ? null : Math.round(value), 'number')

function StatCells({ stat }: { stat: Stat }) {
  const failed = share(stat.failed, stat.calls)
  return <>
    <td>{count(stat.calls)}<Delta change={callsChange(stat)} /></td>
    <td>{formatValue(failed, 'percent')}{failed != null && <span className="stat-detail">{count(stat.failed)} of {count(stat.calls)}</span>}<Delta change={failedChange(stat)} /></td>
    <td>{formatValue(stat.first_response_p95_seconds, 'seconds')}<Delta change={latencyChange(stat.first_response_p95_seconds, stat.first_response_p95_seconds_previous)} /></td>
    <td>{formatValue(stat.duration_p95_seconds, 'seconds')}<Delta change={latencyChange(stat.duration_p95_seconds, stat.duration_p95_seconds_previous)} /></td>
  </>
}

const chart = (title: string, description: string, unit: Unit): ChartSpec => ({ title, description, unit, panels: [], label: () => '' })
const perAppCharts = {
  calls: chart('Calls', 'Calls per second, for the eight busiest apps and the others together', 'perSecond'),
  failed: chart('Failed calls', 'Share of calls that ended in an error, a transport error or a stream error', 'percent'),
  firstResponse: chart('Time to first response', 'Time until the app started to answer', 'seconds'),
  duration: chart('Call duration', 'Time from the start of a call to its end', 'seconds'),
}
const fleetCharts: ChartSpec[] = [
  { title: 'Calls by outcome', description: 'Calls per second, by how they ended', unit: 'perSecond', panels: ['outcomes'], label: (_, l) => outcomeNames.get(l.outcome) ?? (l.outcome || 'Unlabelled') },
  { title: 'Stream traffic', description: 'Bytes streamed to and from clients', unit: 'bytesPerSecond', panels: ['traffic'], label: (_, l) => l.direction === 'out' ? 'Sent' : 'Received' },
]
const failureCharts: ChartSpec[] = [
  { title: 'Failed requests to runners', description: 'Requests per minute that the Node could not complete, by destination and result', unit: 'perMinute', panels: ['runner_failures'], label: (_, l) => `${l.destination} · ${l.outcome}` },
  { title: 'Session ends', description: 'Sessions ended per minute, by reason', unit: 'perMinute', panels: ['session_ends'], label: (_, l) => l.reason || 'Unlabelled' },
  { title: 'Stream errors', description: 'Streams that broke per minute, by protocol and kind', unit: 'perMinute', panels: ['stream_errors'], label: (_, l) => `${l.protocol} · ${l.outcome}` },
  { title: 'Failed payments', description: 'Payment steps per minute that did not succeed, by step and result', unit: 'perMinute', panels: ['payment_failures'], label: (_, l) => `${l.operation} · ${l.outcome}` },
]

// The API draws the same apps in every per-app chart: the eight busiest. It
// sums the calls of the others into one series, labelled rest.
const isRest = (s: { labels: Record<string, string> }) => s.labels.rest === 'true'
const perAppPanels = ['calls', 'failed_share', 'first_response', 'duration']

// An app keeps its colour in every chart: the drawn apps take the slots in
// alphabetical order. A view of one app draws that app in the first slot.
function appColors(view: PerformanceView) {
  if (view.app) return new Map([[view.app, slots[0]]])
  const names = new Set<string>()
  for (const id of perAppPanels) for (const s of view.panels.find(p => p.id === id)?.series ?? []) if (!isRest(s)) names.add(s.labels.app)
  return new Map([...names].sort((a, b) => a.localeCompare(b)).slice(0, slots.length).map((name, i) => [name, slots[i]]))
}

// appSeries builds one series per drawn app, and one grey series for the
// calls of the others. Shares and latencies cannot be summed, so their
// charts leave the other apps out; left says to note that.
function appSeries(panel: Panel | undefined, colors: Map<string, string>, left: boolean, quantile?: string) {
  const all = (panel?.series ?? []).filter(s => !quantile || s.labels.quantile === quantile)
  const series: ChartSeries[] = all.filter(s => !isRest(s) && colors.has(s.labels.app)).map(s => ({ label: s.labels.app || unnamed, color: colors.get(s.labels.app)!, values: s.values }))
  const rest = all.find(isRest)
  if (rest) series.push({ label: 'Other apps', color: otherColor, values: rest.values })
  return { series, unavailable: !panel || !!panel.error, truncated: !!panel?.truncated || left }
}

// One app's latency: the typical call in grey, the slow tail in the app's colour.
function quantileSeries(panel: Panel | undefined, color: string) {
  const find = (quantile: string) => panel?.series?.find(s => s.labels.quantile === quantile)?.values
  const series: ChartSeries[] = []
  const p50 = find('p50'), p95 = find('p95')
  if (p50) series.push({ label: 'Half of calls (p50)', color: otherColor, values: p50 })
  if (p95) series.push({ label: '95% of calls (p95)', color, values: p95 })
  return { series, unavailable: !panel || !!panel.error, truncated: false }
}

export function FleetPerformance({ session, address, machines, authorityFailure }: { session: Session; address: string; machines: Machines; authorityFailure?: Authority }) {
  const [range, setRange] = useState('6h')
  const [app, setApp] = useState('')
  const [lookup, setLookup] = useState<{ id: string; at?: number } | null>(null)
  const lookupHeading = useRef<HTMLHeadingElement>(null)
  const params = new URLSearchParams({ orchestrator_address: address, range })
  if (app) params.set('app', app)
  const { data: loaded, problem, loading, stale, reload } = useTelemetry<PerformanceView>(session, `/api/machines/telemetry/performance?${params}`, authorityFailure)
  // While other filters load, the last view stays, dimmed and labelled with
  // its own range and app. If that load fails, the view answers a question
  // that is no longer asked, and is withheld.
  const data = loaded && !(stale && problem) ? loaded : null
  const names = useMemo(() => new Map(machines.map(m => [m.node_id, m.hostname])), [machines])
  const shownRange = data?.range ?? range, shownApp = data ? data.app ?? '' : app
  const period = periods.get(shownRange) ?? shownRange
  const charts = useMemo(() => {
    if (!data) return null
    const colors = appColors(data)
    const one = data.app ? colors.get(data.app)! : null
    const panel = (id: string) => data.panels.find(p => p.id === id)
    // Apps were left out of the charts when their calls are summed as the
    // rest. Should the Calls chart itself have failed, the app table tells:
    // more apps served calls in the range than a chart draws. A view of one
    // app leaves nothing out, however many apps the table lists.
    const left = !data.app && (!!panel('calls')?.series?.some(isRest) || data.apps.filter(a => (a.calls ?? 0) >= 0.5).length > slots.length)
    return {
      calls: appSeries(panel('calls'), colors, false),
      failed: appSeries(panel('failed_share'), colors, left),
      firstResponse: one ? quantileSeries(panel('first_response'), one) : appSeries(panel('first_response'), colors, left, 'p95'),
      duration: one ? quantileSeries(panel('duration'), one) : appSeries(panel('duration'), colors, left, 'p95'),
      fleet: fleetCharts.map(spec => ({ spec, ...chartSeries(spec, data.panels) })),
      failures: failureCharts.map(spec => ({ spec, ...chartSeries(spec, data.panels) })),
    }
  }, [data])
  // Only names that are stored exactly as shown can be asked for.
  const options = useMemo(() => [...new Set([...(data?.apps.filter(a => a.selectable).map(a => a.app) ?? []), app])].filter(Boolean).sort((a, b) => a.localeCompare(b)), [data, app])
  function showSession(id: string, at?: number) {
    setLookup({ id, at })
    lookupHeading.current?.scrollIntoView({ block: 'start' })
    lookupHeading.current?.focus()
  }
  const total = data?.total
  const failed = total ? share(total.failed, total.calls) : null
  const latencyNote = data?.app ? '' : ', p95 by app'
  return <section className="telemetry performance" aria-label="App performance">
    <div className="section-heading"><div><h3>App performance</h3><p className="muted">How your apps served calls, as counted by each machine’s Node, next to the {period} before. Times are in your time zone.</p></div></div>
    <div className="telemetry-filters">
      <RangePicker value={range} onChange={setRange} options={metricRanges} />
      <label className="telemetry-field">App<select value={app} onChange={e => setApp(e.target.value)}><option value="">All apps</option>{options.map(name => <option key={name} value={name}>{name}</option>)}</select></label>
      <RefreshButton loading={loading} onClick={reload} />
    </div>
    {problem && <div className="notice error" role="status">{problem}</div>}
    {!data && !problem && <p role="status">Loading performance…</p>}
    {data && total && charts && <>
      <dl className={`fleet-stats${loading ? ' refreshing' : ''}`}>
        <div><dt>Calls</dt><dd>{count(total.calls)}<Delta change={callsChange(total)} suffix={`on the ${period} before`} /></dd></div>
        <div><dt>Failed calls</dt><dd>{formatValue(failed, 'percent')}{failed != null && <span className="fleet-stat-note">{count(total.failed)} of {count(total.calls)} calls</span>}<Delta change={failedChange(total)} suffix={`on the ${period} before`} /></dd></div>
        <div><dt>Time to first response, p95</dt><dd>{formatValue(total.first_response_p95_seconds, 'seconds')}<Delta change={latencyChange(total.first_response_p95_seconds, total.first_response_p95_seconds_previous)} suffix={`on the ${period} before`} /></dd></div>
        <div><dt>Call duration, p95</dt><dd>{formatValue(total.duration_p95_seconds, 'seconds')}<Delta change={latencyChange(total.duration_p95_seconds, total.duration_p95_seconds_previous)} suffix={`on the ${period} before`} /></dd></div>
      </dl>
      {data.summary_error && <p className="chart-note">Totals and comparisons are unavailable right now.</p>}
      {data.machines_truncated && <p className="chart-note">{partial}</p>}
      <p className="chart-note">p95 is the time that 95% of calls stayed under. Each change is against the {period} before; it is marked better or worse when failed calls move by a percentage point or more, or a p95 time by a quarter or more.</p>

      <h4 className="performance-heading">By app</h4>
      {data.apps.length === 0 ? <p className="chart-empty">{data.summary_error ? 'Unavailable right now.' : 'No app served a call in this range or the one before.'}</p> :
        <div className={`table-scroll${loading ? ' refreshing' : ''}`}><table className="performance-table" aria-label="Performance by app">
          <thead><tr><th>APP</th><th>CALLS</th><th>FAILED</th><th>FIRST RESPONSE (P95)</th><th>DURATION (P95)</th></tr></thead>
          <tbody>{data.apps.map((row, i) => <tr key={`${i}:${row.app}`} aria-current={row.selectable && row.app === shownApp ? 'true' : undefined}>
            <td>{row.app === '' ? unnamed : !row.selectable ? row.app : row.app === shownApp ? <strong>{row.app}</strong> : <button type="button" className="performance-pick" onClick={() => setApp(row.app)} aria-label={`Show only ${row.app}`}>{row.app}</button>}</td>
            <StatCells stat={row} />
          </tr>)}</tbody>
        </table></div>}
      {data.apps_truncated && <p className="chart-note">Showing the 50 busiest apps.</p>}
      {shownApp && <p className="chart-note">The totals, machines and charts cover only {shownApp}. <button type="button" className="performance-pick" onClick={() => setApp('')}>Show all apps</button></p>}

      <h4 className="performance-heading">By machine</h4>
      {data.machines.length === 0 ? <p className="chart-empty">{data.summary_error ? 'Unavailable right now.' : 'No machine served a call in this range or the one before.'}</p> :
        <div className={`table-scroll${loading ? ' refreshing' : ''}`}><table className="performance-table" aria-label="Performance by machine">
          <thead><tr><th>MACHINE</th><th>CALLS</th><th>FAILED</th><th>FIRST RESPONSE (P95)</th><th>DURATION (P95)</th></tr></thead>
          <tbody>{data.machines.map(row => <tr key={row.node_id}>
            <td><a href={`/orchestrators/${address}/machines/${row.node_id}/status`}><strong>{names.get(row.node_id) ?? row.node_id}</strong></a><code>{row.node_id}</code></td>
            <StatCells stat={row} />
          </tr>)}</tbody>
        </table></div>}

      <div className="telemetry-grid performance-charts">
        <TimeChart spec={perAppCharts.calls} grid={data} {...charts.calls} refreshing={loading} />
        <TimeChart spec={perAppCharts.failed} grid={data} {...charts.failed} refreshing={loading} />
        <TimeChart spec={{ ...perAppCharts.firstResponse, description: `${perAppCharts.firstResponse.description}${latencyNote}` }} grid={data} {...charts.firstResponse} refreshing={loading} />
        <TimeChart spec={{ ...perAppCharts.duration, description: `${perAppCharts.duration.description}${latencyNote}` }} grid={data} {...charts.duration} refreshing={loading} />
        {charts.fleet.map(c => <TimeChart key={c.spec.title} spec={c.spec} grid={data} series={c.series} unavailable={c.unavailable} truncated={c.truncated} refreshing={loading} />)}
      </div>

      <h4 className="performance-heading">Behind the failures</h4>
      <div className="telemetry-grid">
        {charts.failures.map(c => <TimeChart key={c.spec.title} spec={c.spec} grid={data} series={c.series} unavailable={c.unavailable} truncated={c.truncated} refreshing={loading} />)}
      </div>
    </>}
    <NodeEvents session={session} address={address} range={range} app={app} names={names} onSession={showSession} authorityFailure={authorityFailure} />
    <SessionLog session={session} address={address} lookup={lookup} onLookup={setLookup} names={names} heading={lookupHeading} authorityFailure={authorityFailure} />
  </section>
}

function NodeEvents({ session, address, range, app, names, onSession, authorityFailure }: { session: Session; address: string; range: string; app: string; names: Map<string, string>; onSession: (id: string, at?: number) => void; authorityFailure?: Authority }) {
  const [problems, setProblems] = useState(true)
  // Events are kept for less time than metrics and are read for a day at most.
  const eventRange = range === '7d' ? '24h' : range
  const params = new URLSearchParams({ orchestrator_address: address, range: eventRange, problems: String(problems) })
  if (app) params.set('app', app)
  const { data: loaded, problem, loading, stale, reload } = useTelemetry<EventsView>(session, `/api/machines/telemetry/events?${params}`, authorityFailure)
  // Events read for other filters are withheld once their replacement failed.
  const data = loaded && !(stale && problem) ? loaded : null
  return <section className="telemetry-logs" aria-label="Node events">
    <h4>Node events</h4>
    <p className="chart-note">What each machine’s Node logged about runners, sessions, requests to runners and payments, newest first, for a day at most. Open a session to read its log lines.</p>
    <div className="telemetry-filters">
      <label className="telemetry-check"><input type="checkbox" checked={problems} onChange={e => setProblems(e.target.checked)} />Only warnings and errors</label>
      <RefreshButton loading={loading} onClick={reload} />
    </div>
    {problem && <div className="notice error" role="status">{problem}</div>}
    {!data && !problem && <p role="status">Loading events…</p>}
    {/* What the list holds comes from the response, which may still answer the filters before a change. */}
    {data && <p className={`chart-note${loading ? ' refreshing' : ''}`}>{data.problems ? 'Warnings and errors' : 'Events'} of {data.app || 'all apps'} in {eventPeriods.get(data.range) ?? data.range}.</p>}
    {data && (data.events.length === 0 ? <p className="chart-empty">{data.problems ? 'No warnings or errors in this range.' : 'No events in this range.'}</p> :
      <div className={`table-scroll event-scroll${loading ? ' refreshing' : ''}`}><table className="performance-table" aria-label="Node events, newest first">
        <thead><tr><th>TIME</th><th>MACHINE</th><th>EVENT</th><th>RESULT</th><th>APP AND RUNNER</th><th>SESSION</th></tr></thead>
        <tbody>{data.events.map((event, i) => <tr key={`${i}:${event.time}`}>
          <td><time dateTime={event.time}>{new Date(event.time).toLocaleString()}</time></td>
          <td>{names.get(event.node_id) ?? event.node_id}</td>
          <td><strong>{event.message || event.event}</strong><code>{[event.level, event.event].filter(Boolean).join(' · ')}</code></td>
          <td>{[event.outcome, event.reason, event.error_kind].filter(Boolean).join(' · ') || '—'}</td>
          <td>{event.app || event.app_id || '—'}{event.runner_id && <code>{event.runner_id}</code>}</td>
          <td>{event.session_id ? sessionIDPattern.test(event.session_id)
            ? <button type="button" className="performance-pick" onClick={() => onSession(event.session_id!, Math.floor(Date.parse(event.time) / 1000))} aria-label={`Show the log of session ${event.session_id}`}>{event.session_id}</button>
            : event.session_id : '—'}</td>
        </tr>)}</tbody>
      </table></div>)}
    {data?.limit_reached && <p className="chart-note">Showing the newest {data.events.length} events. Narrow the time range or choose an app to see older ones.</p>}
    {data?.machines_truncated && <p className="chart-note">{partial}</p>}
    {data?.app_ids_incomplete && <p className="chart-note">Some of this app’s events may be missing: not all of those that name only its app ID could be matched.</p>}
  </section>
}

function SessionLog({ session, address, lookup, onLookup, names, heading, authorityFailure }: { session: Session; address: string; lookup: { id: string; at?: number } | null; onLookup: (lookup: { id: string; at?: number } | null) => void; names: Map<string, string>; heading: RefObject<HTMLHeadingElement | null>; authorityFailure?: Authority }) {
  const [draft, setDraft] = useState('')
  const [invalid, setInvalid] = useState(false)
  let path: string | null = null
  if (lookup) {
    const params = new URLSearchParams({ orchestrator_address: address, session_id: lookup.id })
    if (lookup.at != null) params.set('at', String(lookup.at))
    path = `/api/machines/telemetry/session?${params}`
  }
  const { data: loaded, problem, loading, stale, reload } = useTelemetry<SessionView>(session, path, authorityFailure, false)
  // Another session's lines are withheld once this session's read failed.
  const data = loaded && !(stale && problem) ? loaded : null
  const asked = useRef<{ lookup: typeof lookup; path: string | null }>({ lookup: null, path: null })
  useEffect(() => {
    if (lookup) { setDraft(lookup.id); setInvalid(false) }
    // Asking again for the session already asked for, after a failure or to
    // see newer lines, reads it again.
    if (lookup && asked.current.lookup !== lookup && asked.current.path === path) reload()
    asked.current = { lookup, path }
  }, [lookup])
  function submit(event: FormEvent) {
    event.preventDefault()
    const id = draft.trim()
    if (!sessionIDPattern.test(id)) { setInvalid(true); return }
    setInvalid(false)
    // A typed ID is looked up in the hours up to now.
    onLookup({ id })
  }
  const span = (view: SessionView) => `${new Date(view.start * 1000).toLocaleString()} to ${new Date(view.end * 1000).toLocaleString()}`
  return <section className="telemetry-logs" aria-label="Session log">
    <h4 ref={heading} tabIndex={-1}>Session log</h4>
    <p className="chart-note">Every log line on your machines that names a session: the Node’s, the app’s own output, host logs and Kubernetes events. An ID you type is searched in the last 6 hours; one opened from an event, in the 3 hours either side of it.</p>
    <form className="telemetry-filters" role="search" onSubmit={submit}>
      <label className="telemetry-field log-search">Session ID<input type="search" value={draft} maxLength={128} placeholder="session_…" aria-invalid={invalid || undefined} onChange={e => setDraft(e.target.value)} /></label>
      <button type="submit" className="telemetry-refresh"><Search size={13} />Show log</button>
      {lookup && <button type="button" className="telemetry-refresh" onClick={() => { setDraft(''); onLookup(null) }}>Clear</button>}
      {lookup && <RefreshButton loading={loading} onClick={reload} />}
    </form>
    {invalid && <div className="notice error" role="alert">Enter a session ID: up to 128 letters, digits, hyphens or underscores.</div>}
    {problem && <div className="notice error" role="status">{problem}</div>}
    {lookup && !data && !problem && <p role="status">Loading the session’s log…</p>}
    {data && <>
      <p className="chart-note">Session {data.session_id}, {span(data)}.</p>
      {data.lines.length === 0 ? <p className="chart-empty">No log line names this session in that time.</p> :
        <ol className={`log-lines${loading ? ' refreshing' : ''}`} aria-label="Session log lines, oldest first">{data.lines.map((line, i) => {
          const origin = [line.namespace, line.pod, line.container].filter(Boolean).join('/')
          return <li key={`${i}:${line.time}`}>
            <div className="log-meta"><time dateTime={line.time}>{new Date(line.time).toLocaleString()}</time><span>{names.get(line.node_id) ?? line.node_id}</span>{line.source && <span>{sourceNames.get(line.source) ?? line.source}</span>}{origin && <span>{origin}</span>}</div>
            <p className="log-message">{line.message}{line.truncated && <span className="muted"> … (shortened)</span>}</p>
          </li>
        })}</ol>}
      {data.limit_reached && <p className="chart-note">Showing the newest {data.lines.length} lines of this session in that time.</p>}
      {data.machines_truncated && <p className="chart-note">{partial}</p>}
    </>}
  </section>
}
