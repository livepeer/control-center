import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react'
import type { Session } from '@supabase/supabase-js'
import uPlot from 'uplot'
import 'uplot/dist/uPlot.min.css'
import { CircleAlert, RefreshCw, Search } from 'lucide-react'
import { api, APIError } from './api'
import './telemetry.css'

// Machines control every label and log line they push. The API cleans that
// text, and this module shows it only as React text or on a canvas, never as
// HTML. This module is loaded on demand, with uPlot, when a view opens.

export type Series = { labels: Record<string, string>; values: (number | null)[] }
export type Panel = { id: string; series: Series[] | null; truncated?: boolean; error?: string }
export type Grid = { range: string; start: number; end: number; step: number }
type MetricsView = Grid & { node_id: string; panels: Panel[] }
export type LogLine = { time: string; message: string; source?: string; namespace?: string; pod?: string; container?: string; truncated?: boolean }
type LogsView = Grid & { node_id: string; volume: Series[]; volume_error?: string; lines: LogLine[]; limit_reached: boolean }
type FleetMachine = { node_id: string; last_seen_seconds: number | null; restarts_1h: number | null; oom_kills_1h: number | null; network_in_bytes_per_second: number | null; network_out_bytes_per_second: number | null }
type FleetView = Grid & { orchestrator_address: string; panels: Panel[]; machines: FleetMachine[]; machines_truncated?: boolean; snapshot_error?: string }
export type Authority = (error: APIError) => void

export const metricRanges = [['1h', 'Last hour'], ['6h', 'Last 6 hours'], ['24h', 'Last 24 hours'], ['7d', 'Last 7 days']] as const
const logRanges = [['15m', 'Last 15 minutes'], ['1h', 'Last hour'], ['6h', 'Last 6 hours'], ['24h', 'Last 24 hours']] as const
// Maps, not objects: machines choose these values, and a value such as
// "__proto__" must not reach Object.prototype.
export const sourceNames = new Map([['app', 'Apps'], ['system', 'System'], ['host', 'Host'], ['event', 'Kubernetes events']])
const resourceNames = new Map([['cpu', 'CPU'], ['memory', 'Memory'], ['io', 'I/O']])
const silentAfterSeconds = 300

// Categorical slots in their validated order (light surface). A ninth series
// is never a new hue: charts fold the smallest series into one gray series.
export const slots = ['#257de0', '#f47230', '#00b894', '#f2a600', '#ee7fac', '#008a17', '#6a4ce2', '#ec4647']
export const otherColor = '#9aa294'
const ink = '#7d8972', grid = '#edf1e8', axisFont = '10px "DM Sans", system-ui, sans-serif'

export type Unit = 'percent' | 'bytes' | 'bytesPerSecond' | 'perSecond' | 'perMinute' | 'seconds' | 'cores' | 'celsius' | 'watts' | 'number'
const compact = new Intl.NumberFormat(undefined, { notation: 'compact', maximumFractionDigits: 2 })

function binary(value: number) {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  let i = 0
  while (Math.abs(value) >= 1024 && i < units.length - 1) { value /= 1024; i++ }
  return `${value.toFixed(i === 0 || Math.abs(value) >= 100 ? 0 : 1)} ${units[i]}`
}

function duration(seconds: number) {
  const size = Math.abs(seconds)
  if (size < 1) return `${Math.round(seconds * 1000)} ms`
  if (size < 90) return `${seconds.toFixed(size < 10 ? 2 : 1)} s`
  if (size < 5400) return `${(seconds / 60).toFixed(1)} min`
  return `${(seconds / 3600).toFixed(1)} h`
}

// Axis ticks drop the word "cores"; the chart description names the unit.
export function formatValue(value: number | null | undefined, unit: Unit, axis = false) {
  if (value == null || !Number.isFinite(value)) return '—'
  switch (unit) {
    case 'percent': return `${(value * 100).toFixed(value !== 0 && Math.abs(value) < 0.1 ? 1 : 0)}%`
    case 'bytes': return binary(value)
    case 'bytesPerSecond': return `${binary(value)}/s`
    case 'perSecond': return `${compact.format(value)}/s`
    case 'perMinute': return `${compact.format(value)}/min`
    case 'seconds': return duration(value)
    case 'celsius': return `${compact.format(value)} °C`
    case 'watts': return `${compact.format(value)} W`
    case 'cores': return axis ? compact.format(value) : `${compact.format(value)} cores`
    default: return compact.format(value)
  }
}

export function latest(values: (number | null)[]) {
  for (let i = values.length - 1; i >= 0; i--) if (values[i] != null) return values[i]
  return null
}

export function peak(values: (number | null)[]) {
  return values.reduce<number | null>((top, v) => v == null ? top : top == null ? v : Math.max(top, v), null)
}

function average(values: (number | null)[]) {
  const defined = values.filter((v): v is number => v != null)
  return defined.length ? defined.reduce((a, b) => a + b, 0) / defined.length : null
}

function ago(seconds: number | null) {
  if (seconds == null || !Number.isFinite(seconds)) return 'No report in 7 days'
  if (seconds < 90) return `${Math.max(0, Math.round(seconds))} s ago`
  if (seconds < 5400) return `${Math.round(seconds / 60)} min ago`
  if (seconds < 172800) return `${Math.round(seconds / 3600)} h ago`
  return `${Math.round(seconds / 86400)} d ago`
}

// useTelemetry loads a view, refreshes it every minute while the page is
// visible, and keeps the last view while a new one loads. Without a path it
// loads nothing; a view that is not live loads once and on request. The kept
// view is stale while it answers an earlier path than the current one.
export function useTelemetry<T>(session: Session, path: string | null, authority?: Authority, live = true) {
  const [data, setData] = useState<T | null>(null)
  const [loaded, setLoaded] = useState<string | null>(null)
  const [problem, setProblem] = useState('')
  const [loading, setLoading] = useState(true)
  const [nonce, setNonce] = useState(0)
  const authorityRef = useRef(authority)
  authorityRef.current = authority
  useEffect(() => {
    if (path === null) { setData(null); setProblem(''); setLoading(false); return }
    const controller = new AbortController()
    let pending = false
    const load = async () => {
      if (pending || (live && document.hidden)) return
      pending = true
      setLoading(true)
      try {
        const next = await api<T>(session, path, { signal: controller.signal })
        if (!controller.signal.aborted) { setData(next); setLoaded(path); setProblem('') }
      } catch (error) {
        if (controller.signal.aborted) return
        if (error instanceof APIError && (error.status === 401 || error.status === 403)) authorityRef.current?.(error)
        setProblem(error instanceof Error ? error.message : 'Telemetry could not be loaded.')
      } finally {
        pending = false
        if (!controller.signal.aborted) setLoading(false)
      }
    }
    void load()
    if (!live) return () => controller.abort()
    const timer = window.setInterval(load, 60000)
    document.addEventListener('visibilitychange', load)
    return () => { controller.abort(); window.clearInterval(timer); document.removeEventListener('visibilitychange', load) }
  }, [session.access_token, path, nonce, live])
  return { data, problem, loading, stale: data != null && loaded !== path, reload: () => setNonce(n => n + 1) }
}

export type ChartSeries = { label: string; color: string; values: (number | null)[] }
// measure keeps only a panel's series with that measure label.
export type ChartSpec = { title: string; description: string; unit: Unit; panels: string[]; measure?: string; max?: number; label: (panel: string, labels: Record<string, string>) => string }

const machineCharts: ChartSpec[] = [
  { title: 'Host usage', description: 'Share of CPU, memory and root disk in use', unit: 'percent', panels: ['cpu', 'memory', 'disk'], max: 1,
    label: panel => ({ cpu: 'CPU', memory: 'Memory', disk: 'Root disk' })[panel] ?? panel },
  { title: 'Host network', description: 'Bytes the host received and sent', unit: 'bytesPerSecond', panels: ['network'],
    label: (_, l) => l.direction === 'out' ? 'Sent' : 'Received' },
  { title: 'Load average', description: 'Processes running or waiting to run', unit: 'number', panels: ['load'],
    label: (_, l) => `${l.average} average` },
  { title: 'Time stalled', description: 'Share of time tasks waited for CPU, memory or I/O', unit: 'percent', panels: ['pressure'],
    label: (_, l) => resourceNames.get(l.resource) ?? l.resource },
  { title: 'CPU by pod', description: 'Cores used by the 20 busiest pods', unit: 'cores', panels: ['pod_cpu'],
    label: (_, l) => `${l.namespace}/${l.pod}` },
  { title: 'Memory by pod', description: 'Working set of the 20 largest pods', unit: 'bytes', panels: ['pod_memory'],
    label: (_, l) => `${l.namespace}/${l.pod}` },
  { title: 'App calls', description: 'Calls to apps, by app and outcome', unit: 'perSecond', panels: ['app_calls'],
    label: (_, l) => `${l.app} · ${l.outcome}` },
  { title: 'Ingress requests', description: 'Requests through the machine ingress, by entrypoint and status code', unit: 'perSecond', panels: ['ingress'],
    label: (_, l) => `${l.entrypoint} · ${l.code}` },
]

const gpuLabel = (_: string, l: Record<string, string>) => `GPU ${l.gpu}`

// One panel holds every GPU measure. A chart without data, such as the encoder's
// on a GPU that has none, is left out.
const gpuCharts: ChartSpec[] = [
  { title: 'GPU use', description: 'Share of time each GPU was working', unit: 'percent', panels: ['gpu'], measure: 'use', max: 1, label: gpuLabel },
  { title: 'GPU memory', description: 'Share of each GPU’s memory in use', unit: 'percent', panels: ['gpu'], measure: 'memory', max: 1, label: gpuLabel },
  { title: 'Video encoder', description: 'Share of time each GPU’s video encoder was working', unit: 'percent', panels: ['gpu'], measure: 'encoder', max: 1, label: gpuLabel },
  { title: 'Video encoder sessions', description: 'Streams each GPU was encoding', unit: 'number', panels: ['gpu'], measure: 'encoder_sessions', label: gpuLabel },
  { title: 'Video decoder', description: 'Share of time each GPU’s video decoder was working', unit: 'percent', panels: ['gpu'], measure: 'decoder', max: 1, label: gpuLabel },
  { title: 'GPU temperature', description: 'Temperature of each GPU', unit: 'celsius', panels: ['gpu'], measure: 'temperature', label: gpuLabel },
  { title: 'GPU power', description: 'Power each GPU drew', unit: 'watts', panels: ['gpu'], measure: 'power', label: gpuLabel },
  { title: 'GPU errors', description: 'Errors the NVIDIA driver reported (XID), by GPU', unit: 'number', panels: ['gpu'], measure: 'errors', label: gpuLabel },
]

const volumeChart: ChartSpec = { title: 'Log lines', description: 'Lines per interval, by source', unit: 'number', panels: ['volume'],
  label: (_, l) => sourceNames.get(l.source) ?? (l.source || 'Unlabelled') }

// colorSeries assigns slots in order. Past eight series it keeps the seven
// with the highest peaks, in label order, and sums the rest as one gray
// series; only additive measures are charted with more than eight series.
export function colorSeries(series: { label: string; values: (number | null)[] }[]): ChartSeries[] {
  if (series.length <= slots.length) return series.map((s, i) => ({ ...s, color: slots[i] }))
  const ranked = [...series].sort((a, b) => (peak(b.values) ?? -Infinity) - (peak(a.values) ?? -Infinity))
  const kept = ranked.slice(0, slots.length - 1).sort((a, b) => a.label.localeCompare(b.label))
  const rest = ranked.slice(slots.length - 1)
  const other = rest[0].values.map((_, i) => rest.reduce<number | null>((sum, s) => s.values[i] == null ? sum : (sum ?? 0) + s.values[i]!, null))
  return [...kept.map((s, i) => ({ ...s, color: slots[i] })), { label: `${rest.length} others`, color: otherColor, values: other }]
}

export function chartSeries(spec: ChartSpec, panels: Panel[]) {
  const selected = spec.panels.map(id => panels.find(p => p.id === id))
  const series = selected.flatMap((panel, i) => (panel?.series ?? []).filter(s => !spec.measure || s.labels.measure === spec.measure).map(s => ({ label: spec.label(spec.panels[i], s.labels) || 'Unlabelled', values: s.values })))
  return { series: colorSeries(series), unavailable: selected.some(p => !p || !!p.error), truncated: selected.some(p => p?.truncated) }
}

function LineKey({ color }: { color: string }) {
  return <svg className="line-key" width="14" height="4" viewBox="0 0 14 4" aria-hidden="true"><line x1="1" y1="2" x2="13" y2="2" stroke={color} strokeWidth="2" strokeLinecap="round" /></svg>
}

export function TimeChart({ spec, grid: axis, series, unavailable, truncated, refreshing }: { spec: ChartSpec; grid: Grid; series: ChartSeries[]; unavailable?: boolean; truncated?: boolean; refreshing?: boolean }) {
  const [host, setHost] = useState<HTMLDivElement | null>(null)
  const frame = useRef<HTMLDivElement>(null)
  const [width, setWidth] = useState(0)
  const [hover, setHover] = useState<{ idx: number; left: number; flip: boolean } | null>(null)
  const timestamps = useMemo(() => Array.from({ length: Math.round((axis.end - axis.start) / axis.step) + 1 }, (_, i) => axis.start + i * axis.step), [axis.start, axis.end, axis.step])
  const hasData = series.some(s => s.values.some(v => v != null))
  useEffect(() => {
    if (!host) return
    const observer = new ResizeObserver(entries => setWidth(Math.floor(entries[0].contentRect.width)))
    observer.observe(host)
    return () => observer.disconnect()
  }, [host])
  useEffect(() => {
    if (!host || width === 0 || !hasData) return
    const style = { stroke: ink, font: axisFont, grid: { stroke: grid, width: 1 }, ticks: { show: false }, gap: 6 }
    const plot = new uPlot({
      width, height: 190,
      legend: { show: false },
      cursor: { y: false, drag: { x: false, y: false, setScale: false }, points: { size: 8, width: 2, stroke: '#ffffff' } },
      scales: { x: { time: true }, y: { range: (_u, min, max) => [Math.min(0, min), spec.max ?? (max > 0 ? max * 1.1 : 1)] } },
      axes: [style, { ...style, size: 70, values: (_u, splits) => splits.map(v => formatValue(v, spec.unit, true)) }],
      series: [{}, ...series.map(s => ({ label: s.label, stroke: s.color, width: 2, points: { show: false } }))],
      hooks: {
        setCursor: [u => {
          const { idx, left } = u.cursor
          if (idx == null || left == null || left < 0 || !frame.current) { setHover(null); return }
          const offset = u.over.getBoundingClientRect().left - frame.current.getBoundingClientRect().left
          setHover({ idx, left: offset + left, flip: left > u.over.clientWidth / 2 })
        }],
      },
    }, [timestamps, ...series.map(s => s.values)] as uPlot.AlignedData, host)
    return () => plot.destroy()
  }, [host, width, series, timestamps, hasData, spec])
  return <figure className={`telemetry-chart${refreshing ? ' refreshing' : ''}`}>
    <figcaption><h4>{spec.title}</h4><p>{spec.description}</p></figcaption>
    {unavailable && hasData && <p className="chart-note">Some values are unavailable right now.</p>}
    {truncated && <p className="chart-note">More series exist than are shown.</p>}
    {!hasData ? <p className="chart-empty">{unavailable ? 'Unavailable right now.' : 'No data in this range.'}</p> : <>
      <div className="chart-frame" ref={frame} onPointerLeave={() => setHover(null)}>
        <div ref={setHost} role="img" aria-label={`${spec.title} chart. The table below lists its values.`} />
        {hover && <div className={`chart-tooltip${hover.flip ? ' flip' : ''}`} style={{ left: hover.left }}>
          <time>{new Date(timestamps[hover.idx] * 1000).toLocaleString()}</time>
          {series.map(s => <div key={s.label}><LineKey color={s.color} /><strong>{formatValue(s.values[hover.idx], spec.unit)}</strong><span>{s.label}</span></div>)}
        </div>}
      </div>
      {series.length > 0 && <ul className="chart-legend" aria-label={`${spec.title} series`}>{series.map(s => <li key={s.label}><LineKey color={s.color} />{s.label}</li>)}</ul>}
      <details className="chart-table"><summary>Table</summary><div className="table-scroll"><table>
        <thead><tr><th>SERIES</th><th>LATEST</th><th>AVERAGE</th><th>PEAK</th></tr></thead>
        <tbody>{series.map(s => <tr key={s.label}><td>{s.label}</td><td>{formatValue(latest(s.values), spec.unit)}</td><td>{formatValue(average(s.values), spec.unit)}</td><td>{formatValue(peak(s.values), spec.unit)}</td></tr>)}</tbody>
      </table></div></details>
    </>}
  </figure>
}

function Restarts({ panel, axis }: { panel?: Panel; axis: Grid }) {
  const rows = (panel?.series ?? []).map(s => {
    let last = -1
    s.values.forEach((v, i) => { if (v != null) last = i })
    return { name: [s.labels.namespace, s.labels.pod, s.labels.container].join('/'), most: peak(s.values), at: last < 0 ? null : axis.start + last * axis.step }
  })
  return <figure className="telemetry-chart">
    <figcaption><h4>Container restarts</h4><p>Containers that restarted, with their most restarts in any hour</p></figcaption>
    {!panel || panel.error ? <p className="chart-empty">Unavailable right now.</p> : rows.length === 0 ? <p className="chart-empty">No container restarted in this range.</p> :
      <div className="table-scroll"><table><thead><tr><th>CONTAINER</th><th>MOST IN AN HOUR</th><th>LAST RESTART WINDOW</th></tr></thead>
        <tbody>{rows.map(r => <tr key={r.name}><td>{r.name}</td><td>{formatValue(r.most, 'number')}</td><td>{r.at ? new Date(r.at * 1000).toLocaleString() : '—'}</td></tr>)}</tbody></table></div>}
  </figure>
}

export function RangePicker({ value, onChange, options, disabled }: { value: string; onChange: (value: string) => void; options: readonly (readonly [string, string])[]; disabled?: (value: string) => boolean }) {
  return <label className="telemetry-field">Time range<select value={value} onChange={e => onChange(e.target.value)}>{options.map(([v, label]) => <option key={v} value={v} disabled={disabled?.(v)}>{label}</option>)}</select></label>
}

export function RefreshButton({ loading, onClick }: { loading: boolean; onClick: () => void }) {
  return <button type="button" className="telemetry-refresh" onClick={onClick} disabled={loading}><RefreshCw size={13} className={loading ? 'spin' : ''} />Refresh</button>
}

export function MachineTelemetry({ session, machine, authorityFailure }: { session: Session; machine: { node_id: string; hostname: string }; authorityFailure?: Authority }) {
  const [range, setRange] = useState('6h')
  const node = encodeURIComponent(machine.node_id)
  const { data, problem, loading, reload } = useTelemetry<MetricsView>(session, `/api/machines/${node}/telemetry/metrics?range=${range}`, authorityFailure)
  const charts = useMemo(() => {
    if (!data) return []
    const gpus = gpuCharts.map(spec => ({ spec, ...chartSeries(spec, data.panels) })).filter(c => c.series.length > 0)
    return [...machineCharts.map(spec => ({ spec, ...chartSeries(spec, data.panels) })), ...gpus]
  }, [data])
  return <section className="telemetry" aria-label={`Metrics and logs for ${machine.hostname}`}>
    <div className="section-heading"><div><h3>Metrics and logs on {machine.hostname}</h3><p className="muted">Pushed by the machine about every 30 seconds. Times are in your time zone.</p></div></div>
    <div className="telemetry-filters">
      <RangePicker value={range} onChange={setRange} options={metricRanges} />
      <RefreshButton loading={loading} onClick={reload} />
    </div>
    {problem && <div className="notice error" role="status">{problem}</div>}
    {!data && !problem && <p role="status">Loading metrics…</p>}
    {data?.panels.find(p => p.id === 'gpu')?.error && <p className="muted" role="status">GPU metrics are unavailable right now.</p>}
    {data && <div className="telemetry-grid">
      {charts.map(c => <TimeChart key={c.spec.title} spec={c.spec} grid={data} series={c.series} unavailable={c.unavailable} truncated={c.truncated} refreshing={loading} />)}
      <Restarts panel={data.panels.find(p => p.id === 'restarts')} axis={data} />
    </div>}
    <MachineLogs session={session} node={machine.node_id} authorityFailure={authorityFailure} />
  </section>
}

function MachineLogs({ session, node, authorityFailure }: { session: Session; node: string; authorityFailure?: Authority }) {
  const [range, setRange] = useState('1h')
  const [source, setSource] = useState('')
  const [draft, setDraft] = useState('')
  const [search, setSearch] = useState('')
  const params = new URLSearchParams({ range })
  if (source) params.set('source', source)
  if (search) params.set('q', search)
  const { data, problem, loading, reload } = useTelemetry<LogsView>(session, `/api/machines/${encodeURIComponent(node)}/telemetry/logs?${params}`, authorityFailure)
  const volume = useMemo(() => data ? colorSeries(data.volume.map(s => ({ label: volumeChart.label('volume', s.labels), values: s.values }))) : [], [data])
  function submit(event: FormEvent) {
    event.preventDefault()
    const text = draft.trim()
    if (text && range === '24h') setRange('6h')
    setSearch(text)
  }
  return <section className="telemetry-logs" aria-label="Logs">
    <h4>Logs</h4>
    <form className="telemetry-filters" role="search" onSubmit={submit}>
      <RangePicker value={range} onChange={setRange} options={logRanges} disabled={v => !!search && v === '24h'} />
      <label className="telemetry-field">Source<select value={source} onChange={e => setSource(e.target.value)}><option value="">All sources</option>{[...sourceNames].map(([v, label]) => <option key={v} value={v}>{label}</option>)}</select></label>
      <label className="telemetry-field log-search">Search<input type="search" value={draft} maxLength={256} placeholder="Text in the message" onChange={e => setDraft(e.target.value)} /></label>
      <button type="submit" className="telemetry-refresh"><Search size={13} />Search</button>
      {search && <button type="button" className="telemetry-refresh" onClick={() => { setDraft(''); setSearch('') }}>Clear search</button>}
      <RefreshButton loading={loading} onClick={reload} />
    </form>
    <p className="chart-note">Search matches the text as written, ignoring case, within the last 6 hours at most.</p>
    {problem && <div className="notice error" role="status">{problem}</div>}
    {!data && !problem && <p role="status">Loading logs…</p>}
    {data && <>
      <TimeChart spec={volumeChart} grid={data} series={volume} unavailable={!!data.volume_error} refreshing={loading} />
      {data.lines.length === 0 ? <p className="chart-empty">No log lines match.</p> :
        <ol className={`log-lines${loading ? ' refreshing' : ''}`} aria-label="Log lines, newest first">{data.lines.map((line, i) => {
          const origin = [line.namespace, line.pod, line.container].filter(Boolean).join('/')
          return <li key={`${i}:${line.time}`}>
            <div className="log-meta"><time dateTime={line.time}>{new Date(line.time).toLocaleString()}</time>{line.source && <span>{sourceNames.get(line.source) ?? line.source}</span>}{origin && <span>{origin}</span>}</div>
            <p className="log-message">{line.message}{line.truncated && <span className="muted"> … (shortened)</span>}</p>
          </li>
        })}</ol>}
      {data.limit_reached && <p className="chart-note">Showing the newest {data.lines.length} lines. Narrow the time range, source or search to see older lines.</p>}
    </>}
  </section>
}

function Sparkline({ values, max, label }: { values: (number | null)[]; max?: number; label: string }) {
  const top = max ?? Math.max(peak(values) ?? 0, Number.EPSILON)
  const segments: string[] = []
  let current: string[] = []
  values.forEach((v, i) => {
    if (v == null) { if (current.length > 1) segments.push(current.join(' ')); current = []; return }
    current.push(`${((i / Math.max(1, values.length - 1)) * 100).toFixed(2)},${(23 - Math.min(1, Math.max(0, v / top)) * 22).toFixed(2)}`)
  })
  if (current.length > 1) segments.push(current.join(' '))
  return <svg className="sparkline" viewBox="0 0 100 24" preserveAspectRatio="none" role="img" aria-label={label}>
    {segments.map((points, i) => <polyline key={i} points={points} fill="none" stroke={slots[0]} strokeWidth="1.5" strokeLinejoin="round" strokeLinecap="round" vectorEffect="non-scaling-stroke" />)}
  </svg>
}

export function FleetTelemetry({ session, address, machines, authorityFailure }: { session: Session; address: string; machines: { node_id: string; hostname: string }[]; authorityFailure?: Authority }) {
  const [range, setRange] = useState('6h')
  const path = `/api/machines/telemetry?${new URLSearchParams({ orchestrator_address: address, range })}`
  const { data, problem, loading, reload } = useTelemetry<FleetView>(session, path, authorityFailure)
  const names = new Map(machines.map(m => [m.node_id, m.hostname]))
  const series = (panel: string, node: string) =>
    data?.panels.find(p => p.id === panel)?.series?.find(s => s.labels.node_id === node)?.values ?? []
  const failed = (panel: string) => !!data?.panels.find(p => p.id === panel)?.error
  // A machine with no report in the last 7 days counts as silent.
  const isSilent = (m: FleetMachine) => m.last_seen_seconds == null || m.last_seen_seconds >= silentAfterSeconds
  const silentCount = data?.machines.filter(isSilent).length ?? 0
  // Totals cover the machines that reported the counter, and say how many did not.
  const total = (field: 'restarts_1h' | 'oom_kills_1h') => {
    if (!data || data.snapshot_error) return null
    const known = data.machines.map(m => m[field]).filter((v): v is number => v != null)
    if (known.length === 0 && data.machines.length > 0) return null
    return { sum: known.reduce((a, b) => a + b, 0), missing: data.machines.length - known.length }
  }
  const totalCell = (field: 'restarts_1h' | 'oom_kills_1h') => {
    const t = total(field)
    return <>{formatValue(t?.sum ?? null, 'number')}{!!t?.missing && <span className="fleet-stat-note">{t.missing} {t.missing === 1 ? 'machine' : 'machines'} without data</span>}</>
  }
  const rangeName = metricRanges.find(([v]) => v === range)?.[1].toLowerCase() ?? range
  return <div className="telemetry fleet-telemetry">
    <div className="telemetry-filters">
      <RangePicker value={range} onChange={setRange} options={metricRanges} />
      <RefreshButton loading={loading} onClick={reload} />
    </div>
    {problem && <div className="notice error" role="status">{problem}</div>}
    {!data && !problem && <p role="status">Loading fleet metrics…</p>}
    {data && <>
      <dl className={`fleet-stats${loading ? ' refreshing' : ''}`}>
        <div><dt>Reporting</dt><dd>{data.snapshot_error ? '—' : `${data.machines.length - silentCount} of ${data.machines.length}`}</dd></div>
        <div><dt>Silent for 5 minutes or more</dt><dd>{data.snapshot_error ? '—' : silentCount}</dd></div>
        <div><dt>Container restarts, last hour</dt><dd>{totalCell('restarts_1h')}</dd></div>
        <div><dt>OOM kills, last hour</dt><dd>{totalCell('oom_kills_1h')}</dd></div>
      </dl>
      {data.snapshot_error && <p className="chart-note">Report times and counts are unavailable right now.</p>}
      {data.machines_truncated && <p className="chart-note">Showing the 100 newest machines.</p>}
      {data.machines.length === 0 ? <p className="chart-empty">No machines enrolled.</p> :
        <div className={`table-scroll${loading ? ' refreshing' : ''}`}><table className="fleet-table">
          <thead><tr><th>MACHINE</th><th>LAST REPORT</th><th>CPU</th><th>MEMORY</th><th>ROOT DISK</th><th>NETWORK NOW</th><th>RESTARTS (1H)</th><th>OOM KILLS (1H)</th></tr></thead>
          <tbody>{data.machines.map(m => {
            const name = names.get(m.node_id) ?? m.node_id
            const silent = !data.snapshot_error && isSilent(m)
            const snapshot = (value: number | null) => data.snapshot_error ? 'Unavailable' : formatValue(value, 'number')
            const usage = (panel: string, title: string) => {
              const values = series(panel, m.node_id)
              return <td>{failed(panel) ? 'Unavailable' : values.some(v => v != null) ? <div className="fleet-usage"><Sparkline values={values} max={1} label={`${title} on ${name} over the ${rangeName}`} /><span>{formatValue(latest(values), 'percent')}</span></div> : '—'}</td>
            }
            return <tr key={m.node_id}>
              <td><strong>{name}</strong><code>{m.node_id}</code></td>
              <td>{data.snapshot_error ? 'Unavailable' : silent ? <span className="fleet-silent"><CircleAlert size={13} aria-hidden="true" />Silent · {ago(m.last_seen_seconds)}</span> : ago(m.last_seen_seconds)}</td>
              {usage('cpu', 'CPU used')}{usage('memory', 'Memory used')}{usage('disk', 'Root disk used')}
              <td>{data.snapshot_error ? 'Unavailable' : m.network_in_bytes_per_second == null && m.network_out_bytes_per_second == null ? '—' : `In ${formatValue(m.network_in_bytes_per_second, 'bytesPerSecond')} · Out ${formatValue(m.network_out_bytes_per_second, 'bytesPerSecond')}`}</td>
              <td>{snapshot(m.restarts_1h)}</td>
              <td>{snapshot(m.oom_kills_1h)}</td>
            </tr>
          })}</tbody>
        </table></div>}
    </>}
  </div>
}
