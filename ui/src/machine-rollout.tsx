import { useEffect, useRef, useState } from 'react'

// checked is whether Control Center has compared the machines with its release
// since it started. Until then their states are those of the release before.
export type MachineRollout = { mode: 'automatic' | 'staged'; revision: string; checked: boolean }
export type MachineUpdate = { state: string; reason?: string; since?: string }
export type RolloutNotice = { kind: 'error' | 'success'; text: string }
type RolloutMachine = { node_id: string; hostname: string; terminal?: boolean; created_at: string; report_state?: string; update?: MachineUpdate }

const states = new Map([['current', 'Up to date'], ['waiting', 'Waiting'], ['admitted', 'Admitted'], ['paused', 'Paused'], ['updating', 'Updating'], ['unverified', 'Unverified']])
const reasons = new Map([['drain_pending', 'Draining'], ['drain_timeout', 'Drain ran out of time'], ['rollout_pending', 'Installing'], ['onchain_startup_pending', 'Node is starting'], ['lifecycle_observation_failed', 'Not reporting']])
const stateOf = (update: MachineUpdate) => states.has(update.state) ? update.state : 'unverified'
const machinesText = (n: number) => `${n} ${n === 1 ? 'machine' : 'machines'}`

export const canUpdate = (machine: RolloutMachine) => !machine.terminal && machine.update?.state === 'waiting'

function startText(since: string | undefined) {
  const start = new Date(since ?? NaN)
  if (Number.isNaN(start.getTime())) return ''
  const time = start.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
  const today = start.toDateString() === new Date().toDateString()
  return `Drain started ${today ? '' : `${start.toLocaleDateString([], { day: 'numeric', month: 'short' })}, `}${time}`
}

export function MachineUpdateState({ update }: { update?: MachineUpdate }) {
  if (!update) return <>—</>
  const state = stateOf(update), started = startText(update.since)
  return <span className={`machine-update ${state}`}>
    {states.get(state)}
    {state === 'updating' && <><small>{(update.reason && reasons.get(update.reason)) || 'In progress'}</small>{started && <small>{started}</small>}</>}
  </span>
}

type Props = {
  rollout: MachineRollout
  machines: RolloutMachine[]
  selected: string[]
  select: (nodes: string[]) => void
  busy: boolean
  notice: RolloutNotice | null
  act: (action: 'admit' | 'pause' | 'resume', body: { revision: string; node_ids?: string[] }, done: string) => void
}

/**
 * How far a release has reached the machines, and the actions of a staged
 * rollout. Only "Update selected" updates machines, and only those ticked in
 * the list: the list changes by itself, and so would any other group.
 */
export function MachineRolloutPanel({ rollout, machines, selected, select, busy, notice, act }: Props) {
  const [size, setSize] = useState('5')
  const status = useRef<HTMLDivElement>(null)
  const acted = useRef(false)
  // The button that the person used is disabled now, which drops the keyboard's
  // place. A notice that they did not cause leaves the focus alone.
  useEffect(() => {
    if (!notice || !acted.current) return
    acted.current = false
    if (document.activeElement === document.body) status.current?.focus({ preventScroll: true })
  }, [notice])
  const active = machines.filter(machine => !machine.terminal && machine.update)
  if (rollout.mode !== 'staged' || !active.length) return null
  const { revision, checked } = rollout
  const run: Props['act'] = (...request) => { acted.current = true; act(...request) }
  const count = (state: string) => active.filter(machine => stateOf(machine.update!) === state).length
  const paused = count('paused') > 0, finished = count('current') === active.length
  // Machines that do not report could not start, so a group leaves them out.
  const reporting = active.filter(machine => canUpdate(machine) && machine.report_state === 'observed')
  const silent = count('waiting') - reporting.length
  const wanted = Number(size), next = reporting.slice(0, Number.isInteger(wanted) && wanted > 0 ? wanted : 0)
  return <section className="machine-rollout" aria-labelledby="machine-rollout">
    <h4 id="machine-rollout">Machine updates <code>{revision.slice(0, 12)}</code></h4>
    <p>{!checked ? 'Control Center started recently and is still comparing the machines with this release.'
      : finished ? 'Every machine runs this release.'
      : 'Machines keep working on their previous release until you update them. Start with a few, check them, then update the others.'}</p>
    {checked && <dl className="rollout-counts">{[...states].map(([state, label]) => count(state) > 0 && <div key={state}><dt>{label}</dt><dd>{count(state)}</dd></div>)}</dl>}
    {checked && !finished && <>
      <div className="rollout-actions">
        <span className="rollout-next"><button className="button" type="button" disabled={busy || !next.length} onClick={() => select(next.map(machine => machine.node_id))}>Select next</button>
          <input type="number" min={1} aria-label="Machines to select" value={size} onChange={event => setSize(event.target.value)} onWheel={event => event.currentTarget.blur()} /></span>
        <button className="button lime" type="button" disabled={busy || paused || !selected.length} onClick={() => run('admit', { revision, node_ids: selected }, `${machinesText(selected.length)} will drain and update.`)}>Update selected ({selected.length})</button>
        {/* Both stay in place, so that a second click on one never meets the other. */}
        <button className="button" type="button" disabled={busy || paused || !count('admitted')} onClick={() => run('pause', { revision }, 'Paused. No further machine will start to update.')}>Pause</button>
        <button className="button" type="button" disabled={busy || !paused} onClick={() => run('resume', { revision }, 'Resumed. Machines that were admitted to this release will drain and update.')}>Resume</button>
      </div>
      <p>{paused ? 'The rollout is paused. Machines that already update will finish.' : 'An update drains the machine and stops its apps while it installs. Open sessions can prolong the drain for hours. Pause takes back machines that have not started.'}{silent > 0 && ` ${machinesText(silent)} waiting did not report recently.`}</p>
    </>}
    {/* Below the buttons, so that it does not move them under the pointer. */}
    <div ref={status} tabIndex={-1} aria-live="polite">{notice && <p className={`notice ${notice.kind}`} role={notice.kind === 'error' ? 'alert' : undefined}>{notice.text}</p>}</div>
  </section>
}
