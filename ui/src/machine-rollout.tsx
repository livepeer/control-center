import { useState } from 'react'

export type MachineRollout = { mode: 'automatic' | 'staged'; revision: string }
export type MachineUpdate = { state: string; reason?: string; since?: string }
type RolloutMachine = { node_id: string; hostname: string; terminal?: boolean; created_at: string; report_state?: string; update?: MachineUpdate }

const states = new Map([['current', 'Up to date'], ['waiting', 'Waiting'], ['admitted', 'Admitted'], ['paused', 'Paused'], ['updating', 'Updating'], ['unverified', 'Unverified']])
const reasons = new Map([['drain_pending', 'Draining'], ['drain_timeout', 'The drain ran out of time'], ['rollout_pending', 'Installing'], ['app_cleanup_pending', 'Removing apps'], ['onchain_startup_pending', 'Node is starting']])

export const canUpdate = (machine: RolloutMachine) => !machine.terminal && machine.update?.state === 'waiting'

export function MachineUpdateState({ update }: { update?: MachineUpdate }) {
  if (!update) return <>—</>
  const since = update.since && new Date(update.since)
  return <span className={`machine-update ${states.has(update.state) ? update.state : 'unverified'}`}>
    {states.get(update.state) ?? 'Unverified'}
    {update.state === 'updating' && <small>{(update.reason && reasons.get(update.reason)) || 'In progress'}{since && !Number.isNaN(since.getTime()) && ` since ${since.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`}</small>}
  </span>
}

type Props = {
  rollout: MachineRollout
  machines: RolloutMachine[]
  selected: string[]
  busy: boolean
  act: (action: 'admit' | 'pause' | 'resume', body: { revision: string; node_ids?: string[] }, done: string) => void
}

/** How far a release has reached the machines, and the actions of a staged rollout. */
export function MachineRolloutPanel({ rollout, machines, selected, busy, act }: Props) {
  const [size, setSize] = useState('5')
  const active = machines.filter(machine => !machine.terminal && machine.update)
  const count = (state: string) => active.filter(machine => machine.update!.state === state).length
  if (rollout.mode !== 'staged' || !active.length) return null
  const { revision } = rollout
  const waiting = active.filter(canUpdate), paused = count('paused') > 0
  // Machines that do not report could not start, so a group leaves them out.
  const reporting = waiting.filter(machine => machine.report_state === 'observed').sort((a, b) => a.created_at.localeCompare(b.created_at))
  const wanted = Number(size), next = reporting.slice(0, Number.isInteger(wanted) && wanted > 0 ? wanted : 0)
  const machinesText = (n: number) => `${n} ${n === 1 ? 'machine' : 'machines'}`
  const admit = (nodes: string[]) => act('admit', { revision, node_ids: nodes }, `${machinesText(nodes.length)} will drain and update.`)
  const finished = count('current') === active.length
  return <section className="machine-rollout" aria-labelledby="machine-rollout">
    <h4 id="machine-rollout">Machine updates</h4>
    <p className="muted">{finished ? 'Every machine runs this release.' : 'Machines keep working on their previous release until you update them. Start with a few, check them, then update the others.'}</p>
    <dl className="rollout-counts">{[...states].map(([state, label]) => count(state) > 0 && <div key={state}><dt>{label}</dt><dd>{count(state)}</dd></div>)}</dl>
    {!finished && <div className="rollout-actions">
      <button className="button lime" disabled={busy || paused || !selected.length} onClick={() => admit(selected)}>Update selected{selected.length > 0 && ` (${selected.length})`}</button>
      <span className="rollout-next"><button className="button" disabled={busy || paused || !next.length} onClick={() => admit(next.map(machine => machine.node_id))}>Update next</button>
        <input type="number" min={1} max={Math.max(1, reporting.length)} aria-label="Machines in the next group" value={size} onChange={event => setSize(event.target.value)} /></span>
      {paused
        ? <button className="button" disabled={busy} onClick={() => act('resume', { revision }, 'The rollout goes on.')}>Resume</button>
        : <button className="button" disabled={busy || !count('admitted')} onClick={() => act('pause', { revision }, 'No further machine will start to update.')}>Pause</button>}
    </div>}
    {!finished && <p className="table-note">{paused ? 'Paused: machines that already update will finish.' : 'An update drains the machine and stops its apps for a few minutes. Pause takes back machines that have not started.'}{waiting.length > reporting.length && ` ${machinesText(waiting.length - reporting.length)} waiting did not report recently.`}</p>}
  </section>
}
