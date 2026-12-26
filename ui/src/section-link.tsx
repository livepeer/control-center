import { useEffect, useRef, useState, type ComponentProps, type MouseEvent, type ReactNode, type RefObject } from 'react'
import { Check, Link } from 'lucide-react'

// The console's main areas, by the URL fragment that opens each. People share
// these links, so a fragment must keep its meaning when the page changes.
const sections = {
  members: 'Members',
  connect: 'Connect a machine',
  machines: 'Your machines',
  'fleet-metrics': 'Fleet metrics',
  secrets: 'Secrets and app access',
  'administration-title': 'Administration',
  'catalog-title': 'App catalog',
  'machine-fleet': 'Machine fleet',
  mcp: 'Connect to MCP',
} as const
type SectionID = keyof typeof sections

// Fragments that led to a section before, which people may have kept.
const renamed: Record<string, SectionID> = { '#connect-title': 'connect', '#machines-title': 'machines' }
function renameFragment() {
  if (Object.hasOwn(renamed, window.location.hash)) window.history.replaceState(window.history.state, '', `#${renamed[window.location.hash]}`)
}
renameFragment()
window.addEventListener('hashchange', renameFragment, { capture: true })

/** The URL's fragment if it names a section, and '' for any other, such as an invitation's token. */
export function sectionFragment(fragment: string) {
  return fragment.startsWith('#') && Object.hasOwn(sections, fragment.slice(1)) ? fragment : ''
}

// Whether the person is where they want to be: they followed the link in the
// URL, or did something else first. A section that mounts after that, such as
// one that loads late or comes with another orchestrator, must not take the
// focus from what they are doing.
let settled = false
export function awaitSection() { settled = false }
for (const type of ['wheel', 'pointerdown', 'keydown']) {
  window.addEventListener(type, event => {
    // Such as to switch to another window while the page loads.
    if (event instanceof KeyboardEvent && ['Alt', 'Control', 'Meta', 'Shift'].includes(event.key)) return
    settled = true
  }, { capture: true, passive: true })
}
window.addEventListener('hashchange', awaitSection, { capture: true })

// The sections that show the selected orchestrator. A link to one of them that
// names an orchestrator the person does not have must not open their own.
const ofOrchestrator = ['#members', '#connect', '#machines', '#fleet-metrics', '#secrets']
export function settleOrchestratorSection() { if (ofOrchestrator.includes(window.location.hash)) settled = true }

// Following a link whose fragment the URL already has changes nothing in it.
const followAgain = 'section-link'

// Takes the person to a section when the URL names it: on arrival, once the
// section is there, and when the fragment changes.
function useSection<T extends HTMLElement>(id: SectionID): RefObject<T | null> {
  const target = useRef<T>(null)
  useEffect(() => {
    let stop: (() => void) | undefined
    const follow = () => {
      stop?.()
      stop = undefined
      const section = target.current
      if (!section || window.location.hash !== `#${id}` || settled) return
      settled = true
      if (section instanceof HTMLDetailsElement) section.open = true
      const heading = section instanceof HTMLDetailsElement ? section.querySelector('summary')! : section
      heading.focus({ preventScroll: true })
      heading.scrollIntoView({ behavior: 'instant' })
      // What is above the section can still load and push it out of view. Hold
      // it there until the person does something.
      const observer = new ResizeObserver(() => {
        const bounds = heading.getBoundingClientRect()
        if (bounds.top < 0 || bounds.bottom > window.innerHeight) heading.scrollIntoView({ behavior: 'instant' })
      })
      const events = new AbortController()
      const release = () => { observer.disconnect(); events.abort() }
      stop = release
      heading.addEventListener('blur', release, { signal: events.signal })
      for (const event of ['wheel', 'pointerdown', 'keydown']) {
        window.addEventListener(event, release, { capture: true, passive: true, signal: events.signal })
      }
      observer.observe(document.body)
    }
    follow()
    window.addEventListener('hashchange', follow)
    window.addEventListener(followAgain, follow)
    return () => { window.removeEventListener('hashchange', follow); window.removeEventListener(followAgain, follow); stop?.() }
  }, [id])
  return target
}

// A link to a section, which also copies its address.
function SectionLink({ id }: { id: SectionID }) {
  const [copied, setCopied] = useState(false)
  const timer = useRef<number>(undefined)
  useEffect(() => () => window.clearTimeout(timer.current), [])
  async function copy(event: MouseEvent<HTMLAnchorElement>) {
    // Leave "open in a new tab" and the like to the browser.
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return
    // After the browser's own move to the fragment, which takes the focus.
    if (window.location.hash === `#${id}`) window.setTimeout(() => { awaitSection(); window.dispatchEvent(new Event(followAgain)) })
    const link = new URL(event.currentTarget.href)
    // An invitation is for one person.
    if (link.pathname === '/invite') link.pathname = '/'
    try {
      await navigator.clipboard.writeText(link.href)
      setCopied(true)
      window.clearTimeout(timer.current)
      timer.current = window.setTimeout(() => setCopied(false), 2500)
    } catch { /* The address bar has the link. */ }
  }
  const label = copied ? 'Link copied' : `Copy link to ${sections[id]}`
  return <a className="section-link" href={`#${id}`} aria-label={label} title={label} onClick={copy}>
    {copied ? <Check size={14} aria-hidden="true" /> : <Link size={14} aria-hidden="true" />}
  </a>
}

/** The heading of a main area, with the link to it. */
export function SectionHeading({ id, level: Heading, children }: { id: SectionID; level: 'h2' | 'h3'; children: ReactNode }) {
  const heading = useSection<HTMLHeadingElement>(id)
  return <div className="section-title"><Heading id={id} ref={heading} tabIndex={-1}>{children}</Heading><SectionLink id={id} /></div>
}

/** A main area that opens and closes, with the link to it. The link opens it. */
export function SectionDetails({ id, summary, children, ...details }: { id: SectionID; summary: string } & ComponentProps<'details'>) {
  const panel = useSection<HTMLDetailsElement>(id)
  return <details {...details} id={id} ref={panel}><summary aria-label={summary}>{summary}<SectionLink id={id} /></summary>{children}</details>
}
