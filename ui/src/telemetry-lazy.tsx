import { Component, lazy, type ComponentProps, type ReactNode } from 'react'

// The telemetry views, with uPlot, load only when one of them first renders.
const LazyMachineTelemetry = lazy(() => import('./telemetry').then(module => ({ default: module.MachineTelemetry })))
const LazyFleetTelemetry = lazy(() => import('./telemetry').then(module => ({ default: module.FleetTelemetry })))
const LazyFleetPerformance = lazy(() => import('./performance').then(module => ({ default: module.FleetPerformance })))

// A failed download or render stays inside the telemetry view instead of
// unmounting the console. React keeps a failed lazy import failed, so the
// message asks for a reload.
class TelemetryBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false }

  static getDerivedStateFromError() {
    return { failed: true }
  }

  render() {
    return this.state.failed
      ? <div className="notice error" role="status">Metrics and logs could not be shown. Reload the page to try again.</div>
      : this.props.children
  }
}

export function MachineTelemetry(props: ComponentProps<typeof LazyMachineTelemetry>) {
  return <TelemetryBoundary><LazyMachineTelemetry {...props} /></TelemetryBoundary>
}

export function FleetTelemetry(props: ComponentProps<typeof LazyFleetTelemetry>) {
  return <TelemetryBoundary><LazyFleetTelemetry {...props} /></TelemetryBoundary>
}

export function FleetPerformance(props: ComponentProps<typeof LazyFleetPerformance>) {
  return <TelemetryBoundary><LazyFleetPerformance {...props} /></TelemetryBoundary>
}
