import { lazy } from 'react'

// The telemetry views, with uPlot, load only when one of them first renders.
export const MachineTelemetry = lazy(() => import('./telemetry').then(module => ({ default: module.MachineTelemetry })))
export const FleetTelemetry = lazy(() => import('./telemetry').then(module => ({ default: module.FleetTelemetry })))
