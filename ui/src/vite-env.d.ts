/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** API origin for deployed builds; empty uses same-origin /api through the Vite proxy. */
  readonly VITE_CONTROLCENTER_API_URL?: string
  /** Grafana origin, for a deployment whose Grafana signs people in with their console account. */
  readonly VITE_CONTROLCENTER_GRAFANA_URL?: string
}

/** Origins this build's Content-Security-Policy allows the console to fetch; empty in development. */
declare const __CONTROLCENTER_CONNECT_SRC__: string[]

interface ImportMeta {
  readonly env: ImportMetaEnv
}
