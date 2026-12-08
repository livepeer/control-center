// The dashboards Grafana is provisioned with (deploy/grafana/dashboards).
export type GrafanaDashboard = 'lp-fleet' | 'lp-machine' | 'lp-logs' | 'lp-apps'

// dashboardURL is the address of one dashboard on the Grafana at base with its
// variables filled in, or null when the deployment names no Grafana.
export function dashboardURL(base: string | undefined, dashboard: GrafanaDashboard, variables: Record<string, string>) {
  const origin = (base ?? '').trim().replace(/\/+$/, '')
  if (!origin) return null
  const query = new URLSearchParams()
  for (const [name, value] of Object.entries(variables)) query.set(`var-${name}`, value)
  return `${origin}/d/${dashboard}?${query}`
}

// VITE_CONTROLCENTER_GRAFANA_URL is set for a deployment whose Grafana signs
// people in with their console account. Without it the console shows no
// Grafana links.
export function grafanaDashboard(dashboard: GrafanaDashboard, variables: Record<string, string>) {
  return dashboardURL(import.meta.env?.VITE_CONTROLCENTER_GRAFANA_URL, dashboard, variables)
}
