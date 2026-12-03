import type { Session } from '@supabase/supabase-js'

// Deployed builds call the API origin directly (see production.env). Local
// development leaves it empty so the Vite proxy serves /api on the same origin.
const apiBase = (import.meta.env.VITE_CONTROLCENTER_API_URL ?? '').replace(/\/$/, '')

export function apiURL(path: string) {
  return apiBase + path
}

// Deployed builds allow only their own API, secrets and Supabase origins
// (security-headers.ts). Refuse configuration naming another origin rather
// than fail later on requests the browser blocks.
export function allowedOrigin(url: string, service: string) {
  if (__CONTROLCENTER_CONNECT_SRC__.length === 0) return url
  let origin = ''
  try { origin = new URL(url).origin } catch { /* reported below */ }
  if (!__CONTROLCENTER_CONNECT_SRC__.includes(origin)) throw new Error(`This console build does not allow the ${service} at ${origin || url}. Deploy a console built for this Control Center.`)
  return url
}

export class APIError extends Error {
  constructor(public status: number, message: string, public code = "", public fields: {path: string; code: string; message: string}[] = []) { super(message) }
}

export async function api<T>(session: Session, path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers)
  headers.set('Authorization', `Bearer ${session.access_token}`)
  const response = await fetch(apiURL(path), { ...options, headers, cache: 'no-store', credentials: 'omit' })
  if (response.status === 204) return undefined as T
  let body
  try { body = await response.json() }
  catch (error) { if (response.ok) throw error }
  if (!response.ok) throw new APIError(response.status, typeof body?.error === 'string' ? body.error : 'The request failed. Please try again.', typeof body?.code === 'string' ? body.code : '', Array.isArray(body?.fields) ? body.fields : [])
  return body as T
}
