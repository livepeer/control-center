import { enrollmentToken } from './secrets-fixture'
import { test, expect } from './fixtures'
import type { Page, Route } from '@playwright/test'
import { createHash, generateKeyPairSync, sign } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { uiOrigin } from './ui-origin'

const a = '0x1111111111111111111111111111111111111111'
const b = '0x2222222222222222222222222222222222222222'
const blocklist = '/admin/orchestrators/blocklist'
const user = '11111111-1111-4111-8111-111111111111'
const otherUser = '22222222-2222-4222-8222-222222222222'
const groups = [{ address: b, display_name: 'Beta' }, { address: a, display_name: 'Alpha' }]
const canonical = (v: unknown) => JSON.stringify(v).replace(/[<>&\u2028\u2029]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4,'0')}`)
const hash = (s: string) => createHash('sha256').update(s).digest('hex')
function session(id = user) {
  const exp = Math.floor(Date.now()/1000)+3600
  return { access_token: `e30.${Buffer.from(JSON.stringify({sub:id,exp})).toString('base64url')}.fixture`, refresh_token:'fixture',token_type:'bearer',expires_at:exp,expires_in:3600,user:{id,email:`${id}@example.invalid`,aud:'authenticated',role:'authenticated',app_metadata:{},user_metadata:{},created_at:'2026-11-06T00:00:00Z'} }
}
function machine(address: string) { return { node_id:address,hostname:address===a?'alpha-machine':'beta-machine',created_at:'2026-11-06T00:00:00Z',last_config_fetch_at:null } }

async function setup(page: Page, { empty = false, admin = false, hold = false, setupFailure = 0, mode = 'offchain', inactive = false, path = '/' } = {}) {
  const state = { setupFailure, controlGrants:0, membershipTokens:[] as string[], holdPolicy:false, heldPolicy:null as Route|null, groups:empty?[]:groups, fail:false, denied:new Set<string>(),hold,held:[] as Route[],reserve:null as Route|null,completeReserve:null as (()=>Promise<void>)|null,holdReserve:false,wraps:[] as string[],policies:[] as string[], challengeRequests:0, claims:[] as Record<string,string>[] }
  await page.addInitScript(saved => {
    localStorage.setItem('sb-auth-auth-token',JSON.stringify(saved))
    // Exercise responses that have already escaped transport cancellation.
    const original=window.fetch.bind(window)
    window.fetch=(input,options)=>original(input,{...options,signal:undefined})
  },session())
  await page.route('http://auth.test/**',route=>route.fulfill({json:session().user,headers:{'Access-Control-Allow-Origin':'*'}}))
  await page.route('**/api/**',route=>{
    const req=route.request(),url=new URL(req.url()),path=url.pathname,address=url.searchParams.get('orchestrator_address')??''
    if(path==='/api/config')return route.fulfill({json:{supabase_url:'http://auth.test',supabase_publishable_key:'fixture'}})
    if(path==='/api/orchestrators/challenge') {state.challengeRequests++;return route.fulfill(inactive?{status:403,json:{error:'Orchestrator is not active on chain.'}}:{json:{challenge:'header.payload.signature',expires_at:new Date(Date.now()+3600000).toISOString()}})}
    if(path==='/api/orchestrators'&&req.method()==='POST') {const body=req.postDataJSON() as Record<string,string>;state.claims.push(body);const claimed=(body.address||'0x0000000000000000000000000000000000000000').toLowerCase();state.groups=[...state.groups,{address:claimed,display_name:''}];return route.fulfill({status:201,json:{address:claimed}})}
    if(path==='/api/orchestrators'){state.membershipTokens.push(req.headers().authorization);return route.fulfill(state.fail?{status:503,json:{error:'Membership service unavailable.'}}:{json:{orchestrators:state.groups}})}
    if(path==='/api/operator/config')return route.fulfill({json:{public_api_url:'https://api.example',mode,secrets_url:'https://secrets.test'}})
    if(path==='/api/me')return route.fulfill({json:{user_id:user,is_admin:admin}})
    if(path==='/api/admin/overview')return route.fulfill({json:{user_id:req.headers().authorization===`Bearer ${session(otherUser).access_token}`?otherUser:user,is_admin:admin,administrators:[],machines:[]}})
    if(path.startsWith('/api/admin/'))return route.fulfill({json:{administrators:[],machines:[],apps:[]}})
    if(path==='/api/bootstrap-token'){
      state.controlGrants++
      const target=req.postDataJSON()?.orchestrator_address
      if(state.hold&&target===a){state.held.push(route);return}
      return route.fulfill({json:{token:`control-${target}`,expires_at:new Date(Date.now()+3600000).toISOString()}})
    }
    if(path==='/api/machines'){
      if(state.denied.has(address))return route.fulfill({status:403,json:{error:'Orchestrator access is required.'}})
      if(state.hold&&address===a){state.held.push(route);return}
      return route.fulfill({json:{machines:[machine(address)]}})
    }
    if(path==='/api/operator/apps')return route.fulfill({json:{apps:[{name:'provider',denied:false,generation:0,secrets:[{name:'API_TOKEN',secret:'lp-app-provider',key:'token'}]}]}})
    if(path.endsWith('/policy')){state.policies.push(address);if(state.holdPolicy){state.heldPolicy=route;return};return route.fulfill({json:{generation:1}})}
    return route.fulfill({status:404,json:{error:'Unexpected route'}})
  })
  const identity=generateKeyPairSync('ed25519'),encryption=generateKeyPairSync('x25519')
  const service={origin:'https://secrets.test',public_key:identity.publicKey.export({type:'spki',format:'der'}).subarray(-32).toString('base64')}
  await page.route('https://secrets.test/**',route=>{
    const req=route.request(),url=new URL(req.url()),address=url.searchParams.get('orchestrator_address')!
    const headers={'Access-Control-Allow-Origin':uiOrigin,'Access-Control-Allow-Headers':'authorization,content-type','Access-Control-Allow-Methods':'GET,POST,PUT,DELETE,OPTIONS','Access-Control-Expose-Headers':'X-Livepeer-Service-Signature'}
    if(req.method()==='OPTIONS')return route.fulfill({status:204,headers})
    const reply=(body:unknown,status=200)=>{
      const raw=JSON.stringify(body),digest=hash(canonical([req.method(),url.pathname+url.search,hash(req.postData()||'')]))
      const proof=JSON.stringify(['lpcc-secrets-response-v1',service.origin,digest,hash(req.headers().authorization||''),status,hash(raw)])
      return route.fulfill({status,body:raw,contentType:'application/json',headers:{...headers,'X-Livepeer-Service-Signature':sign(null,Buffer.from(proof),identity.privateKey).toString('base64')}})
    }
    if(url.pathname==='/v1/enrollment-grants'&&state.setupFailure)return reply({code:state.setupFailure===403?'orchestrator_access_required':'authentication_required'},state.setupFailure)
    if(url.pathname==='/v1/enrollment-grants')return reply({token:`setup-${address}`,expires_at:new Date(Date.now()+3600000).toISOString(),service})
    if(url.pathname==='/v1/secrets')return reply({secrets:[]})
    if(url.pathname==='/v1/secrets/reserve'&&state.holdReserve){state.reserve=route;state.completeReserve=()=>reply({orchestrator_address:address,secret_id:'reserved-old-scope',name:'lp-app-provider',key:'token',version_id:'old-version',revision:1});return}
    state.wraps.push(url.pathname)
    if(url.pathname==='/v1/encryption-key')return reply({public_key:encryption.publicKey.export({type:'spki',format:'der'}).subarray(-32).toString('base64')})
    if(url.pathname.endsWith('/wrap'))return reply({wrapped_key:'vault:v1:fixture'})
    return reply({revision:2})
  })
  await page.goto(path)
  return state
}

test('switching scopes enrollment and inventory and ignores old responses',async({page})=>{
  const state=await setup(page,{hold:true})
  const selector=page.getByRole('combobox',{name:'Orchestrator'})
  await expect(selector).toHaveValue(a)
  await expect.poll(()=>state.held.length).toBe(2)
  await selector.selectOption(b)
  await expect(page.getByLabel('Bootstrap command')).toContainText(enrollmentToken(`control-${b}`,`setup-${b}`))
  await expect(page.getByText('beta-machine',{exact:true})).toBeVisible()
  for(const route of state.held){
    const body=new URL(route.request().url()).pathname==='/api/machines'?{machines:[machine(a)]}:{token:'obsolete-alpha-command',expires_at:new Date(Date.now()+3600000).toISOString()}
    await route.fulfill({json:body})
  }
  await expect(page.getByText('alpha-machine',{exact:true})).toHaveCount(0)
  await expect(page.getByLabel('Bootstrap command')).toContainText(enrollmentToken(`control-${b}`,`setup-${b}`))
  state.hold=false
  await page.reload()
  await expect(selector).toHaveValue(b)
  await expect(page.getByLabel('Bootstrap command')).toContainText(enrollmentToken(`control-${b}`,`setup-${b}`))
})

test('no membership hides scoped content while global Administration remains available',async({page})=>{
  const state=await setup(page,{empty:true,admin:true})
  await expect(page.getByText('No orchestrators are linked to your account.',{exact:false})).toBeVisible()
  await expect(page.getByLabel('Bootstrap command')).toHaveCount(0)
  await expect(page.getByRole('heading',{name:'Administration',exact:true})).toBeVisible()
  state.groups=groups
  await page.evaluate(()=>window.dispatchEvent(new Event('focus')))
  await expect(page.getByLabel('Bootstrap command')).toContainText(enrollmentToken(`control-${a}`,`setup-${a}`))
})

test('administrators block and unblock from a dedicated page', async ({ page }) => {
  const state = await setup(page, { admin: true })
  const path = `/api${blocklist}`
  const unclaimed = '0x' + 'ab'.repeat(20)
  const blockedAt = '2026-11-06T00:00:00Z'
  let retired = false
  let blocks: { block_id: string; address: string; reason: string; blocked_by: string; blocked_by_email: string; blocked_at: string }[] = []
  const changes: { method: string; address: string; reason: string; block_id?: string }[] = []
  await page.route('**/api/admin/orchestrators', route => route.fulfill({ json: { orchestrators: groups.map(o => ({
    ...o, status: retired && o.address === b ? 'retired' : 'active', machine_count: 1,
    remaining_machines: retired && o.address === b ? 0 : 1,
  })) } }))
  await page.route(`**${path}`, route => route.fulfill({ json: { blocks } }))
  await page.route(`**${path}/*`, route => {
    const request = route.request()
    const address = new URL(request.url()).pathname.split('/').pop()!
    const { reason, block_id } = request.postDataJSON()
    const method = request.method()
    changes.push({ method, address, reason, block_id })
    if (method === 'PUT') {
      blocks = [...blocks, { block_id: String(changes.length), address, reason, blocked_by: user, blocked_by_email: 'admin@example.invalid', blocked_at: blockedAt }]
      if (address === b) { retired = true; state.groups = state.groups.filter(o => o.address !== b) }
    } else if (blocks.some(block => block.address === address && block.block_id !== block_id)) {
      return route.fulfill({ status: 409, json: { code: 'orchestrator_block_changed', error: 'This address has a newer block.' } })
    } else blocks = blocks.filter(block => block.address !== address)
    return route.fulfill({ status: 204 })
  })

  await expect(page.getByRole('button', { name: 'Review block' })).toHaveCount(0)
  await page.getByRole('link', { name: 'Blocklist', exact: true }).click()
  await expect(page).toHaveURL(blocklist)
  await page.getByLabel('Active workspace').selectOption(b)
  await expect(page.getByLabel('Orchestrator address')).toHaveValue(b)
  await page.getByRole('button', { name: 'Review block' }).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog).toContainText('Active sessions can be interrupted.')
  await expect(dialog.getByRole('button', { name: 'Block orchestrator' })).toBeDisabled()
  await dialog.getByRole('button', { name: 'Cancel' }).click()
  expect(changes).toHaveLength(0)
  await page.getByRole('button', { name: 'Review block' }).click()
  await dialog.getByLabel('Reason').fill('Retire Beta now')
  await dialog.getByRole('button', { name: 'Block orchestrator' }).click()
  await expect(page.getByRole('listitem').filter({ hasText: b })).toContainText('Retire Beta now')
  await expect(page.getByText(/Blocked by admin@example.invalid/)).toBeVisible()
  await expect(page.locator('time')).toHaveAttribute('datetime', blockedAt)
  await expect(page.getByLabel('Active workspace').locator(`option[value="${b}"]`)).toHaveCount(0)

  await page.getByLabel('Orchestrator address').fill('0x' + 'AB'.repeat(20))
  await page.getByRole('button', { name: 'Review block' }).click()
  await dialog.getByLabel('Reason').fill('Prevent claim')
  await dialog.getByRole('button', { name: 'Block orchestrator' }).click()
  await page.getByRole('button', { name: `Unblock ${unclaimed}` }).click()
  await expect(dialog.getByRole('button', { name: 'Unblock orchestrator' })).toBeDisabled()
  blocks = blocks.map(block => block.address === unclaimed ? { ...block, block_id: '3', reason: 'Replacement block' } : block)
  await dialog.getByLabel('Reason').fill('Old confirmation')
  await dialog.getByRole('button', { name: 'Unblock orchestrator' }).click()
  await expect(page.getByRole('alert')).toContainText('This address has a newer block.')
  await expect(page.getByText('Replacement block')).toBeVisible()
  await page.getByRole('button', { name: `Unblock ${unclaimed}` }).click()
  await dialog.getByLabel('Reason').fill('Allow claim')
  await dialog.getByRole('button', { name: 'Unblock orchestrator' }).click()
  await expect(page.getByRole('button', { name: `Unblock ${unclaimed}` })).toHaveCount(0)
  expect(changes).toEqual([
    { method: 'PUT', address: b, reason: 'Retire Beta now' },
    { method: 'PUT', address: unclaimed, reason: 'Prevent claim' },
    { method: 'DELETE', address: unclaimed, reason: 'Old confirmation', block_id: '2' },
    { method: 'DELETE', address: unclaimed, reason: 'Allow claim', block_id: '3' },
  ])
  await page.setViewportSize({ width: 820, height: 1180 })
  let workspace: Route | undefined, config: Route | undefined
  let configRequests = 0
  state.hold = true
  await page.route('**/api/orchestrators', route => { workspace = route })
  await page.route('**/api/operator/config', route => {
    if (++configRequests === 1) return route.fallback()
    config = route
  })
  await page.route(url => url.pathname === '/api/operator/apps', route => route.fulfill({ json: { apps: Array.from({ length: 8 }, (_, n) => ({ name: `app-${n}`, denied: false, generation: 0, secrets: [] })) } }))
  await page.getByRole('link', { name: 'Back to Administration' }).click()
  await expect(page).toHaveURL('/#administration-title')
  const administration = page.getByRole('heading', { name: 'Administration', exact: true })
  await expect(administration).toBeFocused()
  await expect.poll(() => Boolean(workspace)).toBe(true)
  await workspace!.fulfill({ json: { orchestrators: state.groups } })
  await expect.poll(() => state.held.length).toBe(1)
  await expect(administration).toBeInViewport()
  state.hold = false
  await state.held[0].fulfill({ json: { machines: [machine(a)] } })
  await expect(page.getByText('alpha-machine', { exact: true })).toBeVisible()
  await expect.poll(() => Boolean(config)).toBe(true)
  await config!.fulfill({ json: { public_api_url: 'https://api.example', mode: 'offchain', secrets_url: 'https://secrets.test' } })
  await expect(page.getByRole('table', { name: 'App access' }).getByText('app-7', { exact: true })).toBeVisible()
  await expect(administration).toBeInViewport()
  await expect(page.getByRole('combobox', { name: 'Orchestrator' }).locator(`option[value="${b}"]`)).toHaveCount(0)
  await expect(page.getByRole('heading', { name: 'Orchestrator blocklist' })).toHaveCount(0)
})

test('direct blocklist access and open drafts respect administrator revocation', async ({ page }) => {
  await setup(page, { empty: true })
  await expect(page.getByRole('link', { name: 'Blocklist', exact: true })).toHaveCount(0)
  let allowed = false
  const forbidden = { status: 403, json: { error: 'Administrator access is required.' } }
  await page.route('**/api/admin/orchestrators', route => route.fulfill(allowed ? { json: { orchestrators: [] } } : forbidden))
  await page.route(`**/api${blocklist}`, route => route.fulfill(allowed ? { json: { blocks: [{ block_id: '1', address: b, reason: 'Private reason', blocked_by: user, blocked_at: '2026-11-06T00:00:00Z' }] } } : forbidden))
  await page.goto(blocklist)
  await expect(page.getByRole('alert')).toContainText('Administrator access is required.')
  await expect(page.getByLabel('Orchestrator address')).toHaveCount(0)
  allowed = true
  await page.getByRole('button', { name: 'Retry' }).click()
  await expect(page.getByText('Private reason')).toBeVisible()
  await page.getByRole('button', { name: `Unblock ${b}` }).click()
  await page.getByRole('dialog').getByLabel('Reason').fill('Open draft')
  allowed = false
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  await expect(page.getByRole('alert')).toContainText('Administrator access is required.')
  await expect(page.getByRole('dialog')).toHaveCount(0)
  await expect(page.getByText('Private reason')).toHaveCount(0)
  await expect(page.getByLabel('Orchestrator address')).toHaveCount(0)
})

test('blocklist mutations recheck access after token renewal or a lost response', async ({ page }) => {
  await setup(page, { admin: true })
  const path = `/api${blocklist}`
  const blockedAt = '2026-11-06T00:00:00Z'
  const renewed = { ...session(), access_token: session().access_token.replace('.fixture', '.renewed') }
  const blocks = [{ block_id: '1', address: b, reason: 'Private reason', blocked_by: user, blocked_at: blockedAt }]
  const mutations: Route[] = []
  let holdRead = false
  let pendingRead: Route | undefined
  await page.route('**/api/admin/orchestrators', route => route.fulfill({ json: { orchestrators: [] } }))
  await page.route(`**${path}`, route => {
    if (holdRead) { pendingRead = route; return }
    return route.fulfill({ json: { blocks } })
  })
  await page.route(`**${path}/${a}`, route => { mutations.push(route) })
  await page.goto(blocklist)
  const dialog = page.getByRole('dialog')
  const address = page.getByLabel('Orchestrator address')
  const review = page.getByRole('button', { name: 'Review block' })
  await address.fill(a)
  await review.click()
  await dialog.getByLabel('Reason').fill('Validation attempt')
  await dialog.getByRole('button', { name: 'Block orchestrator' }).click()
  await expect.poll(() => mutations.length).toBe(1)
  const refreshed = page.waitForRequest(request => new URL(request.url()).pathname === path && request.headers().authorization === `Bearer ${renewed.access_token}`)
  await page.evaluate(async saved => {
    localStorage.setItem('sb-auth-auth-token', JSON.stringify(saved))
    const channel = new BroadcastChannel('sb-auth-auth-token')
    channel.postMessage({ event: 'TOKEN_REFRESHED', session: saved })
    channel.close()
    await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))
  }, renewed)
  await mutations[0].fulfill({ status: 400, json: { error: 'Rejected reason' } })
  await refreshed
  await expect(dialog.getByRole('alert')).toContainText('Rejected reason')
  await page.keyboard.press('Escape')
  await expect(dialog).toHaveCount(0)
  await expect(page.getByText('Rejected reason')).toHaveCount(0)

  await review.click()
  await dialog.getByLabel('Reason').fill('Committed block')
  await dialog.getByRole('button', { name: 'Block orchestrator' }).click()
  await expect.poll(() => mutations.length).toBe(2)
  expect(mutations[1].request().headers().authorization).toBe(`Bearer ${renewed.access_token}`)
  blocks.push({ block_id: '2', address: a, reason: 'Committed block', blocked_by: user, blocked_at: blockedAt })
  holdRead = true
  await mutations[1].abort('failed')
  await expect.poll(() => Boolean(pendingRead)).toBe(true)
  await expect(dialog).toHaveCount(0)
  await expect(page.getByText('Private reason')).toHaveCount(0)
  await expect(address).toHaveCount(0)
  await pendingRead!.fulfill({ status: 503, json: { error: 'Verification unavailable.' } })
  await expect(page.getByRole('alert')).toContainText('Verification unavailable.')
  holdRead = false
  await page.getByRole('button', { name: 'Retry', exact: true }).click()
  await expect(page.getByText('Committed block')).toBeVisible()
  await expect(page.getByRole('alert')).toContainText('Could not confirm the blocklist change.')
  await page.getByRole('button', { name: 'Dismiss', exact: true }).click()
  await expect(page.getByRole('alert')).toHaveCount(0)
  expect(mutations).toHaveLength(2)
})

test('members can cancel, retire gracefully, and follow machine removal', async ({ page }) => {
  const state = await setup(page)
  let record = { address: a, display_name: 'Alpha', requested_at: '2026-11-06T00:00:00Z', status: 'retiring', machine_count: 2, remaining_machines: 1 }
  let submitted = 0
  await page.route(`**/api/orchestrators/${a}/retirement`, route => {
    expect(route.request().method()).toBe('POST')
    expect(route.request().postDataJSON()).toEqual({ mode: 'graceful', reason: '' })
    submitted++
    state.groups = groups.filter(o => o.address !== a)
    return route.fulfill({ json: record })
  })
  await page.route('**/api/orchestrators/retirements', route => route.fulfill({ json: { orchestrators: [record] } }))
  await page.route(`**/api/orchestrators/${a}/retirement/force`, route => {
    expect(route.request().postDataJSON()).toEqual({ reason: '' })
    record = { ...record, status: 'retired', remaining_machines: 0 }
    return route.fulfill({ json: record })
  })

  const retire = page.getByRole('button', { name: 'Retire orchestrator', exact: true })
  await retire.click()
  const dialog = page.getByRole('dialog')
  await expect(dialog.getByRole('radio', { name: /Graceful/ })).toBeChecked()
  await dialog.getByRole('button', { name: 'Cancel' }).click()
  expect(submitted).toBe(0)
  await retire.click()
  await dialog.getByRole('button', { name: 'Retire orchestrator' }).click()
  await expect(page).toHaveURL(`/orchestrators/retired?address=${a}`)
  await expect(page.getByText('1 of 2 machines retired', { exact: false })).toBeVisible()
  expect(await page.evaluate(id => localStorage.getItem(`lpcc-orchestrator:${id}`), user)).toBeNull()
  await page.getByRole('button', { name: 'Retire remaining machines for Alpha' }).click()
  await dialog.getByRole('button', { name: 'Retire remaining machines' }).click()
  await expect(page.getByText('2 of 2 machines retired', { exact: false })).toBeVisible()
  await page.getByRole('link', { name: 'All retired orchestrators' }).click()
  await page.getByRole('link', { name: 'Back to workspace' }).click()
  await expect(page.getByRole('combobox', { name: 'Orchestrator' })).toHaveValue(b)
  await expect(page.getByRole('option', { name: /Alpha/ })).toHaveCount(0)
})

test('a retirement draft survives access retry and token renewal', async ({ page }) => {
  await setup(page)
  let checks = 0
  const renewed = { ...session(), access_token: session().access_token.replace('.fixture', '.renewed') }
  await page.route('**/api/me', route => route.fulfill(++checks === 1
    ? { status: 503, json: { error: 'Verification unavailable.' } }
    : { json: { user_id: user, is_admin: false } }))
  await page.route(`**/api/orchestrators/${a}/retirement`, route => {
    expect(route.request().headers().authorization).toBe(`Bearer ${renewed.access_token}`)
    expect(route.request().postDataJSON()).toEqual({ mode: 'immediate', reason: 'Hardware returned' })
    return route.fulfill({ status: 409, json: { error: 'Retirement already started.' } })
  })
  await page.getByRole('button', { name: 'Retire orchestrator', exact: true }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByRole('radio', { name: /Immediate/ }).check()
  await expect(dialog.getByRole('alert')).toContainText('Verification unavailable.')
  await dialog.getByRole('button', { name: 'Retry' }).click()
  const reason = dialog.getByLabel('Reason (optional)')
  await reason.fill('Hardware returned')
  const reloaded = page.waitForRequest(request => request.url().endsWith('/api/orchestrators') && request.headers().authorization === `Bearer ${renewed.access_token}`)
  await page.evaluate(saved => {
    localStorage.setItem('sb-auth-auth-token', JSON.stringify(saved))
    new BroadcastChannel('sb-auth-auth-token').postMessage({ event: 'TOKEN_REFRESHED', session: saved })
  }, renewed)
  await reloaded
  await expect(reason).toBeFocused()
  expect(checks).toBe(2)
  await dialog.getByRole('button', { name: 'Retire orchestrator' }).click()
  await expect(dialog.getByRole('alert')).toContainText('Retirement already started.')
})

test('administrators give a reason on both retirement screens', async ({ page }) => {
  await setup(page, { admin: true })
  await page.getByRole('button', { name: 'Retire orchestrator', exact: true }).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog.getByLabel('Reason', { exact: true })).toBeVisible()
  await expect(dialog.getByRole('button', { name: 'Retire orchestrator' })).toBeDisabled()
  await dialog.getByRole('button', { name: 'Cancel' }).click()

  let record = {
    address: b, display_name: 'Beta', status: 'active', machine_count: 1, remaining_machines: 1,
    reason: '', requested_by_email: '', requested_by: '', requested_at: '',
  }
  await page.route('**/api/admin/orchestrators', route => route.fulfill({ json: { orchestrators: [record] } }))
  await page.route(`**/api/admin/orchestrators/${b}/retirement`, route => {
    expect(route.request().method()).toBe('POST')
    expect(route.request().postDataJSON()).toEqual({ mode: 'immediate', reason: 'Hardware returned' })
    record = { ...record, status: 'retired', remaining_machines: 0,
      reason: 'Hardware returned', requested_by_email: 'admin@example.invalid', requested_by: user, requested_at: '2026-11-06T00:00:00Z',
    }
    return route.fulfill({ json: record })
  })
  await page.getByRole('link', { name: 'Orchestrators', exact: true }).click()
  await expect(page).toHaveURL('/admin/orchestrators')
  await page.getByRole('button', { name: 'Retire Beta' }).click()
  await dialog.getByRole('radio', { name: /Immediate/ }).check()
  await expect(dialog.getByText(/Active sessions can be interrupted/)).toBeVisible()
  await expect(dialog.getByRole('button', { name: 'Retire orchestrator' })).toBeDisabled()
  await dialog.getByLabel('Reason', { exact: true }).fill('Hardware returned')
  await dialog.getByRole('button', { name: 'Retire orchestrator' }).click()
  await expect(page.getByRole('heading', { name: 'Retirement history' })).toBeVisible()
  await expect(page.getByText(/Hardware returned/)).toBeVisible()
  await expect(page.getByText(/admin@example.invalid/)).toBeVisible()
  await expect(page.getByText('1 of 1 machines retired', { exact: false })).toBeVisible()
})

test('admin retirement hides privileged data when access verification fails', async ({ page }) => {
  await setup(page, { admin: true })
  const record = {
    address: b, display_name: 'Beta', status: 'retiring', machine_count: 1, remaining_machines: 1,
    reason: 'Private retirement reason', requested_by: user, requested_at: '2026-11-06T00:00:00Z',
  }
  let unavailable = false
  await page.route('**/api/admin/orchestrators', route => route.fulfill(unavailable
    ? { status: 503, json: { error: 'Verification unavailable.' } }
    : { json: { orchestrators: [record] } }))
  await page.route(`**/api/admin/orchestrators/${b}/retirement/force`, route => {
    unavailable = true
    return route.fulfill({ status: 403, json: { error: 'Administrator access is required.' } })
  })
  await page.getByRole('link', { name: 'Orchestrators', exact: true }).click()
  const history = page.getByText(/Private retirement reason/)
  await expect(history).toBeVisible()
  unavailable = true
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  await expect(page.getByRole('alert')).toContainText('Verification unavailable.')
  await expect(history).toHaveCount(0)
  unavailable = false
  await page.getByRole('button', { name: 'Retry' }).click()
  await page.getByRole('button', { name: 'Retire remaining machines for Beta' }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByLabel('Reason', { exact: true }).fill('Drain stalled')
  await dialog.getByRole('button', { name: 'Retire remaining machines' }).click()
  await expect(dialog).toHaveCount(0)
  await expect(history).toHaveCount(0)
})

test('onchain address check reveals signing instructions and claim selects enrollment',async({page})=>{
  const claimed = '0x3333333333333333333333333333333333333333'
  const state=await setup(page,{mode:'onchain',path:`/?orchestrator_address=${b}#machines`})
  const picker = page.getByRole('combobox', { name: 'Orchestrator' })
  await expect(picker).toHaveValue(b)
  await page.getByRole('button',{name:'Add orchestrator'}).click()
  await page.getByLabel('Orchestrator address').fill(claimed)
  await expect(page.getByLabel('Signing command')).toHaveCount(0)
  await page.getByRole('button',{name:'Check active address'}).click()
  await expect(page.getByLabel('Signing command')).toContainText('livepeer chain sign message --message-file ./orchestrator-claim.jwt')
  const download=page.waitForEvent('download')
  await page.getByRole('button',{name:'Download orchestrator-claim.jwt'}).click()
  const file=await download
  expect(file.suggestedFilename()).toBe('orchestrator-claim.jwt')
  expect(await readFile(await file.path(),'utf8')).toBe('header.payload.signature')
  await page.getByLabel('Signature').fill('0xsigned')
  await page.getByRole('button',{name:'Claim orchestrator'}).click()
  await expect(picker).toHaveValue(claimed)
  await expect(page.getByLabel('Bootstrap command')).toContainText(enrollmentToken(`control-${claimed}`,`setup-${claimed}`))
  expect(state.challengeRequests).toBe(1)
  expect(state.claims).toEqual([{address:claimed,challenge:'header.payload.signature',signature:'0xsigned'}])
  await page.reload()
  await expect(picker).toHaveValue(claimed)
})

test('offchain workspace defaults to the zero address',async({page})=>{
  const state=await setup(page,{empty:true})
  await page.getByRole('button',{name:'Add orchestrator'}).click()
  await page.getByRole('button',{name:'Add workspace'}).click()
  await expect(page.getByRole('combobox',{name:'Orchestrator'})).toHaveValue('0x0000000000000000000000000000000000000000')
  expect(state.claims).toEqual([{address:''}])
  expect(state.challengeRequests).toBe(0)
})

test('inactive address never reveals signing instructions',async({page})=>{
  await setup(page,{empty:true,mode:'onchain',inactive:true})
  await page.getByRole('button',{name:'Add orchestrator'}).click()
  await page.getByLabel('Orchestrator address').fill(a)
  await page.getByRole('button',{name:'Check active address'}).click()
  await expect(page.getByRole('alert')).toContainText('Orchestrator is not active on chain.')
  await expect(page.getByLabel('Signing command')).toHaveCount(0)
})

test('membership loss clears the old orchestrator and account selection stays separate',async({page})=>{
  const state=await setup(page)
  await expect(page.getByText('alpha-machine',{exact:true})).toBeVisible()
  state.denied.add(a);state.groups=[groups[0]]
  await page.evaluate(()=>document.dispatchEvent(new Event('visibilitychange')))
  await expect(page.getByRole('combobox',{name:'Orchestrator'})).toHaveValue(b)
  await expect(page.getByText('alpha-machine',{exact:true})).toHaveCount(0)
  state.groups=groups
  await page.evaluate(saved=>{
    localStorage.setItem('sb-auth-auth-token',JSON.stringify(saved))
    new BroadcastChannel('sb-auth-auth-token').postMessage({event:'SIGNED_IN',session:saved})
  },session(otherUser))
  state.denied.clear()
  await expect(page.locator('.account-email')).toHaveText(`${otherUser}@example.invalid`)
  await expect(page.getByRole('combobox',{name:'Orchestrator'})).toHaveValue(a)
})

test('switching clears secret drafts and stops a delayed upload from progressing',async({page})=>{
  const state=await setup(page)
  await expect(page.getByLabel('Bootstrap command')).toContainText('lpcc1.')
  state.holdReserve=true
  await page.getByLabel('App name',{exact:true}).selectOption('provider')
  await page.getByLabel('Secret name',{exact:true}).selectOption('lp-app-provider')
  await page.getByRole('button',{name:'Add value',exact:true}).click()
  await page.getByLabel('Value',{exact:true}).fill('private-draft')
  await page.getByRole('button',{name:'Save value',exact:true}).click()
  await expect.poll(()=>state.reserve!==null).toBe(true)
  await page.getByRole('combobox',{name:'Orchestrator'}).selectOption(b)
  await expect(page.getByLabel('Secret name')).toHaveValue('')
  await expect(page.getByLabel('Value',{exact:true})).toHaveCount(0)
  await state.completeReserve!()
  await page.getByRole('button',{name:'Deny',exact:true}).click()
  await expect.poll(()=>state.policies).toEqual([b])
  expect(state.wraps).toEqual([])
})

for(const status of [401,403])test(`persistent secrets ${status} preserves its error without regenerating commands`,async({page})=>{
  const state=await setup(page,{setupFailure:status})
  await expect(page.getByRole('alert')).toContainText(status===403?'orchestrator access required':'authentication required')
  await expect.poll(()=>state.membershipTokens.length).toBe(2)
  await page.evaluate(()=>new Promise<void>(resolve=>requestAnimationFrame(()=>requestAnimationFrame(()=>resolve()))))
  expect(state.controlGrants).toBe(1)
  await expect(page.getByText('alpha-machine',{exact:true})).toBeVisible()
})

test('background membership outage preserves a draft and an in-flight secret save',async({page})=>{
  const state=await setup(page)
  await expect(page.getByLabel('Bootstrap command')).toContainText('lpcc1.')
  const command=await page.getByLabel('Bootstrap command').innerText()
  state.holdReserve=true
  await page.getByLabel('App name',{exact:true}).selectOption('provider')
  await page.getByLabel('Secret name',{exact:true}).selectOption('lp-app-provider')
  await page.getByRole('button',{name:'Add value',exact:true}).click()
  await page.getByLabel('Value',{exact:true}).fill('retained-private-draft')
  await page.getByRole('button',{name:'Save value',exact:true}).click()
  await expect.poll(()=>state.reserve!==null).toBe(true)
  state.fail=true
  await page.evaluate(()=>window.dispatchEvent(new Event('focus')))
  await expect(page.getByRole('alert')).toContainText('Membership service unavailable.')
  await expect(page.getByLabel('Value',{exact:true})).toHaveValue('retained-private-draft')
  await expect(page.getByLabel('Bootstrap command')).toHaveText(command)
  await expect(page.getByRole('button',{name:'Saving…',exact:true})).toBeDisabled()
  state.fail=false
  await page.getByRole('button',{name:'Retry orchestrators'}).click()
  await expect(page.getByRole('alert')).toHaveCount(0)
  await state.completeReserve!()
  await expect(page.getByRole('status')).toContainText('Saved. Affected apps will rotate automatically')
  expect(state.wraps).toEqual(['/v1/encryption-key','/v1/secrets/reserved-old-scope/wrap','/v1/secrets/reserved-old-scope'])
})

test('a late old-token authorization failure refreshes memberships with the current session',async({page})=>{
  const state=await setup(page)
  await expect(page.getByLabel('Bootstrap command')).toContainText('lpcc1.')
  state.holdPolicy=true
  await page.getByRole('button',{name:'Deny',exact:true}).click()
  await expect.poll(()=>state.heldPolicy!==null).toBe(true)
  const next={...session(),access_token:session().access_token.replace('.fixture','.renewed')}
  await page.evaluate(saved=>{
    localStorage.setItem('sb-auth-auth-token',JSON.stringify(saved))
    new BroadcastChannel('sb-auth-auth-token').postMessage({event:'TOKEN_REFRESHED',session:saved})
  },next)
  await expect.poll(()=>state.membershipTokens.at(-1)).toBe(`Bearer ${next.access_token}`)
  await expect.poll(()=>state.controlGrants).toBe(2)
  state.membershipTokens=[]
  await state.heldPolicy!.fulfill({status:403,json:{error:'Old policy request refused.',code:'orchestrator_access_required'}})
  await expect.poll(()=>state.membershipTokens.length).toBeGreaterThan(0)
  expect(state.membershipTokens.every(token=>token===`Bearer ${next.access_token}`)).toBe(true)
  await expect(page.getByRole('combobox',{name:'Orchestrator'})).toHaveValue(a)
  expect(state.controlGrants).toBe(2)
})
