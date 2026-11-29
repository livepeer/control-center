import { test as base, expect } from '@playwright/test'
import { uiOrigin } from './ui-origin'

export { expect }

// Every page must load under the enforced Content-Security-Policy from the
// built _headers file, and no request or script may violate it.
export const test = base.extend({
  page: async ({ page }, use) => {
    const violations: string[] = [], unprotected: string[] = []
    await page.exposeFunction('__reportPolicyViolation', (violation: string) => { violations.push(violation) })
    await page.addInitScript(() => {
      document.addEventListener('securitypolicyviolation', event => {
        void (window as unknown as { __reportPolicyViolation(violation: string): Promise<void> })
          .__reportPolicyViolation(`${event.effectiveDirective} blocked ${event.blockedURI || 'inline'}`)
      })
    })
    page.on('response', response => {
      if (response.request().resourceType() === 'document' && response.url().startsWith(uiOrigin) && !response.headers()['content-security-policy']) unprotected.push(response.url())
    })
    await use(page)
    expect(unprotected, 'documents served without Content-Security-Policy').toEqual([])
    expect(violations, 'Content-Security-Policy violations').toEqual([])
  },
})
