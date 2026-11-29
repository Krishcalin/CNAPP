import { describe, it, expect } from 'vitest'
import {
  claimCounts, claimNoun, claimProviderLabel, expiryText, isLive, nextStepText, pendingClaimOf,
  releaseQuestion, sortClaims, standingText, statusLabel, statusTone, validationNotice,
  type Claim,
} from './claims'

const NOW = 1_800_000_000

function claim(over: Partial<Claim> = {}): Claim {
  return {
    claim_id: 'clm-000000000001', subject: '111111111111', provider: 'aws', workspace_id: 'ws-a',
    status: 'pending', reason: null, expires_at: NOW + 7 * 86400, created_by: 'alice',
    created_at: NOW - 60, updated_at: NOW - 60, validated_at: null, holder: true, ...over,
  }
}

describe('what a claim is called', () => {
  it('an AWS claim is on an account, every other cloud on a scope', () => {
    expect(claimNoun('aws')).toBe('account')
    expect(claimNoun('azure')).toBe('scope')
    expect(claimNoun('kubernetes')).toBe('scope')
  })
  it('names the provider, and shows one it does not know as the hub wrote it', () => {
    expect(claimProviderLabel('gcp')).toBe('Google Cloud')
    expect(claimProviderLabel('newcloud')).toBe('newcloud')
  })
  it('shows a status it does not know as the hub wrote it', () => {
    expect(statusLabel('validated')).toBe('Validated')
    expect(statusLabel('quarantined')).toBe('quarantined')
    expect(statusTone('quarantined')).toEqual(statusTone('released'))
  })
  it('only a pending or validated claim can still act', () => {
    expect(['pending', 'validated', 'refused', 'expired', 'released'].map((s) => isLive({ status: s })))
      .toEqual([true, true, false, false, false])
  })
})

describe('expiryText', () => {
  it('counts days, then hours, then says less than an hour', () => {
    expect(expiryText(claim(), NOW)).toBe('Expires in 7 days if it is not validated.')
    expect(expiryText(claim({ expires_at: NOW + 5 * 3600 + 5 }), NOW)).toBe('Expires in 5 hours if it is not validated.')
    expect(expiryText(claim({ expires_at: NOW + 3600 }), NOW)).toBe('Expires in 1 hour if it is not validated.')
    expect(expiryText(claim({ expires_at: NOW + 600 }), NOW)).toBe('Expires in less than an hour if it is not validated.')
  })
  it('says a pending claim past its time has run out, without calling it expired itself', () => {
    expect(expiryText(claim({ expires_at: NOW - 1 }), NOW)).toMatch(/run out/)
  })
  it('says nothing for a claim with no expiry', () => {
    expect(expiryText(claim({ status: 'validated', expires_at: null }), NOW)).toBeNull()
    expect(expiryText(claim({ expires_at: null }), NOW)).toBeNull()
    // an ended claim's old expiry is not a deadline
    expect(expiryText(claim({ status: 'released' }), NOW)).toBeNull()
  })
})

describe('standingText', () => {
  it('a pending holder is told that holding keeps nobody out', () => {
    const t = standingText(claim())
    expect(t).toMatch(/Not proven yet/)
    expect(t).toMatch(/keeps nobody out/)
    expect(t).toMatch(/whichever validates first owns it/)
  })
  it('a pending claimant that is not the holder is told why nothing is listed', () => {
    const t = standingText(claim({ holder: false, provider: 'gcp', subject: 'gcp.org.1' }))
    expect(t).toMatch(/Another workspace onboarded this scope first and has not validated it/)
    expect(t).toMatch(/not listed under Cloud Accounts/)
  })
  it('claims nothing about who holds the id when the hub did not say', () => {
    const t = standingText(claim({ holder: undefined }))
    expect(t).not.toMatch(/holds|Another workspace/)
    expect(t).toMatch(/validates this account first owns it/)
  })
  it('a validated claim keeps other workspaces out', () => {
    expect(standingText(claim({ status: 'validated' }))).toMatch(/no other workspace can claim it/)
  })
  it('an ended claim shows the hub\'s reason, and says it ended when there is none', () => {
    const why = 'another workspace proved control of this account first, so this claim was refused'
    expect(standingText(claim({ status: 'refused', reason: why }))).toBe(why)
    expect(standingText(claim({ status: 'expired', reason: null }))).toBe('This claim has ended (expired).')
  })
  it('never names a workspace other than by saying "another"', () => {
    for (const status of ['pending', 'validated', 'refused', 'expired', 'released']) {
      for (const holder of [true, false, undefined]) {
        expect(standingText(claim({ status, holder }))).not.toMatch(/ws-[a-z]/)
      }
    }
  })
})

describe('nextStepText', () => {
  it('a pending AWS claim deploys the role with this claim\'s ExternalId', () => {
    expect(nextStepText(claim())).toMatch(/ExternalId this claim was given/)
  })
  it('a pending scope claim grants access, then validates', () => {
    expect(nextStepText(claim({ provider: 'azure' }))).toMatch(/then validate/)
  })
  it('an expired or released claim is renewed by onboarding again', () => {
    expect(nextStepText(claim({ status: 'expired' }))).toMatch(/Onboard the account again/)
    expect(nextStepText(claim({ status: 'released', provider: 'oracle' }))).toMatch(/Onboard the scope again/)
  })
  it('a validated or refused claim has no next step', () => {
    expect(nextStepText(claim({ status: 'validated' }))).toBeNull()
    expect(nextStepText(claim({ status: 'refused' }))).toBeNull()
  })
})

describe('releaseQuestion states what the hub does', () => {
  it('a validated claim: scanning stops, findings stay, nobody else can claim it', () => {
    const q = releaseQuestion(claim({ status: 'validated' }))
    expect(q).toMatch(/Scanning stops/)
    expect(q).toMatch(/stays readable in this workspace/)
    expect(q).toMatch(/no other workspace can/)
  })
  it('a pending holder: disabled here, and another workspace can take it over', () => {
    const q = releaseQuestion(claim())
    expect(q).toMatch(/disabled here/)
    expect(q).toMatch(/takes it over/)
  })
  it('a pending claimant gives up only its attempt', () => {
    const q = releaseQuestion(claim({ holder: false }))
    expect(q).toMatch(/gives up its attempt/)
    expect(q).toMatch(/Nothing else changes/)
    expect(q).not.toMatch(/Scanning stops/)
  })
  it('names the subject so the reader confirms the right one', () => {
    expect(releaseQuestion(claim({ subject: '999999999999' }))).toContain('999999999999')
  })
})

describe('validationNotice reads the hub\'s answer', () => {
  it('says validated only when the claim came back validated', () => {
    const n = validationNotice('111111111111', { health: 'healthy', claim: claim({ status: 'validated' }) })
    expect(n).toEqual({ ok: true, text: '111111111111 is validated.' })
  })
  it('a healthy answer whose claim is still pending is not a success', () => {
    const n = validationNotice('111111111111', { health: 'healthy', claim: claim() })
    expect(n.ok).toBe(false)
    expect(n.text).toMatch(/was not validated/)
    expect(n.text).toMatch(/still pending/)
  })
  it('carries the hub\'s detail, then its summary, then its health', () => {
    expect(validationNotice('s', { health: 'unauthorized', detail: 'AccessDenied', claim: claim() }).text)
      .toBe('s was not validated: AccessDenied. The claim is still pending.')
    expect(validationNotice('s', { health: 'degraded', summary: 'role not assumable', claim: claim() }).text)
      .toContain('role not assumable')
    expect(validationNotice('s', { health: 'degraded', claim: claim() }).text)
      .toContain('the hub reported degraded')
  })
  it('never prints an empty reason, and assumes pending when no claim came back', () => {
    expect(validationNotice('s', {}).text).toBe('s was not validated: the hub gave no reason. The claim is still pending.')
  })
})

describe('sortClaims and claimCounts', () => {
  const rows = [
    claim({ claim_id: 'c1', status: 'released', updated_at: 50 }),
    claim({ claim_id: 'c2', status: 'validated', updated_at: 10 }),
    claim({ claim_id: 'c3', status: 'pending', updated_at: 20 }),
    claim({ claim_id: 'c4', status: 'pending', updated_at: 30 }),
    claim({ claim_id: 'c5', status: 'quarantined', updated_at: 99 }),
    claim({ claim_id: 'c6', status: 'refused', updated_at: 5 }),
  ]
  it('puts pending first, newest first, and an unknown status last', () => {
    expect(sortClaims(rows).map((r) => r.claim_id)).toEqual(['c4', 'c3', 'c2', 'c6', 'c1', 'c5'])
  })
  it('does not reorder the caller\'s array', () => {
    sortClaims(rows)
    expect(rows[0].claim_id).toBe('c1')
  })
  it('counts every status, in the same order', () => {
    expect(claimCounts(rows)).toEqual([
      { status: 'pending', count: 2 }, { status: 'validated', count: 1 }, { status: 'refused', count: 1 },
      { status: 'released', count: 1 }, { status: 'quarantined', count: 1 },
    ])
    expect(claimCounts([])).toEqual([])
  })
})

describe('pendingClaimOf', () => {
  it('reads the claim from a connect answer that made no connection', () => {
    const c = claim({ holder: false, provider: 'gcp' })
    expect(pendingClaimOf({ connection_id: null, pending_claim: true, claim: c })).toBe(c)
  })
  it('is null for a connection that was made, even though it carries its claim', () => {
    expect(pendingClaimOf({ connection_id: 'conn-1', claim: claim() })).toBeNull()
  })
  it('is null for anything that is not such an answer', () => {
    for (const v of [null, undefined, {}, { pending_claim: true }, { pending_claim: 'true', claim: claim() }]) {
      expect(pendingClaimOf(v)).toBeNull()
    }
  })
})
