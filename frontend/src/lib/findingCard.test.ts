import { describe, expect, it } from 'vitest'
import { Cloud, KeyRound } from 'lucide-react'
import { attackPathLine, headline, NO_DESCRIPTION, references, referenceText, sectionIcon } from './findingCard'

describe('headline', () => {
  it('is the first sentence of the risk, with the rest as the highlights', () => {
    expect(headline({ risk: 'Root has no MFA. One password is the whole account.', impact: 'Takeover.' }))
      .toEqual({ title: 'Root has no MFA.', more: 'One password is the whole account.' })
  })

  it('falls back to the impact when the risk is one sentence', () => {
    expect(headline({ risk: 'A bucket is public.', impact: 'Data is readable by anyone.' }).more).toBe('Data is readable by anyone.')
  })

  it('says a sentence once when risk and impact are the same', () => {
    expect(headline({ risk: 'A bucket is public.', impact: 'A bucket is public.' })).toEqual({ title: 'A bucket is public.', more: '' })
  })

  it('says so when the check has no written risk', () => {
    expect(headline({ risk: '', impact: '' })).toEqual({ title: NO_DESCRIPTION, more: '' })
  })
})

describe('references', () => {
  it('leads with the CIS control, then NIST, then the rest by name', () => {
    const r = references({ SOC2: 'CC6.1', NIST: 'IA-2(1)', 'PCI-DSS': '8.3.1', CIS: '2.5', 'CIS-COMPUTE': '4.1' })
    expect(r.main).toEqual({ framework: 'CIS', control: '2.5' })
    expect(r.others.map(referenceText)).toEqual(['CIS-COMPUTE 4.1', 'NIST IA-2(1)', 'PCI-DSS 8.3.1', 'SOC2 CC6.1'])
  })

  it('leads with whatever the check maps to when it has no CIS control', () => {
    expect(references({ SOC2: 'CC6.6', NIST: 'SC-7' }).main).toEqual({ framework: 'NIST', control: 'SC-7' })
  })

  it('has no reference for a check that maps to nothing', () => {
    expect(references({})).toEqual({ main: null, others: [] })
    expect(references(null)).toEqual({ main: null, others: [] })
  })
})

describe('attackPathLine', () => {
  const link = { id: 'p1', count: 3 }

  it('counts the ranked paths the finding is on', () => {
    expect(attackPathLine(link, 'ok')).toEqual({ text: 'On 3 attack paths', on: true, known: true })
    expect(attackPathLine({ id: 'p', count: 1 }, 'ok').text).toBe('On 1 attack path')
  })

  it('says none only when the paths were read', () => {
    expect(attackPathLine(null, 'ok')).toEqual({ text: 'On none of the ranked attack paths', on: false, known: true })
  })

  it('never says none when the paths did not load', () => {
    expect(attackPathLine(null, 'error')).toMatchObject({ known: false, on: false })
    expect(attackPathLine(null, 'error').text).toMatch(/^Not known/)
    expect(attackPathLine(null, 'loading').known).toBe(false)
  })
})

describe('sectionIcon', () => {
  it('gives a section its family icon in any case, and the generic one for an unlisted section', () => {
    expect(sectionIcon('IAM')).toBe(KeyRound)
    expect(sectionIcon(' iam ')).toBe(KeyRound)
    expect(sectionIcon('SOMETHING_NEW')).toBe(Cloud)
    expect(sectionIcon(null)).toBe(Cloud)
  })
})

// review 2026-11-22 follow-up, FD-1 and FD-2
describe("a finding links only to its own account's path, and a cut list says so", () => {
  it('keys path links by account and check', async () => {
    const { pathLinks, linkFor } = await import('./deeplink')
    const p = (account: string) => ({ account, entry: 'internet', terminal: `t-${account}`, nodes: ['internet', `t-${account}`],
      driving_findings: ['ATTACK-01'] }) as never
    const map = pathLinks([p('999988887777')])
    expect(linkFor(map, { account: '111122223333', check_id: 'ATTACK-01' })).toBeNull()
    expect(linkFor(map, { account: '999988887777', check_id: 'ATTACK-01' })).not.toBeNull()
  })
  it('does not call a finding off every path when the list was cut', () => {
    expect(attackPathLine(null, 'ok', false)).toMatchObject({ on: false, known: false })
    expect(attackPathLine(null, 'ok', true).known).toBe(true)
  })
})

// review 2026-11-22 follow-up, FD-4
describe('a headline is not cut at an abbreviation', () => {
  it('keeps "e.g." and "i.e." inside the first sentence', () => {
    expect(headline({ risk: 'The listener uses a weak algorithm (e.g. RSA-1024) for TLS. More text.', impact: '' }).title)
      .toBe('The listener uses a weak algorithm (e.g. RSA-1024) for TLS.')
    expect(headline({ risk: 'It is not public -- i.e. private. Rest.', impact: '' }).title).toBe('It is not public -- i.e. private.')
  })
})
