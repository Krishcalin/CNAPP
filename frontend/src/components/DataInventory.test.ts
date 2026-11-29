import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { describe, expect, it } from 'vitest'
import { DataInventoryView } from './DataInventory'
import type { Store } from '../lib/dataStores'

// Review 2026-11-22, C-18: a store whose encryption is not known was drawn "Unencrypted".
// Rendered to static markup, so this needs no DOM.

const WHY = 'The scan record of this store does not state whether it is encrypted at rest.'

function store(over: Partial<Store> = {}): Store {
  return {
    node_id: 'arn:aws:s3:::b', kind: 'S3Bucket', label: 'b', data_types: ['PII'],
    sensitivity_tier: 'restricted', classifier: 'tag', public: false, encrypted: true,
    reachable_from_internet: false, reader_count: 1, exposure_rank: 0, account: '111111111111', ...over,
  }
}

function render(stores: Store[], unencrypted: number): string {
  return renderToStaticMarkup(createElement(MemoryRouter, null,
    createElement(DataInventoryView, { stores, org: false, caption: 'Account', unencrypted, unread: [] })))
}

/** The markup of the one store card that carries `nodeId`. */
function card(html: string, nodeId: string): string {
  const at = html.indexOf(`>${nodeId}<`)
  expect(at).toBeGreaterThan(-1)
  return html.slice(html.lastIndexOf('<button', at), html.indexOf('</button>', at))
}

describe('DataInventoryView', () => {
  const UNKNOWN = store({ node_id: 'arn:aws:s3:::unknown', label: 'unknown', encrypted: null, encrypted_reason: WHY })
  const PLAIN = store({ node_id: 'arn:aws:s3:::plain', label: 'plain', encrypted: false })
  const OK = store({ node_id: 'arn:aws:s3:::ok', label: 'ok' })

  it('shows a store of unknown encryption as not established, with the reason', () => {
    const c = card(render([UNKNOWN, PLAIN, OK], 1), UNKNOWN.node_id)
    expect(c).toContain('Encryption not established')
    expect(c).toContain(WHY)
    expect(c).not.toContain('Unencrypted')
    expect(c).not.toContain('not encrypted')
    expect(c).not.toContain('encrypted at rest"')      // the closed lock's label
    expect(c).not.toContain('no issue')
  })

  it('still shows a store that says it is unencrypted as Unencrypted, and an encrypted one as such', () => {
    const html = render([UNKNOWN, PLAIN, OK], 1)
    expect(card(html, PLAIN.node_id)).toContain('Unencrypted')
    expect(card(html, PLAIN.node_id)).toContain('not encrypted')
    expect(card(html, OK.node_id)).toContain('aria-label="encrypted at rest"')
    expect(card(html, OK.node_id)).toContain('no issue')
  })

  it('counts them in a tile of their own and states the reason in the summary', () => {
    const html = render([UNKNOWN, PLAIN, OK], 1)
    expect(html).toContain('1 with encryption not established')
    expect(html).toContain('For 1 store it is not established whether the data is encrypted at rest.')
    expect(html).toContain(WHY)
  })

  it('says nothing about unknown encryption when every store states it', () => {
    const html = render([PLAIN, OK], 1)
    // the legend keeps its "0 encryption not established" entry: only the tile, the
    // caption, the note and the filter chip are conditional
    expect(html).not.toContain('with encryption not established')
    expect(html).not.toContain('it is not established whether the data')
    expect(html).not.toContain('>Encryption not established<')
    expect(html).toContain('<b class="text-ink2 tabular-nums">0</b> encryption not established')
  })
})
