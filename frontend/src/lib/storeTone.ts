/** The tones a store's headline and posture tiles are drawn in (Data Security, and a Data
 *  finding's store cards). */
import { HelpCircle, ShieldAlert, ShieldCheck } from 'lucide-react'

export const HEAD = {
  bad: { fg: 'var(--crit)', bg: 'var(--critbg)', icon: ShieldAlert },
  warn: { fg: 'var(--high)', bg: 'var(--highbg)', icon: ShieldAlert },
  ok: { fg: 'var(--low)', bg: 'var(--lowbg)', icon: ShieldCheck },
  unknown: { fg: 'var(--ink2)', bg: 'var(--panel2)', icon: HelpCircle },
} as const

export const TILE_TONE = { bad: 'var(--crit)', warn: 'var(--high)', ok: 'var(--low)', unknown: 'var(--ink3)', neutral: 'var(--ink)' } as const
