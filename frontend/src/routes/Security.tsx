import { useEffect, useState, type FormEvent } from 'react'
import { ShieldUser, ShieldCheck, ShieldOff, KeyRound, QrCode, Smartphone } from 'lucide-react'
import {
  totpStatus, totpBegin, totpConfirm, totpDisable,
  type TotpEnrolment, type TotpStatus,
} from '../api/auth'
import { Card, Chip, ErrorNote } from '../components/ui'

/**
 * Your account's second factor: enrol, see how many recovery codes are left, or
 * turn it off.
 *
 * THREE WAYS IN, because one is never enough in practice. Scan the QR with a phone
 * camera; tap the `otpauth://` link if you are reading this ON the phone (nothing to
 * scan); or type the setup key if the camera is unavailable or the screen is being
 * shared. All three carry the same secret.
 *
 * Because enrolment is not active until a generated code has been typed back, a bad
 * transcription cannot lock anyone out — it simply fails to enrol.
 */
const INPUT = 'w-full rounded-lg border border-line bg-panel2 px-3 py-2 text-sm text-ink placeholder:text-ink3 outline-none focus:border-accent/50'
const BTN = 'inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-sm font-semibold text-white disabled:opacity-50'

export default function Security() {
  const [status, setStatus] = useState<TotpStatus | null>(null)
  const [enrol, setEnrol] = useState<TotpEnrolment | null>(null)
  const [code, setCode] = useState('')
  const [password, setPassword] = useState('')
  const [codes, setCodes] = useState<string[] | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  function refresh() { totpStatus().then(setStatus).catch(() => setStatus(null)) }
  useEffect(refresh, [])

  async function begin() {
    setError(''); setBusy(true)
    try { setEnrol(await totpBegin()) }
    catch (e) { setError(e instanceof Error ? e.message : 'Could not start enrolment') }
    setBusy(false)
  }

  async function confirm(e: FormEvent) {
    e.preventDefault(); setError(''); setBusy(true)
    try {
      setCodes(await totpConfirm(code))
      setEnrol(null); setCode(''); refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'That code is not valid')
    }
    setBusy(false)
  }

  async function disable(e: FormEvent) {
    e.preventDefault(); setError(''); setBusy(true)
    try {
      await totpDisable(password, code)
      setPassword(''); setCode(''); setCodes(null); refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not turn off two-factor')
    }
    setBusy(false)
  }

  const on = !!status?.enabled

  return (
    <div className="p-6 md:p-8 max-w-3xl mx-auto">
      <div className="mb-4">
        <div className="flex items-center gap-2.5 flex-wrap">
          <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2"><ShieldUser size={22} className="text-accent" /> My Security</h1>
          {status && (on
            ? <Chip fg="var(--low)" bg="var(--lowbg)"><ShieldCheck size={12} className="mr-1" />2FA on</Chip>
            : <Chip fg="var(--high)" bg="var(--highbg)"><ShieldOff size={12} className="mr-1" />2FA off</Chip>)}
        </div>
        <p className="text-ink2 text-sm mt-1">Two-factor authentication for this account.</p>
      </div>

      {error && <div className="mb-4"><ErrorNote msg={error} /></div>}

      {codes && (
        <Card className="p-5 mb-4" >
          <div className="text-sm font-bold text-ink flex items-center gap-1.5 mb-2" style={{ color: 'var(--high)' }}><KeyRound size={15} /> Recovery codes</div>
          <p className="text-sm text-ink2 mb-3 max-w-[70ch]">
            <strong>Save these now.</strong> Only fingerprints are stored, so this is the one
            time they can be shown — they can never be redisplayed, only regenerated. Each works
            once, and they are the way back in if the phone is lost or wiped.
          </p>
          <ul className="grid grid-cols-2 sm:grid-cols-3 gap-2 mb-3">
            {codes.map((c) => <li key={c} className="font-mono text-sm rounded-lg px-3 py-2 text-ink" style={{ background: 'var(--panel2)' }}>{c}</li>)}
          </ul>
          <button className={BTN} style={{ background: 'var(--accent)' }} onClick={() => setCodes(null)}>I have saved them</button>
        </Card>
      )}

      {on ? (
        <Card className="p-5">
          <div className="text-sm font-bold text-ink flex items-center gap-1.5 mb-2"><ShieldCheck size={15} style={{ color: 'var(--low)' }} /> Two-factor is on</div>
          <p className="text-sm text-ink2 mb-3">
            Recovery codes remaining: <strong className="text-ink">{status!.recovery_codes_left}</strong>
            {status!.recovery_codes_left === 0 && ' — none left. Turn two-factor off and on again to issue a new set.'}
          </p>
          <form className="flex flex-col gap-2.5 max-w-sm" onSubmit={disable}>
            <p className="text-xs text-ink3 leading-snug">
              Turning it off re-proves <em>both</em> factors. A live session is not enough:
              removing 2FA from a borrowed unlocked browser would otherwise be trivial, and it is
              the one change that weakens every future sign-in.
            </p>
            <input className={INPUT} type="password" placeholder="Current password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
            <input className={INPUT} inputMode="numeric" placeholder="6-digit code" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} />
            <button className={`${BTN} self-start`} style={{ background: 'var(--crit)' }} type="submit" disabled={busy}><ShieldOff size={15} /> Turn off two-factor</button>
          </form>
        </Card>
      ) : enrol ? (
        <Card className="p-5">
          <div className="text-sm font-bold text-ink flex items-center gap-1.5 mb-2"><QrCode size={15} className="text-accent" /> Add it to your authenticator</div>
          <p className="text-sm text-ink2 mb-3 max-w-[70ch]">Scan this with Microsoft Authenticator, Google Authenticator, Authy, 1Password — anything that speaks the standard.</p>
          {enrol.qr_svg && (
            <div className="inline-block rounded-xl border border-line bg-white p-3 mb-3"
              /* Safe: the encoder emits only <rect> at numeric coordinates, so nothing from the URI reaches the markup. */
              dangerouslySetInnerHTML={{ __html: enrol.qr_svg }} />
          )}
          <p className="text-sm text-ink2 mb-2 flex items-center gap-1.5"><Smartphone size={14} className="text-ink3" /> On a phone already? <a className="text-accent font-semibold hover:underline" href={enrol.uri}>Open in your authenticator app</a></p>
          <p className="text-sm text-ink3 mb-1">Or enter this setup key by hand:</p>
          <p className="font-mono text-sm rounded-lg px-3 py-2 mb-3 inline-block" style={{ background: 'var(--panel2)', color: 'var(--ink)' }}>{enrol.formatted_secret}</p>
          <form className="flex flex-col gap-2.5 max-w-sm" onSubmit={confirm}>
            <p className="text-xs text-ink3 leading-snug">Then enter the code it shows. Nothing changes until this succeeds, so a mistyped key cannot lock you out.</p>
            <input className={INPUT} inputMode="numeric" placeholder="123456" autoComplete="one-time-code" autoFocus value={code} onChange={(e) => setCode(e.target.value)} />
            <button className={`${BTN} self-start`} style={{ background: 'var(--accent)' }} type="submit" disabled={busy}><ShieldCheck size={15} /> {busy ? 'Verifying…' : 'Turn on two-factor'}</button>
          </form>
        </Card>
      ) : (
        <Card className="p-5">
          <div className="text-sm font-bold text-ink flex items-center gap-1.5 mb-2"><ShieldOff size={15} style={{ color: 'var(--high)' }} /> Two-factor is off</div>
          <p className="text-sm text-ink2 mb-3 max-w-[70ch]">A second factor means a stolen password is not enough on its own. You will need an authenticator app on your phone.</p>
          <button className={BTN} style={{ background: 'var(--accent)' }} onClick={begin} disabled={busy}><ShieldCheck size={15} /> {busy ? 'Preparing…' : 'Set up two-factor'}</button>
        </Card>
      )}
    </div>
  )
}
