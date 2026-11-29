import { useEffect, useState } from 'react'
import { login, changePassword, me, TotpRequired } from '../api/auth'
import { afterSignIn, CHANGE_FIRST, opensOnChange } from '../lib/signIn'
import { ssoProviders, SSO_API_BASE, type SsoProviders } from '../api/sso'
import { ssoErrorMessage, ssoLoginHref } from '../lib/sso'

/**
 * The sign-in screen. Three modes on one page, because they are the same
 * conversation: prove who you are, prove it again with a second factor, or replace
 * the password you were just handed.
 *
 * WHY CHANGE-PASSWORD LIVES HERE AND NOT BEHIND A LOGIN. The usual reason to change
 * a password is that an administrator issued you a temporary one — so requiring a
 * session first would put the feature behind the door it exists to open. It is not
 * weaker: the form proves the current password and the second factor, which is the
 * whole check either way. A session was never what protected it.
 *
 * THE ERROR MESSAGE IS DELIBERATELY VAGUE. The server returns the same
 * "invalid username or password" for a wrong password, an unknown account AND a
 * wrong 6-digit code, and this renders it verbatim. Splitting them would be
 * friendlier and would turn the form into an oracle — the account-exists version is
 * a directory, and the "password right, code wrong" version confirms a guessed
 * password to someone holding only half the credential.
 *
 * There is no "forgot password" link because there is no self-service reset: an
 * unauthenticated reset path is a way in.
 */
type Mode = 'signin' | 'totp' | 'change'

export default function Login() {
  // AuthGate sends a session holding an issued password here (lib/signIn).
  const [startOnChange] = useState(() => opensOnChange(window.location.search))
  const [mode, setMode] = useState<Mode>(startOnChange ? 'change' : 'signin')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [code, setCode] = useState('')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState(startOnChange ? CHANGE_FIRST : '')
  const [busy, setBusy] = useState(false)
  // Single sign-on (P0.3): the enabled providers, and the hub's sentence for a failed
  // SSO attempt. The `sso_error` value itself is never rendered (lib/sso).
  const [sso, setSso] = useState<SsoProviders>({ providers: [], password_login: 'all' })
  const [ssoError] = useState(() => ssoErrorMessage(
    new URLSearchParams(window.location.search).get('sso_error')))
  useEffect(() => { ssoProviders().then(setSso) }, [])
  // Opened on the change form with a session: fill in whose password it is.
  useEffect(() => {
    if (!startOnChange) return
    me().then((u) => { if (u) setUsername((cur) => cur || u.username) }).catch(() => {})
  }, [startOnChange])

  function resetMessages() { setError(''); setNotice('') }

  function toMode(next: Mode) {
    resetMessages()
    setCode('')
    setNewPassword(''); setConfirmPassword('')
    if (next !== 'totp') setPassword('')
    setMode(next)
  }

  async function submitSignin(e: React.FormEvent) {
    e.preventDefault(); resetMessages(); setBusy(true)
    try {
      const u = await login(username.trim(), password, mode === 'totp' ? code : undefined)
      if (afterSignIn(u) === 'change-password') {
        // The hub shows this account no data until its owner replaces the issued
        // password. Keep the username and the current password: they are the form's
        // first two fields.
        setMode('change'); setCode(''); setNewPassword(''); setConfirmPassword('')
        setNotice(CHANGE_FIRST); setBusy(false)
        return
      }
      // Hard load, not a client-side navigate: every screen fetches on mount, and
      // this guarantees they all start from the authenticated state rather than
      // reusing anything a pre-login render cached.
      window.location.assign('/')
    } catch (err) {
      if (err instanceof TotpRequired) {
        // The password is already proven; ask for the code and keep it in state so
        // the user does not retype it.
        setMode('totp'); setCode(''); setNotice(err.message)
      } else {
        setError(err instanceof Error ? err.message : 'Sign-in failed')
        setCode('')
        if (mode !== 'totp') setPassword('')
      }
      setBusy(false)
    }
  }

  async function submitChange(e: React.FormEvent) {
    e.preventDefault(); resetMessages()
    if (newPassword !== confirmPassword) {
      setError('The two new passwords do not match.'); return
    }
    setBusy(true)
    try {
      await changePassword(username.trim(), password, newPassword, code || undefined)
      // Every session was revoked, including any this call opened — so the only
      // correct next step is to sign in again.
      toMode('signin')
      setNotice('Password changed. Sign in with the new one.')
      if (opensOnChange(window.location.search)) window.history.replaceState(null, '', '/login')
    } catch (err) {
      if (err instanceof TotpRequired) setNotice(err.message)
      else setError(err instanceof Error ? err.message : 'Could not change the password')
      setBusy(false)
      return
    }
    setBusy(false)
  }

  return (
    <div className="login-page">
      <div className="login-form-side">
        <div className="login-form-wrap">
          <h1 className="login-title">
            {mode === 'change' ? 'Change password'
              : mode === 'totp' ? 'Two-factor authentication' : 'Sign in'}
          </h1>
          <p className="login-sub">
            {mode === 'totp'
              ? 'Open your authenticator app and enter the current 6-digit code. A recovery code works here too.'
              : 'AWS cloud-native posture, exposure and attack paths. Assessed without agents and tracked until closed.'}
          </p>

          {mode === 'totp' ? (
            <form className="login-card" onSubmit={submitSignin}>
              <label className="login-label" htmlFor="code">Authentication code</label>
              <input
                id="code" className="login-input" inputMode="numeric"
                autoComplete="one-time-code" autoFocus value={code}
                onChange={(e) => setCode(e.target.value)}
                placeholder="123456"
              />
              {notice && <p className="login-notice">{notice}</p>}
              {error && <p className="login-error" role="alert">{error}</p>}
              <button className="login-btn" type="submit" disabled={busy}>
                {busy ? 'Verifying…' : 'Verify'}
              </button>
              <button className="login-link" type="button" onClick={() => toMode('signin')}>
                Back
              </button>
            </form>
          ) : mode === 'change' ? (
            <form className="login-card" onSubmit={submitChange}>
              <label className="login-label" htmlFor="cu">Username</label>
              <input id="cu" className="login-input" autoComplete="username" autoFocus
                     value={username} onChange={(e) => setUsername(e.target.value)} />

              <label className="login-label" htmlFor="cp">Current password</label>
              <input id="cp" className="login-input" type="password"
                     autoComplete="current-password" value={password}
                     onChange={(e) => setPassword(e.target.value)} />

              <label className="login-label" htmlFor="np">New password</label>
              <input id="np" className="login-input" type="password"
                     autoComplete="new-password" value={newPassword}
                     onChange={(e) => setNewPassword(e.target.value)} />

              <label className="login-label" htmlFor="np2">Confirm new password</label>
              <input id="np2" className="login-input" type="password"
                     autoComplete="new-password" value={confirmPassword}
                     onChange={(e) => setConfirmPassword(e.target.value)} />

              <label className="login-label" htmlFor="cc">
                Authentication code <span className="login-hint">(if 2FA is on)</span>
              </label>
              <input id="cc" className="login-input" inputMode="numeric"
                     autoComplete="one-time-code" value={code}
                     onChange={(e) => setCode(e.target.value)} placeholder="123456" />

              {notice && <p className="login-notice">{notice}</p>}
              {error && <p className="login-error" role="alert">{error}</p>}
              <button className="login-btn" type="submit" disabled={busy}>
                {busy ? 'Changing…' : 'Change password'}
              </button>
              <button className="login-link" type="button" onClick={() => toMode('signin')}>
                Back to sign in
              </button>
            </form>
          ) : (
            <>
            {sso.providers.length > 0 && (
              <div className="login-sso">
                {sso.providers.map((p) => (
                  <a key={p.idp_id} className="login-btn" href={ssoLoginHref(SSO_API_BASE, p.idp_id, '/')}>
                    Sign in with {p.display_name}
                  </a>
                ))}
                {sso.password_login === 'break_glass_only' && (
                  <p className="login-help">Password sign-in below is for emergency (break-glass) accounts only.</p>
                )}
              </div>
            )}
            {ssoError && <p className="login-error" role="alert">{ssoError}</p>}
            <form className="login-card" onSubmit={submitSignin}>
              <label className="login-label" htmlFor="username">Username</label>
              <input id="username" className="login-input" autoComplete="username"
                     autoFocus value={username}
                     onChange={(e) => setUsername(e.target.value)} />

              <label className="login-label" htmlFor="password">Password</label>
              <input id="password" className="login-input" type="password"
                     autoComplete="current-password" value={password}
                     onChange={(e) => setPassword(e.target.value)} />

              {notice && <p className="login-notice">{notice}</p>}
              {error && <p className="login-error" role="alert">{error}</p>}
              <button className="login-btn" type="submit" disabled={busy}>
                {busy ? 'Signing in…' : 'Sign in'}
              </button>
              <button className="login-link" type="button" onClick={() => toMode('change')}>
                Change password
              </button>
            </form>
            </>
          )}

          <p className="login-help">
            Forgot your password? You cannot reset it yourself, because a reset without
            sign-in could let an attacker in. Ask an administrator to issue a new one.
          </p>
        </div>
      </div>

      <div className="login-brand-side">
        <img className="login-logo" src="/monitorcloud-logo.png"
             alt="MonitorCloud — AWS Cloud-Native Application Protection" />
      </div>
    </div>
  )
}
