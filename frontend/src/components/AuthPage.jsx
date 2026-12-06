import { useState } from 'react'
import { ArrowRight, Eye, EyeOff, Fingerprint, LockKeyhole, ShieldCheck, UserRound } from 'lucide-react'
import { apiRequest } from '../api'

export default function AuthPage({ onAuthenticated, logoutWarning = '' }) {
  const [mode, setMode] = useState(() => new URLSearchParams(window.location.search).has('reset_token') ? 'reset' : 'login')
  const [fullName, setFullName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [twoFactorCode, setTwoFactorCode] = useState('')
  const [challengeToken, setChallengeToken] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')

  async function submit(event) {
    event.preventDefault()
    setBusy(true)
    setError('')
    setMessage('')
    try {
      if (mode === 'forgot') {
        const data = await apiRequest('/auth/password/forgot', null, { method: 'POST', body: JSON.stringify({ email }) })
        setMessage(data.message)
      } else if (mode === 'reset') {
        const token = new URLSearchParams(window.location.search).get('reset_token')
        await apiRequest('/auth/password/reset', null, {
          method: 'POST',
          body: JSON.stringify({ token, new_password: newPassword }),
        })
        window.history.replaceState({}, '', window.location.pathname)
        setMode('login')
        setPassword('')
        setNewPassword('')
        setMessage('Password updated. Sign in with your new password.')
      } else if (challengeToken) {
        onAuthenticated(await apiRequest('/auth/login/two-factor', null, {
          method: 'POST',
          body: JSON.stringify({ challenge_token: challengeToken, code: twoFactorCode }),
        }))
      } else {
        const path = mode === 'login' ? '/auth/login' : '/auth/register'
        const payload = mode === 'login' ? { email, password } : { full_name: fullName, email, password }
        const authResult = await apiRequest(path, null, { method: 'POST', body: JSON.stringify(payload) })
        if (authResult.requires_two_factor) {
          setChallengeToken(authResult.challenge_token)
          setTwoFactorCode('')
          setMessage('Enter the current code from your authenticator app or one of your recovery codes.')
        } else {
          onAuthenticated(authResult)
        }
      }
    } catch (requestError) {
      setError(requestError.message)
    } finally {
      setBusy(false)
    }
  }

  function changeMode(nextMode) {
    setMode(nextMode)
    setError('')
    setMessage('')
    setChallengeToken('')
    setEmail('')
    setPassword('')
    setNewPassword('')
  }

  return (
    <main className="relative grid min-h-screen place-items-center overflow-hidden bg-slate-950 px-4 py-10 text-slate-100">
      <div className="pointer-events-none absolute inset-0" aria-hidden="true">
        <div className="absolute left-1/4 top-0 h-96 w-96 rounded-full bg-rose-600/10 blur-[120px]" />
        <div className="absolute bottom-0 right-1/4 h-96 w-96 rounded-full bg-indigo-600/10 blur-[120px]" />
        <div className="absolute inset-0 opacity-[0.12]" style={{ backgroundImage: 'linear-gradient(rgba(148,163,184,.14) 1px, transparent 1px), linear-gradient(90deg, rgba(148,163,184,.14) 1px, transparent 1px)', backgroundSize: '56px 56px' }} />
      </div>

      <div className="relative grid w-full max-w-5xl overflow-hidden rounded-3xl border border-slate-800 bg-slate-900/80 shadow-2xl shadow-black/40 lg:grid-cols-[1.05fr_.95fr]">
        <section className="hidden flex-col justify-between border-r border-slate-800 bg-slate-950/45 p-10 lg:flex">
          <div>
            <div className="flex items-center gap-3">
              <div className="grid h-11 w-11 place-items-center rounded-2xl border border-rose-400/20 bg-rose-500/10 text-rose-300"><Fingerprint size={22} /></div>
              <div><p className="text-sm font-semibold text-white">Personal Data</p><p className="text-xs text-slate-500">Leakage Investigator</p></div>
            </div>
            <div className="mt-20">
              <p className="flex items-center gap-2 text-[10px] font-bold uppercase tracking-[0.2em] text-rose-300"><ShieldCheck size={14} /> Private by design</p>
              <h1 className="mt-4 max-w-md text-4xl font-semibold leading-tight tracking-tight text-white">Find exposures.<br /><span className="text-slate-400">Protect what matters.</span></h1>
              <p className="mt-5 max-w-md text-sm leading-6 text-slate-400">Investigate email exposure and scan code, logs, or configuration files for sensitive data — with user-scoped history and masked findings.</p>
            </div>
          </div>
          <div className="grid grid-cols-3 gap-3">
            {[['01', 'Hash-first'], ['02', 'Local scanning'], ['03', 'Actionable']].map(([number, label]) => (
              <div key={label} className="rounded-xl border border-slate-800 bg-slate-900/60 p-3"><p className="text-[10px] font-bold text-rose-300">{number}</p><p className="mt-2 text-xs text-slate-400">{label}</p></div>
            ))}
          </div>
        </section>

        <section className="p-6 sm:p-9 lg:p-10">
          <div className="mb-8 flex items-center gap-3 lg:hidden">
            <div className="grid h-10 w-10 place-items-center rounded-xl border border-rose-400/20 bg-rose-500/10 text-rose-300"><Fingerprint size={20} /></div>
            <div><p className="text-sm font-semibold text-white">Personal Data Leakage Investigator</p><p className="text-xs text-slate-500">Secure investigator access</p></div>
          </div>
          <div className="mb-7">
            <p className="text-[10px] font-bold uppercase tracking-[0.18em] text-rose-300">{mode === 'register' ? 'Create your workspace' : 'Investigator portal'}</p>
            <h2 className="mt-2 text-2xl font-semibold tracking-tight text-white">{mode === 'register' ? 'Create an account' : mode === 'forgot' ? 'Reset your password' : mode === 'reset' ? 'Choose a new password' : challengeToken ? 'Two-factor verification' : 'Welcome back'}</h2>
            <p className="mt-2 text-sm text-slate-400">{mode === 'register' ? 'Your investigation history is private to your account.' : mode === 'forgot' ? 'We will email a one-time reset link if the account exists.' : mode === 'reset' ? 'Reset links expire after 30 minutes and can only be used once.' : challengeToken ? 'Complete the second step to securely sign in.' : 'Sign in to access your private investigation workspace.'}</p>
          </div>
          {logoutWarning && <p role="alert" className="mb-4 rounded-lg border border-amber-500/20 bg-amber-500/[0.05] px-3 py-2 text-xs text-amber-200">{logoutWarning}</p>}

          {(mode === 'login' || mode === 'register') && !challengeToken && <div className="mb-6 grid grid-cols-2 rounded-xl border border-slate-800 bg-slate-950/70 p-1">
            <button type="button" onClick={() => changeMode('login')} className={`rounded-lg py-2 text-xs font-medium transition ${mode === 'login' ? 'bg-slate-800 text-white' : 'text-slate-500 hover:text-slate-200'}`}>Sign in</button>
            <button type="button" onClick={() => changeMode('register')} className={`rounded-lg py-2 text-xs font-medium transition ${mode === 'register' ? 'bg-slate-800 text-white' : 'text-slate-500 hover:text-slate-200'}`}>Register</button>
          </div>}

          <form onSubmit={submit} className="space-y-4">
            {mode === 'register' && <label className="block text-xs font-medium text-slate-300">Full name
              <span className="relative mt-2 block"><UserRound size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" /><input required minLength={2} maxLength={100} value={fullName} onChange={(event) => setFullName(event.target.value)} autoComplete="name" placeholder="Your name" className="field-control pl-10" /></span>
            </label>}
            {(mode === 'login' || mode === 'register' || mode === 'forgot') && <label className="block text-xs font-medium text-slate-300">Email address
              <span className="relative mt-2 block"><Fingerprint size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" /><input required type="email" maxLength={254} value={email} onChange={(event) => setEmail(event.target.value)} autoComplete="email" placeholder="you@company.com" className="field-control pl-10" /></span>
            </label>}
            {(mode === 'login' || mode === 'register') && !challengeToken && <label className="block text-xs font-medium text-slate-300">Password
              <span className="relative mt-2 block"><LockKeyhole size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" /><input required type={showPassword ? 'text' : 'password'} minLength={mode === 'register' ? 10 : 1} maxLength={72} value={password} onChange={(event) => setPassword(event.target.value)} autoComplete={mode === 'login' ? 'current-password' : 'new-password'} placeholder="At least 10 characters" className="field-control pl-10 pr-10" /><button type="button" aria-label={showPassword ? 'Hide password' : 'Show password'} onClick={() => setShowPassword(!showPassword)} className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-200">{showPassword ? <EyeOff size={16} /> : <Eye size={16} />}</button></span>
            </label>}
            {challengeToken && <label className="block text-xs font-medium text-slate-300">Authenticator or recovery code<input required autoComplete="one-time-code" value={twoFactorCode} onChange={(event) => setTwoFactorCode(event.target.value)} maxLength={32} className="field-control mt-2" /></label>}
            {mode === 'reset' && <label className="block text-xs font-medium text-slate-300">New password<input required type="password" autoComplete="new-password" minLength={10} maxLength={72} value={newPassword} onChange={(event) => setNewPassword(event.target.value)} className="field-control mt-2" /></label>}
            {message && <p role="status" className="rounded-lg border border-emerald-500/20 bg-emerald-500/[0.05] px-3 py-2 text-xs text-emerald-200">{message}</p>}
            {error && <p role="alert" className="rounded-lg border border-rose-500/20 bg-rose-500/[0.06] px-3 py-2 text-xs text-rose-200">{error}</p>}
            <button disabled={busy} className="flex w-full items-center justify-center gap-2 rounded-xl bg-rose-500 px-4 py-3 text-sm font-semibold text-white transition hover:bg-rose-400 disabled:opacity-50">{busy ? 'Please wait…' : mode === 'login' ? challengeToken ? 'Verify and sign in' : 'Sign in securely' : mode === 'register' ? 'Create account' : mode === 'forgot' ? 'Send reset link' : 'Update password'}{!busy && <ArrowRight size={16} />}</button>
          </form>

          {mode === 'login' && !challengeToken && <button type="button" onClick={() => changeMode('forgot')} className="mt-4 w-full text-center text-xs text-indigo-300 hover:text-indigo-200">Forgot password?</button>}
          {(mode === 'forgot' || challengeToken) && <button type="button" onClick={() => { setChallengeToken(''); changeMode('login') }} className="mt-4 w-full text-center text-xs text-slate-400 hover:text-white">Return to sign in</button>}
          <p className="mt-6 text-center text-[10px] leading-5 text-slate-600">Passwords are bcrypt-hashed. Original scan content is never retained; reports use masked findings.</p>
        </section>
      </div>
    </main>
  )
}
