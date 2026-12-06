import { useEffect, useState } from 'react'
import { CheckCircle2, Copy, KeyRound, LoaderCircle, MailPlus, ShieldAlert, Trash2 } from 'lucide-react'
import { apiRequest } from '../api'
import { ErrorMessage, SectionHeading } from './InvestigationUI'

export default function AliasAndPasswordView({ token, notify }) {
  const [password, setPassword] = useState('')
  const [passwordResult, setPasswordResult] = useState(null)
  const [passwordBusy, setPasswordBusy] = useState(false)
  const [label, setLabel] = useState('')
  const [baseEmail, setBaseEmail] = useState('')
  const [aliases, setAliases] = useState([])
  const [aliasBusy, setAliasBusy] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    let active = true
    apiRequest('/aliases', token)
      .then((items) => { if (active) setAliases(items) })
      .catch((requestError) => { if (active) setError(requestError.message) })
    return () => { active = false }
  }, [token])

  async function checkPassword(event) {
    event.preventDefault()
    setPasswordBusy(true)
    setError('')
    setPasswordResult(null)
    try {
      const result = await apiRequest('/investigate/password', token, {
        method: 'POST',
        body: JSON.stringify({ password }),
      })
      setPasswordResult(result)
    } catch (requestError) {
      setError(requestError.message)
    } finally {
      setPassword('')
      setPasswordBusy(false)
    }
  }

  async function createAlias(event) {
    event.preventDefault()
    setAliasBusy(true)
    setError('')
    try {
      const created = await apiRequest('/aliases', token, {
        method: 'POST',
        body: JSON.stringify({ label, base_email: baseEmail }),
      })
      setAliases((current) => [created, ...current])
      setLabel('')
      setBaseEmail('')
      notify?.(`Alias created for ${created.label}.`)
    } catch (requestError) {
      setError(requestError.message)
    } finally {
      setAliasBusy(false)
    }
  }

  async function removeAlias(aliasId) {
    try {
      await apiRequest(`/aliases/${aliasId}`, token, { method: 'DELETE' })
      setAliases((current) => current.filter((alias) => alias.id !== aliasId))
    } catch (requestError) {
      setError(requestError.message)
    }
  }

  async function copyAlias(value) {
    try {
      await navigator.clipboard.writeText(value)
      notify?.('Alias copied to clipboard.')
    } catch {
      setError('Clipboard access is unavailable in this browser.')
    }
  }

  return (
    <div>
      <div className="mb-6"><p className="mb-2 flex items-center gap-2 text-[10px] font-bold uppercase tracking-[0.2em] text-rose-300"><KeyRound size={13} />Credential & alias defense</p><h1 className="text-2xl font-semibold tracking-tight text-white sm:text-3xl">Password & alias guard</h1><p className="mt-2 max-w-2xl text-sm leading-6 text-slate-400">Check passwords with HIBP’s privacy-preserving range protocol and create tagged addresses to trace future email exposure.</p></div>
      <ErrorMessage>{error}</ErrorMessage>
      <div className="grid gap-5 xl:grid-cols-2">
        <section className="rounded-2xl border border-slate-800 bg-slate-900/65 p-5 sm:p-6">
          <SectionHeading eyebrow="K-anonymity check" title="Password exposure checker" description="The password is hashed locally. Only the first five SHA-1 characters are sent to Have I Been Pwned; matching happens locally." icon={ShieldAlert} />
          <form onSubmit={checkPassword} className="space-y-3">
            <label htmlFor="password-check" className="block text-xs font-medium text-slate-300">Password to check</label>
            <input id="password-check" type="password" autoComplete="new-password" value={password} onChange={(event) => setPassword(event.target.value)} required maxLength={1024} placeholder="Enter a password (never stored)" className="field-control" />
            <button disabled={passwordBusy || !password} className="inline-flex items-center gap-2 rounded-xl bg-rose-500 px-4 py-2.5 text-xs font-semibold text-white hover:bg-rose-400 disabled:opacity-40">{passwordBusy ? <LoaderCircle size={14} className="animate-spin" /> : <KeyRound size={14} />}{passwordBusy ? 'Checking…' : 'Check exposure'}</button>
          </form>
          {passwordResult && <div className={`mt-4 rounded-xl border p-4 ${passwordResult.status !== 'ok' ? 'border-amber-500/20 bg-amber-500/[0.04]' : passwordResult.compromised ? 'border-rose-500/20 bg-rose-500/[0.05]' : 'border-emerald-500/20 bg-emerald-500/[0.04]'}`}>
            {passwordResult.status === 'ok' ? <><div className="flex items-center gap-2">{passwordResult.compromised ? <ShieldAlert size={16} className="text-rose-300" /> : <CheckCircle2 size={16} className="text-emerald-300" />}<p className={`text-xs font-semibold ${passwordResult.compromised ? 'text-rose-200' : 'text-emerald-200'}`}>{passwordResult.compromised ? 'Password found in known breaches' : 'No match found in the HIBP corpus'}</p></div><p className="mt-2 text-[11px] text-slate-400">Observed {passwordResult.exposure_count.toLocaleString()} time(s). {passwordResult.compromised ? 'Choose a unique replacement and update accounts where it was reused.' : 'A clean match does not guarantee a password is safe.'}</p></> : <p className="text-xs text-amber-200">HIBP lookup is {passwordResult.status.replace('_', ' ')}. Retry later.</p>}
          </div>}
          <p className="mt-4 text-[10px] leading-5 text-slate-600">Passwords are not logged, persisted, or sent in full. This check requires a network connection to api.pwnedpasswords.com.</p>
        </section>

        <section className="rounded-2xl border border-slate-800 bg-slate-900/65 p-5 sm:p-6">
          <SectionHeading eyebrow="Leak attribution" title="Email alias tracker" description="Create unique plus-address aliases for services. If an alias appears in a later investigation, the service label identifies its source." icon={MailPlus} />
          <form onSubmit={createAlias} className="space-y-3">
            <label className="block text-xs font-medium text-slate-300">Service or app label<input required maxLength={60} value={label} onChange={(event) => setLabel(event.target.value)} placeholder="e.g. grocery-app" className="field-control mt-2" /></label>
            <label className="block text-xs font-medium text-slate-300">Base email address<input required type="email" maxLength={254} value={baseEmail} onChange={(event) => setBaseEmail(event.target.value)} placeholder="you@example.com" className="field-control mt-2" /></label>
            <button disabled={aliasBusy} className="inline-flex items-center gap-2 rounded-xl border border-indigo-400/20 bg-indigo-500/10 px-4 py-2.5 text-xs font-semibold text-indigo-200 hover:bg-indigo-500/15 disabled:opacity-50">{aliasBusy ? <LoaderCircle size={14} className="animate-spin" /> : <MailPlus size={14} />}{aliasBusy ? 'Creating…' : 'Generate tracked alias'}</button>
          </form>
          <div className="mt-5 border-t border-slate-800 pt-4"><div className="mb-3 flex items-center justify-between"><h3 className="text-xs font-semibold text-slate-200">Tracked aliases</h3><span className="text-[9px] text-slate-500">{aliases.length} total</span></div>
            {aliases.length === 0 ? <p className="rounded-lg border border-slate-800 bg-slate-950/50 p-3 text-[10px] text-slate-500">No aliases yet. Generate one per app or website.</p> : <ul className="max-h-64 space-y-2 overflow-y-auto">{aliases.map((alias) => <li key={alias.id} className="flex items-center justify-between gap-2 rounded-xl border border-slate-800 bg-slate-950/60 p-3"><span className="min-w-0"><span className="block text-[9px] text-slate-500">{alias.label}</span><span className="block truncate font-mono text-[10px] text-slate-200">{alias.alias_email}</span></span><div className="flex shrink-0 gap-1"><button onClick={() => copyAlias(alias.alias_email)} aria-label="Copy alias" className="grid h-8 w-8 place-items-center rounded-lg border border-slate-800 text-slate-400 hover:text-white"><Copy size={13} /></button><button onClick={() => removeAlias(alias.id)} aria-label="Remove alias" className="grid h-8 w-8 place-items-center rounded-lg border border-slate-800 text-slate-500 hover:text-rose-300"><Trash2 size={13} /></button></div></li>)}</ul>}
          </div>
        </section>
      </div>
    </div>
  )
}
