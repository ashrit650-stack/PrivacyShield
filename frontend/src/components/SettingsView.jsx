import { useEffect, useState } from 'react'
import { Download, KeyRound, LoaderCircle, Save, Shield, SlidersHorizontal, Trash2, UserRound } from 'lucide-react'
import { apiRequest } from '../api'
import { ErrorMessage, SectionHeading } from './InvestigationUI'

const DEFAULTS = {
  full_name: '',
  email: '',
  two_factor_enabled: false,
  hibp_api_key_configured: false,
  github_token_configured: false,
  risk_threshold: 60,
  strict_masking: true,
  auto_save_history: true,
}

export default function SettingsView({ token, notify, onUserUpdated }) {
  const [settings, setSettings] = useState(DEFAULTS)
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [hibpKey, setHibpKey] = useState('')
  const [githubToken, setGithubToken] = useState('')
  const [removeHibp, setRemoveHibp] = useState(false)
  const [removeGithub, setRemoveGithub] = useState(false)
  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')

  useEffect(() => {
    let active = true
    apiRequest('/settings', token)
      .then((data) => { if (active) setSettings(data) })
      .catch((requestError) => { if (active) setError(requestError.message) })
      .finally(() => { if (active) setLoading(false) })
    return () => { active = false }
  }, [token])

  async function save(event) {
    event.preventDefault()
    setSaving(true)
    setError('')
    const payload = {
      full_name: settings.full_name,
      risk_threshold: Number(settings.risk_threshold),
      strict_masking: settings.strict_masking,
      auto_save_history: settings.auto_save_history,
    }
    if (hibpKey.trim()) payload.hibp_api_key = hibpKey.trim()
    else if (removeHibp) payload.hibp_api_key = ''
    if (githubToken.trim()) payload.github_token = githubToken.trim()
    else if (removeGithub) payload.github_token = ''
    if (newPassword) {
      payload.current_password = currentPassword
      payload.new_password = newPassword
    }
    try {
      const updated = await apiRequest('/settings', token, { method: 'PUT', body: JSON.stringify(payload) })
      setSettings(updated)
      onUserUpdated?.({ full_name: updated.full_name, email: updated.email })
      setHibpKey('')
      setGithubToken('')
      setRemoveHibp(false)
      setRemoveGithub(false)
      setCurrentPassword('')
      setNewPassword('')
      notify?.('Settings saved securely.')
    } catch (requestError) {
      setError(requestError.message)
    } finally {
      setSaving(false)
    }
  }

  async function exportData() {
    setError('')
    try {
      const data = await apiRequest('/settings/export', token)
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = `investigation-export-${new Date().toISOString().slice(0, 10)}.json`
      link.click()
      window.setTimeout(() => URL.revokeObjectURL(url), 1000)
    } catch (requestError) {
      setError(requestError.message)
    }
  }

  async function wipeData() {
    if (!window.confirm('Permanently remove all your scan history and tracked aliases? Your account and settings will remain.')) return
    setError('')
    try {
      await apiRequest('/settings/data', token, { method: 'DELETE' })
      notify?.('Your scan history and aliases were wiped.')
    } catch (requestError) {
      setError(requestError.message)
    }
  }

  function toggle(field) {
    setSettings((current) => ({ ...current, [field]: !current[field] }))
  }

  if (loading) return <div className="flex items-center justify-center gap-2 p-16 text-xs text-slate-400"><LoaderCircle size={15} className="animate-spin" />Loading account settings…</div>

  return (
    <div>
      <div className="mb-6"><p className="mb-2 flex items-center gap-2 text-[10px] font-bold uppercase tracking-[0.2em] text-rose-300"><SlidersHorizontal size={13} />Workspace configuration</p><h1 className="text-2xl font-semibold tracking-tight text-white sm:text-3xl">Settings & privacy</h1><p className="mt-2 text-sm leading-6 text-slate-400">Manage account security, optional integrations, alert sensitivity, and retained investigation data.</p></div>
      <ErrorMessage>{error}</ErrorMessage>

      <form onSubmit={save} className="space-y-5">
        <section className="rounded-2xl border border-slate-800 bg-slate-900/65 p-5 sm:p-6">
          <SectionHeading eyebrow="Account security" title="Profile & password" description="Profile email is used for sign-in. Passwords are stored as bcrypt hashes." icon={UserRound} />
          <div className="grid gap-4 sm:grid-cols-2"><label className="block text-xs font-medium text-slate-300">Display name<input value={settings.full_name} onChange={(event) => setSettings({ ...settings, full_name: event.target.value })} required minLength={2} maxLength={100} className="field-control mt-2" /></label><label className="block text-xs font-medium text-slate-300">Account email<input value={settings.email} readOnly className="field-control mt-2 cursor-not-allowed text-slate-500" /></label></div>
          <div className="mt-5 grid gap-4 border-t border-slate-800 pt-5 sm:grid-cols-2"><label className="block text-xs font-medium text-slate-300">Current password<input type="password" autoComplete="current-password" value={currentPassword} onChange={(event) => setCurrentPassword(event.target.value)} placeholder="Required to change password" className="field-control mt-2" /></label><label className="block text-xs font-medium text-slate-300">New password<input type="password" autoComplete="new-password" value={newPassword} onChange={(event) => setNewPassword(event.target.value)} minLength={10} maxLength={72} placeholder="Leave blank to keep current" className="field-control mt-2" /></label></div>
        </section>

        <section className="rounded-2xl border border-slate-800 bg-slate-900/65 p-5 sm:p-6">
          <SectionHeading eyebrow="Optional integrations" title="OSINT & breach intelligence" description="API credentials are encrypted at rest and never returned by the settings API. Leave a key blank to keep the saved value." icon={KeyRound} />
          <div className="grid gap-4 lg:grid-cols-2">
            <div className="rounded-xl border border-slate-800 bg-slate-950/50 p-4"><div className="mb-3 flex items-center justify-between gap-2"><div><p className="text-xs font-semibold text-slate-200">Have I Been Pwned API v3</p><p className="mt-1 text-[9px] text-slate-500">Account breach lookups when explicitly enabled</p></div><IntegrationStatus configured={settings.hibp_api_key_configured} /></div><input type="password" autoComplete="off" value={hibpKey} onChange={(event) => { setHibpKey(event.target.value); setRemoveHibp(false) }} placeholder={settings.hibp_api_key_configured ? 'Saved key encrypted · enter to replace' : 'Paste optional HIBP API key'} className="field-control text-xs" /><div className="mt-2 flex justify-between text-[9px]"><a href="https://haveibeenpwned.com/API/Key" target="_blank" rel="noreferrer" className="text-indigo-300 hover:text-indigo-200">Get an API key</a>{settings.hibp_api_key_configured && <button type="button" onClick={() => { setRemoveHibp(!removeHibp); setHibpKey('') }} className="text-rose-300">{removeHibp ? 'Keep saved key' : 'Remove saved key'}</button>}</div></div>
            <div className="rounded-xl border border-slate-800 bg-slate-950/50 p-4"><div className="mb-3 flex items-center justify-between gap-2"><div><p className="text-xs font-semibold text-slate-200">GitHub Personal Access Token</p><p className="mt-1 text-[9px] text-slate-500">Optional authenticated public repository search</p></div><IntegrationStatus configured={settings.github_token_configured} /></div><input type="password" autoComplete="off" value={githubToken} onChange={(event) => { setGithubToken(event.target.value); setRemoveGithub(false) }} placeholder={settings.github_token_configured ? 'Saved token encrypted · enter to replace' : 'Paste optional GitHub token'} className="field-control text-xs" /><div className="mt-2 flex justify-between text-[9px]"><a href="https://github.com/settings/personal-access-tokens" target="_blank" rel="noreferrer" className="text-indigo-300 hover:text-indigo-200">Manage GitHub tokens</a>{settings.github_token_configured && <button type="button" onClick={() => { setRemoveGithub(!removeGithub); setGithubToken('') }} className="text-rose-300">{removeGithub ? 'Keep saved token' : 'Remove saved token'}</button>}</div></div>
          </div>
          <p className="mt-3 text-[9px] leading-5 text-amber-200/60">External services receive only the fields needed for a lookup after you opt in on the investigation view. Never use a broad-scope personal token.</p>
        </section>

        <section className="rounded-2xl border border-slate-800 bg-slate-900/65 p-5 sm:p-6">
          <SectionHeading eyebrow="Detection rules" title="Thresholds & privacy" description="Tune alert sensitivity and local handling preferences for this account." icon={Shield} />
          <div className="rounded-xl border border-slate-800 bg-slate-950/50 p-4"><div className="flex items-center justify-between gap-3"><label htmlFor="risk-threshold" className="text-xs font-medium text-slate-200">Alert threshold</label><span className="rounded-lg border border-amber-500/20 bg-amber-500/[0.05] px-2.5 py-1 text-xs font-semibold text-amber-200">{settings.risk_threshold}/100</span></div><input id="risk-threshold" type="range" min="0" max="100" step="5" value={settings.risk_threshold} onChange={(event) => setSettings({ ...settings, risk_threshold: event.target.value })} className="mt-4 w-full accent-rose-500" /><div className="flex justify-between text-[9px] text-slate-600"><span>Alert on all risk</span><span>Critical only</span></div></div>
          <div className="mt-4 grid gap-3 sm:grid-cols-2"><ToggleCard title="Strict PII masking" description="Show only minimal leading/trailing characters in findings." active={settings.strict_masking} onClick={() => toggle('strict_masking')} /><ToggleCard title="Auto-save scan history" description="Store anonymized hashes and summaries in account history." active={settings.auto_save_history} onClick={() => toggle('auto_save_history')} /></div>
        </section>

        <div className="flex justify-end"><button disabled={saving} className="inline-flex items-center gap-2 rounded-xl bg-rose-500 px-5 py-3 text-xs font-semibold text-white hover:bg-rose-400 disabled:opacity-50">{saving ? <LoaderCircle size={14} className="animate-spin" /> : <Save size={14} />}{saving ? 'Saving…' : 'Save settings'}</button></div>
      </form>

      <div className="mt-5">
        <TwoFactorPanel
          token={token}
          enabled={settings.two_factor_enabled}
          onEnabledChange={(two_factor_enabled) => setSettings((current) => ({ ...current, two_factor_enabled }))}
          notify={notify}
        />
      </div>

      <div className="mt-5">
        <SessionManagementPanel token={token} notify={notify} />
      </div>

      <section className="mt-7 rounded-2xl border border-rose-500/20 bg-rose-500/[0.025] p-5 sm:p-6"><div className="mb-4"><p className="text-[10px] font-bold uppercase tracking-[0.2em] text-rose-300">Danger zone</p><h2 className="mt-1 text-sm font-semibold text-white">Export or wipe stored data</h2><p className="mt-1 text-[10px] text-slate-500">Export includes history and tracked aliases, but not plaintext credentials or integration keys.</p></div><div className="flex flex-wrap gap-2"><button type="button" onClick={exportData} className="inline-flex items-center gap-2 rounded-lg border border-slate-700 px-3 py-2 text-[10px] text-slate-300 hover:border-slate-500"><Download size={13} />Export my data as JSON</button><button type="button" onClick={wipeData} className="inline-flex items-center gap-2 rounded-lg border border-rose-500/30 px-3 py-2 text-[10px] text-rose-300 hover:bg-rose-500/10"><Trash2 size={13} />Wipe scans & aliases</button></div></section>
    </div>
  )
}

function SessionManagementPanel({ token, notify }) {
  const [sessions, setSessions] = useState([])
  const [error, setError] = useState('')

  const refresh = async () => {
    try {
      setSessions(await apiRequest('/auth/sessions', token))
      setError('')
    } catch (requestError) {
      setError(requestError.message)
    }
  }

  useEffect(() => {
    let active = true
    apiRequest('/auth/sessions', token)
      .then((items) => {
        if (active) {
          setSessions(items)
          setError('')
        }
      })
      .catch((requestError) => { if (active) setError(requestError.message) })
    return () => { active = false }
  }, [token])

  async function revoke(jti) {
    setError('')
    try {
      await apiRequest(`/auth/sessions/${encodeURIComponent(jti)}`, token, { method: 'DELETE' })
      setSessions((current) => current.filter((session) => session.jti !== jti))
      notify?.('Session revoked.')
    } catch (requestError) {
      setError(requestError.message)
    }
  }

  return (
    <section className="rounded-2xl border border-slate-800 bg-slate-900/65 p-5 sm:p-6">
      <SectionHeading eyebrow="Session controls" title="Active sessions" description="Revoke other sessions immediately. Session IDs are random identifiers; no IP or device fingerprint is collected." icon={Shield} />
      <button type="button" onClick={refresh} className="mb-3 text-xs text-indigo-300 hover:text-indigo-200">Refresh sessions</button>
      {error && <ErrorMessage>{error}</ErrorMessage>}
      <div className="divide-y divide-slate-800 rounded-xl border border-slate-800 bg-slate-950/50">
        {sessions.map((session) => <div key={session.jti} className="flex flex-wrap items-center gap-3 p-3"><span className="min-w-0 flex-1"><span className="block text-xs text-slate-200">{session.current ? 'This session' : 'Other active session'}</span><span className="mt-1 block text-[10px] text-slate-500">Created {new Date(session.created_at).toLocaleString()} · expires {new Date(session.expires_at).toLocaleString()}</span></span>{session.current ? <span className="rounded-full border border-emerald-500/20 px-2 py-1 text-[9px] text-emerald-300">Current</span> : <button type="button" onClick={() => revoke(session.jti)} className="text-xs text-rose-300 hover:text-rose-200">Revoke</button>}</div>)}
        {!sessions.length && <p className="p-4 text-xs text-slate-500">No active sessions found.</p>}
      </div>
    </section>
  )
}

function TwoFactorPanel({ token, enabled, onEnabledChange, notify }) {
  const [setup, setSetup] = useState(null)
  const [setupCode, setSetupCode] = useState('')
  const [recoveryCodes, setRecoveryCodes] = useState([])
  const [currentPassword, setCurrentPassword] = useState('')
  const [disableCode, setDisableCode] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  async function beginSetup() {
    setBusy(true)
    setError('')
    try {
      setSetup(await apiRequest('/auth/two-factor/setup', token, { method: 'POST' }))
      setRecoveryCodes([])
    } catch (requestError) {
      setError(requestError.message)
    } finally {
      setBusy(false)
    }
  }

  async function confirmSetup() {
    setBusy(true)
    setError('')
    try {
      const result = await apiRequest('/auth/two-factor/enable', token, {
        method: 'POST',
        body: JSON.stringify({ code: setupCode }),
      })
      onEnabledChange(true)
      setSetup(null)
      setSetupCode('')
      setRecoveryCodes(result.recovery_codes)
      notify?.('Two-factor authentication enabled.')
    } catch (requestError) {
      setError(requestError.message)
    } finally {
      setBusy(false)
    }
  }

  async function disable() {
    setBusy(true)
    setError('')
    try {
      await apiRequest('/auth/two-factor/disable', token, {
        method: 'POST',
        body: JSON.stringify({ current_password: currentPassword, code: disableCode }),
      })
      onEnabledChange(false)
      setCurrentPassword('')
      setDisableCode('')
      setRecoveryCodes([])
      notify?.('Two-factor authentication disabled.')
    } catch (requestError) {
      setError(requestError.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <section className="rounded-2xl border border-slate-800 bg-slate-900/65 p-5 sm:p-6">
      <SectionHeading eyebrow="Sign-in protection" title="Two-factor authentication" description="Use a TOTP authenticator app and one-time recovery codes. Secrets are encrypted; recovery codes are shown only once." icon={Shield} />
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-950/50 p-4">
        <div><p className="text-sm font-medium text-slate-200">{enabled ? 'Authenticator protection is enabled' : 'Add an authenticator app'}</p><p className="mt-1 text-xs text-slate-500">Codes rotate every 30 seconds; device clocks should be synchronized.</p></div>
        {!enabled && !setup && <button type="button" onClick={beginSetup} disabled={busy} className="rounded-lg bg-indigo-500 px-3 py-2 text-xs font-semibold text-white hover:bg-indigo-400 disabled:opacity-50">{busy ? 'Preparing…' : 'Set up 2FA'}</button>}
      </div>
      {setup && <div className="mt-4 space-y-3 rounded-xl border border-indigo-400/20 bg-indigo-400/[0.04] p-4">
        <p className="text-xs leading-5 text-slate-300">Add this account manually in your authenticator app, then enter its six-digit code to confirm setup.</p>
        <p className="break-all rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-sm text-indigo-200">{setup.secret}</p>
        <details className="text-[10px] text-slate-500"><summary className="cursor-pointer">Show authenticator URI</summary><code className="mt-2 block break-all">{setup.otpauth_uri}</code></details>
        <div className="flex flex-wrap gap-2"><input required inputMode="numeric" autoComplete="one-time-code" value={setupCode} onChange={(event) => setSetupCode(event.target.value)} placeholder="6-digit code" maxLength={6} className="field-control max-w-48" /><button type="button" onClick={confirmSetup} disabled={busy} className="rounded-lg bg-indigo-500 px-3 py-2 text-xs font-semibold text-white disabled:opacity-50">{busy ? 'Verifying…' : 'Confirm and enable'}</button><button type="button" onClick={() => { setSetup(null); setSetupCode('') }} className="rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-300">Cancel setup</button></div>
      </div>}
      {enabled && <div className="mt-4 grid gap-3 rounded-xl border border-slate-800 bg-slate-950/50 p-4 sm:grid-cols-3">
        <input required type="password" autoComplete="current-password" value={currentPassword} onChange={(event) => setCurrentPassword(event.target.value)} placeholder="Current password" className="field-control" />
        <input required autoComplete="one-time-code" value={disableCode} onChange={(event) => setDisableCode(event.target.value)} placeholder="Authenticator/recovery code" className="field-control" />
        <button type="button" onClick={disable} disabled={busy} className="rounded-lg border border-rose-500/30 px-3 py-2 text-xs font-semibold text-rose-300 hover:bg-rose-500/10 disabled:opacity-50">{busy ? 'Disabling…' : 'Disable 2FA'}</button>
      </div>}
      {recoveryCodes.length > 0 && <div className="mt-4 rounded-xl border border-amber-400/20 bg-amber-400/[0.04] p-4"><p className="text-xs font-semibold text-amber-100">Save these recovery codes now — they will not be shown again.</p><div className="mt-3 grid grid-cols-2 gap-2 font-mono text-xs text-amber-200 sm:grid-cols-5">{recoveryCodes.map((code) => <code key={code} className="rounded bg-slate-950 px-2 py-1.5">{code}</code>)}</div><button type="button" onClick={() => setRecoveryCodes([])} className="mt-3 text-[10px] text-slate-400 hover:text-white">I saved these codes</button></div>}
      {error && <ErrorMessage>{error}</ErrorMessage>}
    </section>
  )
}

function IntegrationStatus({ configured }) {
  return <span className={`rounded-full border px-2 py-1 text-[8px] font-semibold ${configured ? 'border-emerald-500/20 bg-emerald-500/[0.06] text-emerald-300' : 'border-slate-700 bg-slate-900 text-slate-500'}`}>{configured ? 'Configured' : 'Local + public mode'}</span>
}

function ToggleCard({ title, description, active, onClick }) {
  return <button type="button" role="switch" aria-checked={active} onClick={onClick} className="flex items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-950/50 p-4 text-left"><span><span className="block text-xs font-medium text-slate-200">{title}</span><span className="mt-1 block text-[9px] leading-4 text-slate-500">{description}</span></span><span className={`relative h-5 w-9 shrink-0 rounded-full transition ${active ? 'bg-emerald-500/70' : 'bg-slate-700'}`}><span className={`absolute top-0.5 h-4 w-4 rounded-full bg-white transition ${active ? 'left-[18px]' : 'left-0.5'}`} /></span></button>
}
