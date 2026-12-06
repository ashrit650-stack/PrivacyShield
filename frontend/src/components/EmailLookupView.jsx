import { useEffect, useState } from 'react'
import { AlertTriangle, CheckCircle2, Copy, ExternalLink, Fingerprint, Globe, KeyRound, Search, ShieldCheck, Sparkles, X } from 'lucide-react'
import { apiRequest } from '../api'
import { ErrorMessage, ResultActions, RiskGauge, SectionHeading, SeverityTag } from './InvestigationUI'

export default function EmailLookupView({ token, notify }) {
  const [email, setEmail] = useState('')
  const [githubConsent, setGithubConsent] = useState(false)
  const [hibpConsent, setHibpConsent] = useState(false)
  const [hibpConfigured, setHibpConfigured] = useState(false)
  const [result, setResult] = useState(null)
  const [selectedNotice, setSelectedNotice] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    apiRequest('/settings', token)
      .then((settings) => setHibpConfigured(settings.hibp_api_key_configured))
      .catch((requestError) => setError(requestError.message))
  }, [token])

  async function submit(event) {
    event.preventDefault()
    setBusy(true)
    setError('')
    setResult(null)
    try {
      const data = await apiRequest('/investigate/email', token, {
        method: 'POST',
        body: JSON.stringify({ email, consent_to_github: githubConsent, consent_to_hibp: hibpConsent }),
      })
      setResult(data)
      notify?.('Email exposure investigation complete.')
    } catch (requestError) {
      setError(requestError.message)
    } finally {
      setBusy(false)
    }
  }

  async function copyText(value) {
    try {
      await navigator.clipboard.writeText(value)
      notify?.('Copied to clipboard.')
    } catch {
      setError('Clipboard access is unavailable in this browser.')
    }
  }

  return (
    <div>
      <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
        <div><p className="mb-2 flex items-center gap-2 text-[10px] font-bold uppercase tracking-[0.2em] text-rose-300"><Fingerprint size={13} />Exposure intelligence</p><h1 className="text-2xl font-semibold tracking-tight text-white sm:text-3xl">Email breach investigation</h1><p className="mt-2 max-w-2xl text-sm leading-6 text-slate-400">Match an email hash against the local breach dataset and optionally check public GitHub repository metadata.</p></div>
        <div className="flex items-center gap-2 rounded-full border border-slate-800 bg-slate-900/60 px-3 py-1.5 text-[10px] text-slate-400"><span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />Hash comparison enabled</div>
      </div>

      <form onSubmit={submit} className="rounded-2xl border border-slate-800 bg-slate-900/65 p-5 sm:p-6">
        <SectionHeading eyebrow="Identity check" title="Investigate an email address" description="Target emails are compared using SHA-256. GitHub Search is a separate, optional external lookup." icon={Search} />
        <label htmlFor="investigation-email" className="mb-2 block text-xs font-medium text-slate-300">Target email address</label>
        <div className="flex flex-col gap-3 sm:flex-row">
          <input id="investigation-email" type="email" required maxLength={254} value={email} onChange={(event) => setEmail(event.target.value)} placeholder="test@example.com" autoComplete="off" className="field-control min-w-0 flex-1" />
          <button disabled={busy} className="inline-flex items-center justify-center gap-2 rounded-xl bg-rose-500 px-5 py-3 text-sm font-semibold text-white transition hover:bg-rose-400 disabled:cursor-not-allowed disabled:opacity-50">{busy ? 'Investigating…' : <><Search size={16} />Investigate</>}</button>
        </div>
        <div className="mt-4 flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-2"><label className="flex max-w-2xl cursor-pointer items-start gap-2.5 text-[11px] leading-5 text-slate-400"><input type="checkbox" checked={githubConsent} onChange={(event) => setGithubConsent(event.target.checked)} className="mt-1 accent-rose-500" /><span>Also send this address to GitHub’s public repository search API. Leave unchecked to skip GitHub.</span></label><label className={`flex max-w-2xl items-start gap-2.5 text-[11px] leading-5 ${hibpConfigured ? 'cursor-pointer text-slate-400' : 'cursor-not-allowed text-slate-600'}`}><input type="checkbox" disabled={!hibpConfigured} checked={hibpConsent} onChange={(event) => setHibpConsent(event.target.checked)} className="mt-1 accent-rose-500" /><span>{hibpConfigured ? 'Also check Have I Been Pwned breach records. Your address will be sent only after you opt in.' : 'Configure a HIBP API key in Settings to enable live breach lookups.'}</span></label></div>
          <button type="button" onClick={() => setEmail('test@example.com')} className="inline-flex items-center gap-1.5 text-[10px] text-indigo-300 hover:text-indigo-200"><Sparkles size={12} />Use demo address</button>
        </div>
        <p className="mt-3 flex items-start gap-2 rounded-xl border border-amber-500/15 bg-amber-500/[0.04] p-3 text-[10px] leading-5 text-amber-100/70"><AlertTriangle size={13} className="mt-0.5 shrink-0 text-amber-300" />Only investigate addresses you own or are authorized to assess. Breach records are synthetic demo data, not real breach intelligence.</p>
        <ErrorMessage>{error}</ErrorMessage>
      </form>

      {result && <section id="print-report" className="mt-5 space-y-5 rounded-2xl border border-slate-800 bg-slate-900/65 p-5 sm:p-6">
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-5"><div><p className="text-[9px] font-bold uppercase tracking-[0.18em] text-slate-500">Investigation report</p><h2 className="mt-1 text-lg font-semibold text-white">Exposure intelligence summary</h2><div className="mt-2 flex items-center gap-2 text-[10px] text-slate-500"><Fingerprint size={12} /><span className="break-all font-mono">SHA-256 · {result.queried_hash}</span><button type="button" aria-label="Copy SHA-256 hash" onClick={() => copyText(result.queried_hash)} className="shrink-0 rounded border border-slate-700 p-1 hover:text-white"><Copy size={11} /></button></div></div><RiskGauge score={result.risk_score} /></div>
        <ResultActions result={result} reportName="email-investigation" />

        <div className="grid gap-3 sm:grid-cols-3">
          <MetricCard label="Breach incidents" value={result.threat_insights.breach_incidents} icon={AlertTriangle} tone="rose" detail={`Risk trend: ${result.threat_insights.risk_trend}`} />
          <MetricCard label="Compromised apps" value={result.threat_insights.compromised_apps_count} icon={Globe} tone="amber" detail="Distinct attributed services" />
          <MetricCard label="Exposed password fields" value={result.threat_insights.exposed_passwords_count} icon={KeyRound} tone="rose" detail="Across matched incidents" />
        </div>

        <section>
          <div className="mb-3 flex items-center justify-between gap-2"><h3 className="flex items-center gap-2 text-sm font-semibold text-white"><Globe size={15} className="text-rose-300" />Where the risk occurred</h3><span className="text-[9px] text-slate-500">{result.breaches.length} source(s)</span></div>
          {result.breaches.length === 0 ? <p className="rounded-xl border border-slate-800 bg-slate-950/50 p-4 text-[10px] text-slate-500">No app or website attribution in the selected breach sources.</p> : <div className="grid gap-3 lg:grid-cols-2">{result.breaches.map((breach, index) => {
            const notice = result.takedown_requests.find((item) => item.platform_name === breach.platform_name)
            return <article key={`${breach.platform_name}-${breach.breach_date}-${index}`} className="rounded-xl border border-slate-700/80 bg-gradient-to-br from-slate-900 to-slate-950 p-4">
              <div className="flex items-start justify-between gap-3"><div><p className="text-xs font-semibold text-white">{breach.platform_name || breach.source}</p><p className="mt-1 text-[10px] text-indigo-300">{breach.domain || 'Domain not provided'}</p></div><span className="rounded-full border border-indigo-500/20 bg-indigo-500/[0.06] px-2 py-1 text-[8px] text-indigo-200">{breach.platform_type || breach.category}</span></div>
              <p className="mt-3 text-[10px] leading-5 text-slate-400"><span className="text-slate-500">Attack vector:</span> {breach.attack_vector || 'Reported data breach'}</p>
              <div className="mt-3 flex flex-wrap gap-1.5">{breach.leaked_data.map((field) => <span key={field} className="rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-[8px] text-slate-300">{field}</span>)}</div>
              <div className="mt-4 flex items-center justify-between border-t border-slate-800 pt-3"><span className="text-[9px] text-slate-500">DPO: {breach.dpo_email || 'Use official privacy portal'}</span>{notice && <button type="button" onClick={() => setSelectedNotice(notice)} className="text-[9px] font-medium text-rose-300 hover:text-rose-200">Generate takedown notice</button>}</div>
            </article>
          })}</div>}
          <p className="mt-2 text-[9px] leading-4 text-amber-200/50">Local sample sources and .example contacts are fictional demonstrations, not assertions about real companies. Verify all real-world incidents and official contact details before acting.</p>
        </section>

        <div className="grid gap-5 xl:grid-cols-[1.05fr_.95fr]">
          <section>
            <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-white"><ShieldCheck size={15} className="text-rose-300" />Breach history timeline</h3>
            {result.breaches.length === 0 ? <div className="flex items-center gap-3 rounded-xl border border-emerald-500/20 bg-emerald-500/[0.04] p-4 text-xs text-emerald-200"><CheckCircle2 size={16} />No matching records in the local sample dataset.</div> : <div className="space-y-3">{result.breaches.map((breach, index) => <article key={`${breach.source}-${breach.date}`} className="relative rounded-xl border border-slate-800 bg-slate-950/60 p-4"><div className="mb-3 flex items-start justify-between gap-3"><div className="flex gap-3"><span className="mt-1.5 h-2 w-2 shrink-0 rounded-full bg-rose-400 ring-4 ring-rose-500/10" /><div><p className="text-xs font-semibold text-slate-100">{breach.source}</p><p className="mt-1 text-[10px] text-slate-500">{breach.category || 'Exposure event'} · {breach.date}</p></div></div><SeverityTag severity={breach.severity} /></div><p className="pl-5 text-[10px] leading-5 text-slate-400">Exposed fields: {breach.leaked_data.join(', ')}</p>{index < result.breaches.length - 1 && <span className="absolute -bottom-3 left-[23px] h-3 border-l border-slate-700" />}</article>)}</div>}
          </section>

          <section>
            <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-white"><Globe size={15} className="text-indigo-300" />Public OSINT exposures</h3>
            {result.public_exposures.length === 0 ? <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4 text-[11px] leading-5 text-slate-400">{result.github_status === 'skipped' ? 'GitHub lookup skipped — no address was shared with GitHub.' : result.github_status === 'ok' ? 'No repositories matched. GitHub repository search does not inspect every code file or commit.' : 'GitHub search is currently unavailable or rate-limited; retry later.'}<p className="mt-2 text-[9px] uppercase tracking-wider text-slate-600">Lookup status: {result.github_status.replace('_', ' ')}</p></div> : <div className="space-y-2">{result.public_exposures.map((repo) => <a key={repo.url} href={repo.url} target="_blank" rel="noreferrer" className="flex items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-950/60 p-3 transition hover:border-indigo-500/30"><span className="min-w-0"><span className="block truncate text-xs font-medium text-slate-200">{repo.repo}</span>{repo.description && <span className="mt-1 line-clamp-2 block text-[10px] text-slate-500">{repo.description}</span>}</span><ExternalLink size={14} className="shrink-0 text-slate-500" /></a>)}</div>}

            <div className="mt-5 rounded-xl border border-slate-800 bg-slate-950/50 p-4"><h4 className="mb-3 flex items-center gap-2 text-xs font-semibold text-white"><KeyRound size={14} className="text-emerald-300" />Remediation steps</h4><ul className="space-y-2">{result.recommendations.map((step) => <li key={step} className="flex gap-2 text-[10px] leading-5 text-slate-400"><CheckCircle2 size={13} className="mt-0.5 shrink-0 text-emerald-400" />{step}</li>)}</ul></div>
          </section>
        </div>
      </section>}
      {selectedNotice && <div role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) setSelectedNotice(null) }} className="fixed inset-0 z-50 grid place-items-center bg-black/70 p-4 backdrop-blur-sm"><section role="dialog" aria-modal="true" aria-labelledby="notice-title" className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-2xl border border-slate-700 bg-slate-900 p-5 shadow-2xl"><div className="flex items-start justify-between gap-3"><div><p className="text-[9px] font-bold uppercase tracking-[0.18em] text-rose-300">Privacy request template</p><h2 id="notice-title" className="mt-1 text-lg font-semibold text-white">{selectedNotice.platform_name}</h2><p className="mt-1 text-[10px] text-slate-400">To: {selectedNotice.to}</p></div><button onClick={() => setSelectedNotice(null)} aria-label="Close dialog" className="rounded-lg p-2 text-slate-400 hover:bg-slate-800 hover:text-white"><X size={16} /></button></div><p className="mt-4 text-[10px] leading-5 text-amber-200/70">Example GDPR / India DPDP Act 2023 language, not legal advice. Verify the company’s official privacy contact; replace the account placeholder before sending.</p><pre className="mt-4 whitespace-pre-wrap rounded-xl border border-slate-800 bg-slate-950 p-4 font-sans text-[10px] leading-5 text-slate-300">{selectedNotice.body}</pre><div className="mt-4 flex flex-wrap justify-end gap-2"><button onClick={() => copyText(selectedNotice.body)} className="inline-flex items-center gap-2 rounded-lg bg-rose-500 px-3 py-2 text-[10px] font-semibold text-white hover:bg-rose-400"><Copy size={13} />Copy notice</button><button onClick={() => setSelectedNotice(null)} className="rounded-lg border border-slate-700 px-3 py-2 text-[10px] text-slate-300 hover:text-white">Close</button></div></section></div>}
    </div>
  )
}

function MetricCard({ label, value, icon: Icon, tone, detail }) {
  const color = tone === 'rose' ? 'text-rose-300 bg-rose-500/10' : tone === 'amber' ? 'text-amber-300 bg-amber-500/10' : 'text-emerald-300 bg-emerald-500/10'
  return <article className="rounded-xl border border-slate-800 bg-slate-950/60 p-4"><div className="flex items-center justify-between"><p className="text-[10px] text-slate-500">{label}</p><span className={`grid h-7 w-7 place-items-center rounded-lg ${color}`}><Icon size={14} /></span></div><p className="mt-3 text-2xl font-semibold text-white">{value}</p><p className="mt-1 text-[9px] text-slate-600">{detail}</p></article>
}
