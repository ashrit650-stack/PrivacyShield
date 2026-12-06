import { useEffect, useState } from 'react'
import {
  ArrowDownToLine, ArrowRight, BellRing, Bot, CheckCircle2, Clock3,
  FileText, Info, ShieldCheck, Sparkles,
} from 'lucide-react'
import { apiDownload, apiRequest } from '../api'

const SCAN_LABELS = {
  email: 'Breach investigation',
  text: 'Code security scan',
  file: 'File leak inspection',
}

const SCAN_VIEWS = { email: 'email', text: 'code', file: 'file' }

function formatTimestamp(value) {
  return new Date(value).toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  })
}

export function ReportsView({ token, organizationId = '' }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const [history, setHistory] = useState([])

  useEffect(() => {
    let active = true
    apiRequest('/history?page=1&page_size=30', token)
      .then((data) => { if (active) setHistory(data.items) })
      .catch((requestError) => { if (active) setError(requestError.message) })
    return () => { active = false }
  }, [token, organizationId])

  async function exportData() {
    setBusy(true)
    setError('')
    setMessage('')
    try {
      const data = await apiRequest('/settings/export', token)
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = `privacyshield-export-${new Date().toISOString().slice(0, 10)}.json`
      link.click()
      window.setTimeout(() => URL.revokeObjectURL(url), 1000)
      setMessage('Your saved investigation summaries and tracked aliases were exported.')
    } catch (requestError) {
      setError(requestError.message)
    } finally {
      setBusy(false)
    }
  }

  async function downloadReport(id, format) {
    setError('')
    try {
      const blob = await apiDownload(`/reports/${id}/${format}`, token)
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = `privacyshield-report-${id}.${format}`
      link.click()
      window.setTimeout(() => URL.revokeObjectURL(url), 1000)
    } catch (requestError) {
      setError(requestError.message)
    }
  }

  return (
    <div className="space-y-7">
      <header>
        <p className="mb-2 flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.18em] text-rose-300"><FileText size={15} /> Reports</p>
        <h1 className="text-3xl font-semibold tracking-tight text-white sm:text-4xl">Report center</h1>
        <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-400">Download persisted, masked findings as JSON or PDF. Raw scan content is not retained.</p>
      </header>

      <section className="grid gap-4 lg:grid-cols-2">
        <article className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6">
          <span className="grid h-11 w-11 place-items-center rounded-xl border border-indigo-400/15 bg-indigo-400/[0.06] text-indigo-300"><ArrowDownToLine size={19} /></span>
          <h2 className="mt-5 text-lg font-semibold text-white">Saved data export</h2>
          <p className="mt-2 text-sm leading-6 text-slate-400">Download your saved investigation summaries and tracked aliases as JSON. Raw scan content and integration keys are not included.</p>
          <button type="button" onClick={exportData} disabled={busy} className="mt-5 inline-flex min-h-10 items-center gap-2 rounded-xl bg-indigo-500 px-4 text-sm font-semibold text-white transition hover:bg-indigo-400 disabled:cursor-wait disabled:opacity-60">
            <ArrowDownToLine size={16} />{busy ? 'Preparing export…' : 'Export saved data'}
          </button>
        </article>
        <article className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6">
          <span className="grid h-11 w-11 place-items-center rounded-xl border border-rose-400/15 bg-rose-400/[0.06] text-rose-300"><ShieldCheck size={19} /></span>
          <h2 className="mt-5 text-lg font-semibold text-white">Investigation reports</h2>
          <p className="mt-2 text-sm leading-6 text-slate-400">Each report is generated from authorized saved investigation records and contains masked values only.</p>
          <div className="mt-5 space-y-2">
            {history.map((item) => <div key={item.id} className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-800 bg-slate-950/50 p-3"><span className="min-w-0 flex-1"><span className="block text-xs font-medium capitalize text-slate-200">{item.scan_type} investigation · risk {item.risk_score}/100</span><span className="mt-1 block text-[10px] text-slate-500">{formatTimestamp(item.created_at)} · {item.leak_count} finding(s)</span></span><button type="button" onClick={() => downloadReport(item.id, 'json')} className="inline-flex items-center gap-1 rounded-lg border border-slate-700 px-2.5 py-2 text-[10px] text-slate-300"><ArrowDownToLine size={12} />JSON</button><button type="button" onClick={() => downloadReport(item.id, 'pdf')} className="inline-flex items-center gap-1 rounded-lg border border-slate-700 px-2.5 py-2 text-[10px] text-slate-300"><ArrowDownToLine size={12} />PDF</button></div>)}
            {!history.length && <p className="rounded-xl border border-slate-800 bg-slate-950/50 p-4 text-xs text-slate-500">No saved investigations are available for reports.</p>}
          </div>
        </article>
      </section>

      <div className="flex items-start gap-3 rounded-xl border border-amber-400/15 bg-amber-400/[0.04] p-4 text-sm leading-6 text-amber-100/80">
        <Info size={17} className="mt-0.5 shrink-0 text-amber-300" />
        <p>Only scanner findings that were already masked before persistence are included. Historical email lookups retain summary metadata, not breach response payloads.</p>
      </div>
      {message && <p role="status" className="rounded-xl border border-emerald-400/20 bg-emerald-400/[0.05] p-4 text-sm text-emerald-200">{message}</p>}
      {error && <p role="alert" className="rounded-xl border border-rose-400/20 bg-rose-400/[0.05] p-4 text-sm text-rose-200">{error}</p>}
    </div>
  )
}

export function NotificationsView({ data, loading, error, onRetry, onNavigate }) {
  return (
    <div className="space-y-7">
      <header className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <div>
          <p className="mb-2 flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.18em] text-rose-300"><BellRing size={15} /> Risk signals</p>
          <h1 className="text-3xl font-semibold tracking-tight text-white sm:text-4xl">Notifications</h1>
          <p className="mt-2 text-sm leading-6 text-slate-400">Recent saved investigations that meet your configured risk threshold.</p>
        </div>
        <button type="button" onClick={onRetry} disabled={loading} className="inline-flex min-h-10 items-center gap-2 self-start rounded-xl border border-slate-700 bg-slate-900 px-4 text-sm font-medium text-slate-200 hover:border-slate-500 disabled:opacity-50 sm:self-auto">
          <Clock3 size={15} /> Refresh
        </button>
      </header>

      <div className="flex items-start gap-3 rounded-xl border border-indigo-400/15 bg-indigo-400/[0.05] p-4 text-sm leading-6 text-indigo-100/80">
        <Info size={17} className="mt-0.5 shrink-0 text-indigo-300" />
        <p>This is a history-based risk signal feed, not push/email delivery or read/unread tracking. It shows the latest 20 matching saved investigations.</p>
      </div>
      {error && <p role="alert" className="rounded-xl border border-rose-400/20 bg-rose-400/[0.05] p-4 text-sm text-rose-200">{error}</p>}

      {loading && !data ? (
        <div role="status" className="grid min-h-48 place-items-center rounded-2xl border border-slate-800 bg-slate-900/70 text-sm text-slate-400">
          Loading risk signals…
        </div>
      ) : !data ? (
        <div className="grid min-h-48 place-items-center rounded-2xl border border-slate-800 bg-slate-900/70 p-6 text-center">
          <div><p className="text-sm text-slate-300">Risk signals are unavailable.</p><button type="button" onClick={onRetry} className="mt-3 text-sm font-semibold text-indigo-300 hover:text-indigo-200">Try again</button></div>
        </div>
      ) : data.recent_alerts.length ? (
        <section className="overflow-hidden rounded-2xl border border-slate-800 bg-slate-900/70">
          <div className="border-b border-slate-800 px-5 py-4">
            <p className="text-sm font-semibold text-white">{data.metrics.alert_count} saved investigation(s) meet your threshold</p>
            <p className="mt-1 text-xs text-slate-500">Configured threshold: {data.alert_threshold}/100</p>
          </div>
          <ul className="divide-y divide-slate-800/80">
            {data.recent_alerts.map((item) => (
              <li key={item.id}>
                <button type="button" onClick={() => onNavigate(SCAN_VIEWS[item.scan_type] || 'history')} className="flex w-full items-center gap-4 px-5 py-4 text-left transition hover:bg-slate-800/40">
                  <span className="grid h-10 w-10 shrink-0 place-items-center rounded-xl border border-rose-400/15 bg-rose-400/[0.06] text-rose-300"><BellRing size={17} /></span>
                  <span className="min-w-0 flex-1">
                    <span className="block text-sm font-medium text-slate-200">{SCAN_LABELS[item.scan_type] || 'Investigation'}</span>
                    <span className="mt-1 block text-xs text-slate-500">{formatTimestamp(item.created_at)} · {item.leak_count} recorded item(s)</span>
                  </span>
                  <span className="flex items-center gap-2 text-sm font-semibold text-rose-300">{item.risk_score}/100 <ArrowRight size={15} /></span>
                </button>
              </li>
            ))}
          </ul>
        </section>
      ) : (
        <div className="grid min-h-56 place-items-center rounded-2xl border border-slate-800 bg-slate-900/70 p-6 text-center">
          <div>
            <CheckCircle2 className="mx-auto text-emerald-300" size={26} />
            <h2 className="mt-3 text-base font-semibold text-white">No matching saved alerts</h2>
            <p className="mt-1 max-w-md text-sm leading-6 text-slate-400">Investigations at or above your configured threshold will appear here when history saving is enabled.</p>
          </div>
        </div>
      )}
    </div>
  )
}

export function AssistantView({ onNavigate }) {
  return (
    <div className="space-y-7">
      <header>
        <p className="mb-2 flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.18em] text-indigo-300"><Bot size={15} /> AI security assistant</p>
        <h1 className="text-3xl font-semibold tracking-tight text-white sm:text-4xl">Security copilot</h1>
        <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-400">A privacy-first assistant experience is planned for a future phase.</p>
      </header>
      <section className="rounded-2xl border border-indigo-400/15 bg-gradient-to-br from-indigo-400/[0.08] to-slate-900/70 p-6 sm:p-8">
        <span className="grid h-12 w-12 place-items-center rounded-2xl border border-indigo-300/20 bg-indigo-300/10 text-indigo-200"><Sparkles size={21} /></span>
        <h2 className="mt-5 text-xl font-semibold text-white">Not connected or enabled</h2>
        <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-300">
          PrivacyShield does not currently send investigation data to an AI provider. This view is informational; no prompt, scan, or account data is transmitted.
        </p>
        <button type="button" onClick={() => onNavigate('code')} className="mt-6 inline-flex min-h-10 items-center gap-2 rounded-xl border border-slate-700 bg-slate-950/60 px-4 text-sm font-semibold text-slate-200 hover:border-slate-500">
          Use the local code scanner <ArrowRight size={15} />
        </button>
      </section>
      <div className="grid gap-3 md:grid-cols-3">
        {[
          ['Local redaction first', 'Any future assistant should redact secrets before an external request.'],
          ['Explicit consent', 'External analysis must be opt-in and explain exactly what leaves the app.'],
          ['Human-reviewed guidance', 'Recommendations should be evidence-based and never execute changes automatically.'],
        ].map(([title, body]) => (
          <article key={title} className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <h3 className="text-sm font-semibold text-slate-200">{title}</h3>
            <p className="mt-2 text-xs leading-5 text-slate-400">{body}</p>
          </article>
        ))}
      </div>
    </div>
  )
}
