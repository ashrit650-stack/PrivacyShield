import { useCallback, useEffect, useState } from 'react'
import { AlertTriangle, Clock3, LoaderCircle, RefreshCw, ShieldCheck, Trash2 } from 'lucide-react'
import { apiRequest } from '../api'
import { ErrorMessage } from './InvestigationUI'

export default function HistoryView({ token, notify }) {
  const [history, setHistory] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [searchText, setSearchText] = useState('')
  const [activeFilter, setActiveFilter] = useState('')
  const [refreshVersion, setRefreshVersion] = useState(0)

  const loadHistory = useCallback(() => {
    setError('')
    setLoading(true)
    setRefreshVersion((version) => version + 1)
  }, [])

  useEffect(() => {
    let active = true
    const query = activeFilter ? `?q=${encodeURIComponent(activeFilter)}` : ''
    apiRequest(`/history${query}`, token)
      .then((items) => { if (active) setHistory(items) })
      .catch((requestError) => { if (active) setError(requestError.message) })
      .finally(() => { if (active) setLoading(false) })
    return () => { active = false }
  }, [token, activeFilter, refreshVersion])

  async function clearHistory() {
    if (!window.confirm('Clear all investigation history for this account? This cannot be undone.')) return
    setError('')
    setNotice('')
    try {
      await apiRequest('/history', token, { method: 'DELETE' })
      setHistory([])
      setNotice('Your investigation history has been cleared.')
      notify?.('History cleared.')
    } catch (requestError) {
      setError(requestError.message)
    }
  }

  return (
    <div>
      <div className="mb-6 flex flex-wrap items-end justify-between gap-3"><div><p className="mb-2 flex items-center gap-2 text-[10px] font-bold uppercase tracking-[0.2em] text-rose-300"><Clock3 size={13} />Local audit trail</p><h1 className="text-2xl font-semibold tracking-tight text-white sm:text-3xl">Scan & alert history</h1><p className="mt-2 text-sm text-slate-400">Only your account’s latest 200 anonymized investigation summaries are shown.</p></div><div className="flex gap-2"><button onClick={loadHistory} disabled={loading} className="inline-flex items-center gap-2 rounded-lg border border-slate-700 px-3 py-2 text-[10px] text-slate-300 hover:border-slate-500 disabled:opacity-50"><RefreshCw size={13} className={loading ? 'animate-spin' : ''} />Refresh</button><button onClick={clearHistory} disabled={!history.length || loading} className="inline-flex items-center gap-2 rounded-lg border border-rose-500/20 px-3 py-2 text-[10px] text-rose-300 hover:bg-rose-500/[0.06] disabled:cursor-not-allowed disabled:opacity-40"><Trash2 size={13} />Clear history</button></div></div>
      <form onSubmit={(event) => { event.preventDefault(); setLoading(true); setActiveFilter(searchText.trim()) }} className="mb-4 flex gap-2"><input value={searchText} onChange={(event) => setSearchText(event.target.value)} maxLength={100} placeholder="Filter by scan type or target hash…" className="field-control min-w-0 flex-1 text-xs" /><button className="rounded-xl border border-slate-700 px-4 text-[10px] text-slate-300 hover:border-slate-500">Search</button></form>
      <div className="mb-4 flex items-start gap-2 rounded-xl border border-indigo-500/15 bg-indigo-500/[0.04] p-3 text-[10px] leading-5 text-indigo-100/70"><ShieldCheck size={14} className="mt-0.5 shrink-0 text-indigo-300" />Target content and filenames are never shown or saved. The target column contains a SHA-256 digest; deleting history affects only your account.</div>
      {notice && <p role="status" className="mb-4 rounded-lg border border-emerald-500/20 bg-emerald-500/[0.05] px-3 py-2 text-xs text-emerald-200">{notice}</p>}
      <ErrorMessage>{error}</ErrorMessage>
      <div className="overflow-hidden rounded-2xl border border-slate-800 bg-slate-900/65">
        {loading ? <div className="flex items-center justify-center gap-2 p-14 text-xs text-slate-400"><LoaderCircle size={15} className="animate-spin" />Loading your history…</div> : !history.length ? <div className="p-14 text-center"><div className="mx-auto grid h-11 w-11 place-items-center rounded-xl border border-slate-800 bg-slate-950 text-slate-500"><Clock3 size={18} /></div><p className="mt-4 text-xs font-medium text-slate-300">No investigations yet</p><p className="mt-1 text-[10px] text-slate-500">Completed scans will appear here as anonymized summaries.</p></div> : <div className="overflow-x-auto"><table className="w-full min-w-[700px] text-left text-xs"><thead className="border-b border-slate-800 bg-slate-950/60 text-[9px] uppercase tracking-[0.14em] text-slate-500"><tr><th className="px-5 py-3 font-semibold">Date / time</th><th className="px-5 py-3 font-semibold">Investigation</th><th className="px-5 py-3 font-semibold">Target hash</th><th className="px-5 py-3 font-semibold">Alerts</th><th className="px-5 py-3 font-semibold">Risk</th></tr></thead><tbody className="divide-y divide-slate-800/80">{history.map((item) => <tr key={item.id} className="text-slate-300 hover:bg-slate-800/30"><td className="whitespace-nowrap px-5 py-3.5 text-[10px] text-slate-400">{new Date(item.created_at).toLocaleString()}</td><td className="px-5 py-3.5 capitalize">{item.scan_type}</td><td className="px-5 py-3.5 font-mono text-[9px] text-slate-500">{item.target_hash.slice(0, 20)}…</td><td className="px-5 py-3.5"><span className="inline-flex items-center gap-1.5"><AlertTriangle size={12} className={item.leak_count ? 'text-amber-300' : 'text-emerald-300'} />{item.leak_count}</span></td><td className={`px-5 py-3.5 font-semibold ${item.risk_score >= 70 ? 'text-rose-300' : item.risk_score > 0 ? 'text-amber-300' : 'text-emerald-300'}`}>{item.risk_score}/100</td></tr>)}</tbody></table></div>}
      </div>
    </div>
  )
}
