import { useCallback, useEffect, useState } from 'react'
import { AlertTriangle, ArrowDownToLine, Clock3, LoaderCircle, RefreshCw, ShieldCheck, Trash2 } from 'lucide-react'
import { apiDownload, apiRequest } from '../api'
import { ErrorMessage } from './InvestigationUI'

const PAGE_SIZE = 25

export default function HistoryView({ token, notify, organizationId = '', organizationRole = '' }) {
  const [history, setHistory] = useState({ items: [], total: 0, page: 1, pages: 0 })
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [searchText, setSearchText] = useState('')
  const [activeFilter, setActiveFilter] = useState('')
  const [scanType, setScanType] = useState('')
  const [sortOrder, setSortOrder] = useState('desc')
  const [page, setPage] = useState(1)
  const [selected, setSelected] = useState(null)
  const [refreshVersion, setRefreshVersion] = useState(0)

  const loadHistory = useCallback(() => {
    setError('')
    setLoading(true)
    setRefreshVersion((version) => version + 1)
  }, [])

  useEffect(() => {
    let active = true
    const params = new URLSearchParams({ page: String(page), page_size: String(PAGE_SIZE), sort_order: sortOrder })
    if (activeFilter) params.set('q', activeFilter)
    if (scanType) params.set('scan_type', scanType)
    apiRequest(`/history?${params}`, token)
      .then((data) => { if (active) setHistory(data) })
      .catch((requestError) => { if (active) setError(requestError.message) })
      .finally(() => { if (active) setLoading(false) })
    return () => { active = false }
  }, [token, organizationId, activeFilter, scanType, sortOrder, page, refreshVersion])

  async function openInvestigation(id) {
    setError('')
    try {
      setSelected(await apiRequest(`/history/${id}`, token))
    } catch (requestError) {
      setError(requestError.message)
    }
  }

  async function deleteInvestigation(id) {
    if (!window.confirm('Delete this saved investigation and its masked findings?')) return
    setError('')
    try {
      await apiRequest(`/history/${id}`, token, { method: 'DELETE' })
      if (selected?.id === id) setSelected(null)
      loadHistory()
      notify?.('Investigation deleted.')
    } catch (requestError) {
      setError(requestError.message)
    }
  }

  async function clearHistory() {
    if (!window.confirm('Clear all personal investigation history? This cannot be undone.')) return
    setError('')
    setNotice('')
    try {
      await apiRequest('/history', token, { method: 'DELETE' })
      setSelected(null)
      setNotice('Your investigation history has been cleared.')
      loadHistory()
      notify?.('History cleared.')
    } catch (requestError) {
      setError(requestError.message)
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

  const items = history.items || []
  const canClearHistory = !organizationId || organizationRole === 'admin'
  return (
    <div>
      <div className="mb-6 flex flex-wrap items-end justify-between gap-3">
        <div><p className="mb-2 flex items-center gap-2 text-[10px] font-bold uppercase tracking-[0.2em] text-rose-300"><Clock3 size={13} />Local audit trail</p><h1 className="text-2xl font-semibold tracking-tight text-white sm:text-3xl">Investigation history</h1><p className="mt-2 text-sm text-slate-400">{history.total} saved, user-scoped investigation(s) with masked details.</p></div>
        <div className="flex gap-2"><button onClick={loadHistory} disabled={loading} className="inline-flex items-center gap-2 rounded-lg border border-slate-700 px-3 py-2 text-[10px] text-slate-300 hover:border-slate-500 disabled:opacity-50"><RefreshCw size={13} className={loading ? 'animate-spin' : ''} />Refresh</button>{canClearHistory && <button onClick={clearHistory} disabled={!items.length || loading} className="inline-flex items-center gap-2 rounded-lg border border-rose-500/20 px-3 py-2 text-[10px] text-rose-300 hover:bg-rose-500/[0.06] disabled:cursor-not-allowed disabled:opacity-40"><Trash2 size={13} />Clear {organizationId ? 'workspace' : 'personal'} history</button>}</div>
      </div>
      <form onSubmit={(event) => { event.preventDefault(); setPage(1); setActiveFilter(searchText.trim()) }} className="mb-4 grid gap-2 sm:grid-cols-[1fr_150px_130px_auto]">
        <input value={searchText} onChange={(event) => setSearchText(event.target.value)} maxLength={100} placeholder="Filter by scan type or target hash…" className="field-control min-w-0 text-xs" />
        <select value={scanType} onChange={(event) => { setScanType(event.target.value); setPage(1) }} className="field-control text-xs"><option value="">All scan types</option><option value="email">Email</option><option value="text">Text</option><option value="file">File</option></select>
        <select value={sortOrder} onChange={(event) => { setSortOrder(event.target.value); setPage(1) }} className="field-control text-xs"><option value="desc">Newest first</option><option value="asc">Oldest first</option></select>
        <button className="rounded-xl border border-slate-700 px-4 text-[10px] text-slate-300 hover:border-slate-500">Search</button>
      </form>
      <div className="mb-4 flex items-start gap-2 rounded-xl border border-indigo-500/15 bg-indigo-500/[0.04] p-3 text-[10px] leading-5 text-indigo-100/70"><ShieldCheck size={14} className="mt-0.5 shrink-0 text-indigo-300" />Raw target content is never saved. Reports retain masked values and safe finding metadata only; target identifiers are SHA-256 digests.</div>
      {notice && <p role="status" className="mb-4 rounded-lg border border-emerald-500/20 bg-emerald-500/[0.05] px-3 py-2 text-xs text-emerald-200">{notice}</p>}
      <ErrorMessage>{error}</ErrorMessage>
      <div className="overflow-hidden rounded-2xl border border-slate-800 bg-slate-900/65">
        {loading ? <div className="flex items-center justify-center gap-2 p-14 text-xs text-slate-400"><LoaderCircle size={15} className="animate-spin" />Loading your history…</div> : !items.length ? <div className="p-14 text-center"><div className="mx-auto grid h-11 w-11 place-items-center rounded-xl border border-slate-800 bg-slate-950 text-slate-500"><Clock3 size={18} /></div><p className="mt-4 text-xs font-medium text-slate-300">No investigations match</p><p className="mt-1 text-[10px] text-slate-500">Completed, auto-saved scans will appear here.</p></div> : <div className="overflow-x-auto"><table className="w-full min-w-[760px] text-left text-xs"><thead className="border-b border-slate-800 bg-slate-950/60 text-[9px] uppercase tracking-[0.14em] text-slate-500"><tr><th className="px-5 py-3 font-semibold">Date / time</th><th className="px-5 py-3 font-semibold">Investigation</th><th className="px-5 py-3 font-semibold">Target hash</th><th className="px-5 py-3 font-semibold">Findings</th><th className="px-5 py-3 font-semibold">Risk</th><th className="px-5 py-3 font-semibold">Actions</th></tr></thead><tbody className="divide-y divide-slate-800/80">{items.map((item) => <tr key={item.id} className="text-slate-300 hover:bg-slate-800/30"><td className="whitespace-nowrap px-5 py-3.5 text-[10px] text-slate-400">{new Date(item.created_at).toLocaleString()}</td><td className="px-5 py-3.5 capitalize">{item.scan_type}</td><td className="px-5 py-3.5 font-mono text-[9px] text-slate-500">{item.target_hash.slice(0, 20)}…</td><td className="px-5 py-3.5"><span className="inline-flex items-center gap-1.5"><AlertTriangle size={12} className={item.leak_count ? 'text-amber-300' : 'text-emerald-300'} />{item.leak_count}</span></td><td className={`px-5 py-3.5 font-semibold ${item.risk_score >= 70 ? 'text-rose-300' : item.risk_score > 0 ? 'text-amber-300' : 'text-emerald-300'}`}>{item.risk_score}/100</td><td className="px-5 py-3.5"><div className="flex gap-2"><button type="button" onClick={() => openInvestigation(item.id)} className="text-[10px] text-indigo-300 hover:text-indigo-200">Open</button>{item.can_delete && <button type="button" onClick={() => deleteInvestigation(item.id)} aria-label={`Delete investigation ${item.id}`} className="text-rose-300 hover:text-rose-200"><Trash2 size={13} /></button>}</div></td></tr>)}</tbody></table></div>}
      </div>
      {history.pages > 1 && <div className="mt-3 flex items-center justify-between text-xs text-slate-400"><span>Page {history.page} of {history.pages}</span><div className="flex gap-2"><button type="button" disabled={page <= 1 || loading} onClick={() => setPage((value) => value - 1)} className="rounded-lg border border-slate-700 px-3 py-2 disabled:opacity-40">Previous</button><button type="button" disabled={page >= history.pages || loading} onClick={() => setPage((value) => value + 1)} className="rounded-lg border border-slate-700 px-3 py-2 disabled:opacity-40">Next</button></div></div>}
      {selected && <section className="mt-5 rounded-2xl border border-indigo-400/20 bg-slate-900/70 p-5 sm:p-6">
        <div className="flex flex-wrap items-start justify-between gap-3"><div><p className="text-[10px] font-bold uppercase tracking-[0.16em] text-indigo-300">Saved investigation #{selected.id}</p><h2 className="mt-1 text-lg font-semibold capitalize text-white">{selected.scan_type} · risk {selected.risk_score}/100</h2><p className="mt-1 text-xs text-slate-500">{new Date(selected.created_at).toLocaleString()} · {selected.leak_count} finding(s)</p></div><div className="flex flex-wrap gap-2"><button type="button" onClick={() => downloadReport(selected.id, 'json')} className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 px-3 py-2 text-[10px] text-slate-300"><ArrowDownToLine size={13} />JSON</button><button type="button" onClick={() => downloadReport(selected.id, 'pdf')} className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 px-3 py-2 text-[10px] text-slate-300"><ArrowDownToLine size={13} />PDF</button><button type="button" onClick={() => setSelected(null)} className="rounded-lg border border-slate-700 px-3 py-2 text-[10px] text-slate-300">Close</button></div></div>
        {selected.findings?.length ? <div className="mt-4 space-y-3">{selected.findings.map((finding, index) => <article key={`${finding.hash}-${index}`} className="rounded-xl border border-slate-800 bg-slate-950/60 p-4"><div className="flex flex-wrap items-center justify-between gap-2"><h3 className="text-sm font-semibold text-slate-200">{finding.type} <span className="text-xs font-normal text-slate-500">· line {finding.line_number}</span></h3><span className="rounded-full border border-amber-400/20 px-2 py-1 text-[9px] capitalize text-amber-200">{finding.severity}</span></div><p className="mt-2 font-mono text-xs text-slate-300">{finding.masked_value}</p><p className="mt-2 text-xs leading-5 text-slate-400">{finding.explanation}</p><p className="mt-1 text-xs leading-5 text-emerald-200/80">Remediation: {finding.remediation}</p></article>)}</div> : <p className="mt-5 rounded-xl border border-slate-800 bg-slate-950/50 p-4 text-sm text-slate-500">This record contains summary metadata only; no detailed findings were retained.</p>}
      </section>}
    </div>
  )
}
