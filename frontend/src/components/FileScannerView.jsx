import { useRef, useState } from 'react'
import { CheckCircle2, CloudUpload, FileSearch, Fingerprint, LoaderCircle, Upload } from 'lucide-react'
import { apiRequest } from '../api'
import { ErrorMessage, ResultActions, RiskGauge, SeverityTag } from './InvestigationUI'

const ACCEPTED_TYPES = /\.(txt|csv|json|env|log)$/i

export default function FileScannerView({ token, notify }) {
  const [file, setFile] = useState(null)
  const [dragging, setDragging] = useState(false)
  const [result, setResult] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const inputRef = useRef(null)

  function chooseFile(nextFile) {
    if (!nextFile) return
    setResult(null)
    if (!ACCEPTED_TYPES.test(nextFile.name)) {
      setFile(null)
      setError('Choose a .env, .log, .csv, .txt, or .json file.')
      return
    }
    if (nextFile.size > 1_000_000) {
      setFile(null)
      setError('File exceeds the 1 MB scan limit.')
      return
    }
    setError('')
    setFile(nextFile)
  }

  async function submit(event) {
    event.preventDefault()
    if (!file) return
    setBusy(true)
    setError('')
    setResult(null)
    try {
      const body = new FormData()
      body.append('file', file)
      setResult(await apiRequest('/scan/file', token, { method: 'POST', body }))
      notify?.('File scan complete.')
    } catch (requestError) {
      setError(requestError.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div>
      <div className="mb-6"><p className="mb-2 flex items-center gap-2 text-[10px] font-bold uppercase tracking-[0.2em] text-rose-300"><FileSearch size={13} />Artifact inspection</p><h1 className="text-2xl font-semibold tracking-tight text-white sm:text-3xl">File leak inspector</h1><p className="mt-2 max-w-2xl text-sm leading-6 text-slate-400">Scan text-based config, exports, and logs for accidentally exposed personal data and credentials.</p></div>
      <form onSubmit={submit} className="rounded-2xl border border-slate-800 bg-slate-900/65 p-5 sm:p-6">
        <div className="mb-5 flex items-start gap-3"><div className="grid h-10 w-10 shrink-0 place-items-center rounded-xl border border-rose-500/20 bg-rose-500/10 text-rose-300"><CloudUpload size={18} /></div><div><p className="text-[10px] font-bold uppercase tracking-[0.2em] text-rose-300">Local file scan</p><h2 className="mt-1 text-lg font-semibold text-white">Choose an artifact to inspect</h2><p className="mt-1 text-xs leading-5 text-slate-400">UTF-8 .env, .log, .csv, .txt, or .json · maximum 1 MB</p></div></div>
        <input ref={inputRef} type="file" accept=".env,.log,.csv,.txt,.json,text/plain,text/csv,application/json" className="hidden" onChange={(event) => chooseFile(event.target.files?.[0])} />
        <div onDragEnter={(event) => { event.preventDefault(); setDragging(true) }} onDragOver={(event) => event.preventDefault()} onDragLeave={(event) => { event.preventDefault(); setDragging(false) }} onDrop={(event) => { event.preventDefault(); setDragging(false); chooseFile(event.dataTransfer.files?.[0]) }} className={`rounded-2xl border border-dashed p-9 text-center transition ${dragging ? 'border-rose-400 bg-rose-500/[0.06]' : 'border-slate-700 bg-slate-950/50 hover:border-slate-500'}`}>
          <div className="mx-auto grid h-12 w-12 place-items-center rounded-2xl border border-slate-700 bg-slate-900 text-rose-300"><Upload size={20} /></div>
          <p className="mt-4 text-sm font-medium text-slate-200">{file ? file.name : 'Drop a file here, or browse'}</p><p className="mt-1 text-[10px] text-slate-500">{file ? `${(file.size / 1024).toFixed(1)} KB · ready to scan` : 'File content is processed in memory and never saved in scan history.'}</p>
          <button type="button" onClick={() => inputRef.current?.click()} className="mt-4 rounded-lg border border-slate-700 px-3 py-2 text-[10px] font-medium text-slate-300 transition hover:border-slate-500 hover:text-white">Choose file</button>
        </div>
        <div className="mt-4 flex flex-wrap items-center justify-between gap-3"><p className="text-[10px] text-slate-500">History contains only a hash and anonymous scan summary.</p><button disabled={busy || !file} className="inline-flex items-center gap-2 rounded-xl bg-rose-500 px-4 py-2.5 text-xs font-semibold text-white transition hover:bg-rose-400 disabled:cursor-not-allowed disabled:opacity-40">{busy ? <LoaderCircle size={14} className="animate-spin" /> : <FileSearch size={14} />}{busy ? 'Scanning file…' : 'Inspect file'}</button></div>
        <ErrorMessage>{error}</ErrorMessage>
      </form>

      {result && <section id="print-report" className="mt-5 rounded-2xl border border-slate-800 bg-slate-900/65 p-5 sm:p-6">
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-5"><div><p className="text-[9px] font-bold uppercase tracking-[0.18em] text-slate-500">File scan results</p><h2 className="mt-1 text-lg font-semibold text-white">{file.name}</h2><p className="mt-2 flex items-center gap-1.5 break-all font-mono text-[9px] text-slate-500"><Fingerprint size={12} className="shrink-0" />SHA-256 · {result.target_hash}</p></div><RiskGauge score={result.risk_score} /></div>
        <div className="flex flex-wrap items-center justify-between gap-3 py-4"><p className="text-xs text-slate-400"><span className="font-semibold text-white">{result.total_leaks_found}</span> finding(s)</p><ResultActions result={result} reportName="file-scan" /></div>
        {!result.findings.length ? <div className="flex items-center gap-2 rounded-xl border border-emerald-500/20 bg-emerald-500/[0.04] p-4 text-xs text-emerald-200"><CheckCircle2 size={15} />No supported patterns detected in this file.</div> : <div className="space-y-2">{result.findings.map((finding, index) => <div key={`${finding.hash}-${finding.line_number}-${index}`} className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-950/60 p-3"><div className="flex items-center gap-3"><span className="rounded-md border border-slate-800 px-2 py-1 font-mono text-[9px] text-slate-500">L{finding.line_number}</span><div><p className="text-[10px] font-medium text-slate-200">{finding.type.replaceAll('_', ' ')}</p><p className="mt-1 font-mono text-[10px] text-slate-400">{finding.masked_value}</p></div></div><SeverityTag severity={finding.severity} /></div>)}</div>}
      </section>}
    </div>
  )
}
