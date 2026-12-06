import { useRef, useState } from 'react'
import { CloudUpload, FileSearch, LoaderCircle, Upload } from 'lucide-react'
import { apiRequest } from '../api'
import { isSupportedScanFile, SUPPORTED_SCAN_FILE_ACCEPT } from '../scannerUtils'
import { ErrorMessage } from './InvestigationUI'
import ScannerResults from './ScannerResults'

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
    if (!isSupportedScanFile(nextFile)) {
      setFile(null)
      setError('Choose a supported source, text, configuration, or log file.')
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
      <div className="mb-6">
        <p className="mb-2 flex items-center gap-2 text-[10px] font-bold uppercase tracking-[0.2em] text-rose-300"><FileSearch size={13} />Artifact inspection</p>
        <h1 className="text-2xl font-semibold tracking-tight text-white sm:text-3xl">File leak inspector</h1>
        <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-400">Inspect supported source, configuration, and text files for sensitive patterns. Original contents are scanned in memory, never executed or stored; masked findings may be saved when history is enabled.</p>
      </div>

      <form onSubmit={submit} className="rounded-2xl border border-slate-800 bg-slate-900/65 p-5 sm:p-6">
        <div className="mb-5 flex items-start gap-3">
          <div className="grid h-10 w-10 shrink-0 place-items-center rounded-xl border border-rose-500/20 bg-rose-500/10 text-rose-300"><CloudUpload size={18} /></div>
          <div>
            <p className="text-[10px] font-bold uppercase tracking-[0.2em] text-rose-300">Local file scan</p>
            <h2 className="mt-1 text-lg font-semibold text-white">Choose an artifact to inspect</h2>
            <p className="mt-1 text-xs leading-5 text-slate-400">Python, Java, JavaScript, TypeScript, JSON, HTML, CSS, ENV, TXT, CSV, or LOG · maximum 1 MB</p>
          </div>
        </div>

        <input ref={inputRef} type="file" accept={SUPPORTED_SCAN_FILE_ACCEPT} className="hidden" onChange={(event) => chooseFile(event.target.files?.[0])} />
        <div
          onDragEnter={(event) => { event.preventDefault(); setDragging(true) }}
          onDragOver={(event) => event.preventDefault()}
          onDragLeave={(event) => { event.preventDefault(); setDragging(false) }}
          onDrop={(event) => { event.preventDefault(); setDragging(false); chooseFile(event.dataTransfer.files?.[0]) }}
          className={`rounded-2xl border border-dashed p-9 text-center transition ${dragging ? 'border-rose-400 bg-rose-500/[0.06]' : 'border-slate-700 bg-slate-950/50 hover:border-slate-500'}`}
        >
          <div className="mx-auto grid h-12 w-12 place-items-center rounded-2xl border border-slate-700 bg-slate-900 text-rose-300"><Upload size={20} /></div>
          <p className="mt-4 break-all text-sm font-medium text-slate-200">{file ? file.name : 'Drop a file here, or browse'}</p>
          <p className="mt-1 text-[10px] text-slate-500">{file ? `${(file.size / 1024).toFixed(1)} KB · ready to scan` : 'Original content is processed in memory; history stores the hash and masked finding details.'}</p>
          <button type="button" onClick={() => inputRef.current?.click()} className="mt-4 rounded-lg border border-slate-700 px-3 py-2 text-[10px] font-medium text-slate-300 transition hover:border-slate-500 hover:text-white">Choose file</button>
        </div>

        <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
          <p className="text-[10px] text-slate-500">The server enforces extension and size restrictions.</p>
          <button disabled={busy || !file} className="inline-flex items-center gap-2 rounded-xl bg-rose-500 px-4 py-2.5 text-xs font-semibold text-white transition hover:bg-rose-400 disabled:cursor-not-allowed disabled:opacity-40">
            {busy ? <LoaderCircle size={14} className="animate-spin" /> : <FileSearch size={14} />}
            {busy ? 'Scanning file…' : 'Inspect file'}
          </button>
        </div>
        {busy && <div role="status" aria-live="polite" className="mt-4 rounded-lg border border-slate-800 bg-slate-950/60 p-3"><p className="text-[10px] text-slate-300">Inspecting locally in memory…</p><div className="mt-2 h-1 overflow-hidden rounded-full bg-slate-800"><div className="h-full w-1/3 animate-pulse rounded-full bg-rose-400" /></div></div>}
        <ErrorMessage>{error}</ErrorMessage>
      </form>

      {result && <ScannerResults result={result} reportName="file-scan" />}
    </div>
  )
}
