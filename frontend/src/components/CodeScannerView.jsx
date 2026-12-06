import { useMemo, useRef, useState } from 'react'
import { Code2, FileSearch, LoaderCircle, ScanLine, Sparkles, Upload } from 'lucide-react'
import { apiRequest } from '../api'
import { isSupportedScanFile, SUPPORTED_SCAN_FILE_ACCEPT } from '../scannerUtils'
import { ErrorMessage } from './InvestigationUI'
import ScannerResults from './ScannerResults'

const SAMPLE_LEAK = `# Synthetic incident log — all values are for testing
1  contact_email = alex@example.com
2  support_phone = +91 9876543210
3  aadhaar = 1234 5678 9012
4  pan = ABCDE1234F
5  aws_access_key_id = REDACTED_AWS_ACCESS_KEY_ID
6  api_key = "SyntheticDevKey_7x9p2m4q"
7  test_card = 4111 1111 1111 1111`

const PASTED_LANGUAGES = [
  ['.txt', 'Plain text'],
  ['.py', 'Python'],
  ['.java', 'Java'],
  ['.js', 'JavaScript'],
  ['.ts', 'TypeScript'],
  ['.json', 'JSON'],
  ['.html', 'HTML'],
  ['.css', 'CSS'],
  ['.env', 'ENV'],
]

export default function CodeScannerView({ token, notify }) {
  const [mode, setMode] = useState('paste')
  const [content, setContent] = useState('')
  const [languageExtension, setLanguageExtension] = useState('.txt')
  const [sourceFile, setSourceFile] = useState(null)
  const [dragging, setDragging] = useState(false)
  const [result, setResult] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const inputRef = useRef(null)
  const gutterRef = useRef(null)
  const lineCount = useMemo(() => Math.max(1, content.split('\n').length), [content])

  function chooseFile(nextFile) {
    if (!nextFile) return
    setResult(null)
    if (!isSupportedScanFile(nextFile)) {
      setSourceFile(null)
      setError('Choose a supported source, text, configuration, or log file.')
      return
    }
    if (nextFile.size > 1_000_000) {
      setSourceFile(null)
      setError('File exceeds the 1 MB scan limit.')
      return
    }
    setError('')
    setSourceFile(nextFile)
  }

  async function submit(event) {
    event.preventDefault()
    if (mode === 'paste' && !content.trim()) return
    if (mode === 'upload' && !sourceFile) return

    setBusy(true)
    setError('')
    setResult(null)
    try {
      let scanResult
      if (mode === 'paste') {
        const fileName = languageExtension === '.env'
          ? '.env'
          : `pasted-input${languageExtension}`
        scanResult = await apiRequest('/scan/text', token, {
          method: 'POST',
          body: JSON.stringify({ content, file_name: fileName }),
        })
      } else {
        const body = new FormData()
        body.append('file', sourceFile)
        scanResult = await apiRequest('/scan/file', token, { method: 'POST', body })
      }
      setResult(scanResult)
      notify?.('Content scan complete.')
    } catch (requestError) {
      setError(requestError.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div>
      <div className="mb-6">
        <p className="mb-2 flex items-center gap-2 text-[10px] font-bold uppercase tracking-[0.2em] text-rose-300"><Code2 size={13} />Content inspection</p>
        <h1 className="text-2xl font-semibold tracking-tight text-white sm:text-3xl">Code & text scanner</h1>
        <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-400">Scan source, logs, or configuration using transparent pattern rules. Original content is inspected in memory, never executed or stored; masked findings may be saved when history is enabled.</p>
      </div>

      <form onSubmit={submit} className="rounded-2xl border border-slate-800 bg-slate-900/65 p-4 sm:p-6">
        <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex rounded-xl border border-slate-800 bg-slate-950/60 p-1" role="tablist" aria-label="Scan input type">
            <button type="button" role="tab" aria-selected={mode === 'paste'} onClick={() => { setMode('paste'); setError('') }} className={`rounded-lg px-3 py-2 text-[10px] font-semibold transition ${mode === 'paste' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-white'}`}>Paste code</button>
            <button type="button" role="tab" aria-selected={mode === 'upload'} onClick={() => { setMode('upload'); setError('') }} className={`rounded-lg px-3 py-2 text-[10px] font-semibold transition ${mode === 'upload' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-white'}`}>Upload file</button>
          </div>
          <span className="text-[10px] text-slate-500">Maximum 1 MB · UTF-8 text</span>
        </div>

        {mode === 'paste' ? (
          <>
            <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
              <label htmlFor="code-input" className="text-xs font-medium text-slate-300">Input editor</label>
              <div className="flex flex-wrap items-center gap-2">
                <label htmlFor="code-language" className="text-[10px] text-slate-500">Format</label>
                <select id="code-language" value={languageExtension} onChange={(event) => setLanguageExtension(event.target.value)} className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-[10px] text-slate-200 outline-none focus:border-rose-400/50">
                  {PASTED_LANGUAGES.map(([extension, label]) => <option key={extension} value={extension}>{label}</option>)}
                </select>
                <button type="button" onClick={() => { setContent(SAMPLE_LEAK); setResult(null); setError('') }} className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 px-3 py-2 text-[10px] font-medium text-slate-300 transition hover:border-rose-500/40 hover:text-rose-200"><Sparkles size={12} />Synthetic sample</button>
              </div>
            </div>
            <div className="flex overflow-hidden rounded-xl border border-slate-700 bg-[#070b15] focus-within:border-rose-400/50">
              <div ref={gutterRef} aria-hidden="true" className="max-h-[440px] min-h-[300px] w-12 shrink-0 overflow-hidden border-r border-slate-800 py-3 text-right font-mono text-[11px] leading-6 text-slate-600">{Array.from({ length: lineCount }, (_, index) => <div key={index} className="pr-3">{index + 1}</div>)}</div>
              <textarea id="code-input" value={content} maxLength={1_000_000} wrap="off" spellCheck="false" onChange={(event) => { setContent(event.target.value); setResult(null) }} onScroll={(event) => { if (gutterRef.current) gutterRef.current.scrollTop = event.currentTarget.scrollTop }} placeholder="// Paste logs, source code, or configuration here…" className="max-h-[440px] min-h-[300px] min-w-0 flex-1 resize-y overflow-auto bg-transparent px-4 py-3 font-mono text-[11px] leading-6 text-slate-200 outline-none placeholder:text-slate-600" />
            </div>
            <p className="mt-3 text-[10px] leading-5 text-slate-500">Checks for PII, credential-like assignments, known token formats, private-key indicators, and database connection strings. No credential validation is performed.</p>
          </>
        ) : (
          <>
            <input ref={inputRef} type="file" accept={SUPPORTED_SCAN_FILE_ACCEPT} className="hidden" onChange={(event) => chooseFile(event.target.files?.[0])} />
            <div
              onDragEnter={(event) => { event.preventDefault(); setDragging(true) }}
              onDragOver={(event) => event.preventDefault()}
              onDragLeave={(event) => { event.preventDefault(); setDragging(false) }}
              onDrop={(event) => { event.preventDefault(); setDragging(false); chooseFile(event.dataTransfer.files?.[0]) }}
              className={`rounded-2xl border border-dashed p-8 text-center transition ${dragging ? 'border-rose-400 bg-rose-500/[0.06]' : 'border-slate-700 bg-slate-950/50 hover:border-slate-500'}`}
            >
              <div className="mx-auto grid h-12 w-12 place-items-center rounded-2xl border border-slate-700 bg-slate-900 text-rose-300"><Upload size={20} /></div>
              <p className="mt-4 text-sm font-medium text-slate-200">{sourceFile ? sourceFile.name : 'Drop a file here, or browse'}</p>
              <p className="mt-1 text-[10px] text-slate-500">{sourceFile ? `${(sourceFile.size / 1024).toFixed(1)} KB · ready to scan` : 'Python, Java, JS, TS, JSON, HTML, CSS, ENV, TXT, CSV, and LOG · maximum 1 MB'}</p>
              <button type="button" onClick={() => inputRef.current?.click()} className="mt-4 inline-flex items-center gap-2 rounded-lg border border-slate-700 px-3 py-2 text-[10px] font-medium text-slate-300 transition hover:border-slate-500 hover:text-white"><FileSearch size={13} />Choose file</button>
            </div>
            <p className="mt-3 text-[10px] leading-5 text-slate-500">The server validates file type and size. Uploaded code is never executed, persisted, or sent to external services.</p>
          </>
        )}

        <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
          <p className="text-[10px] text-slate-500">Results never include complete matched values.</p>
          <button disabled={busy || (mode === 'paste' ? !content.trim() : !sourceFile)} className="inline-flex items-center gap-2 rounded-xl bg-rose-500 px-4 py-2.5 text-xs font-semibold text-white transition hover:bg-rose-400 disabled:cursor-not-allowed disabled:opacity-40">
            {busy ? <LoaderCircle size={14} className="animate-spin" /> : <ScanLine size={14} />}
            {busy ? 'Scanning…' : 'Scan content'}
          </button>
        </div>
        {busy && <div role="status" aria-live="polite" className="mt-4 rounded-lg border border-slate-800 bg-slate-950/60 p-3"><p className="text-[10px] text-slate-300">Inspecting locally in memory…</p><div className="mt-2 h-1 overflow-hidden rounded-full bg-slate-800"><div className="h-full w-1/3 animate-pulse rounded-full bg-rose-400" /></div></div>}
        <ErrorMessage>{error}</ErrorMessage>
      </form>

      {result && <ScannerResults result={result} reportName="code-scan" />}
    </div>
  )
}
