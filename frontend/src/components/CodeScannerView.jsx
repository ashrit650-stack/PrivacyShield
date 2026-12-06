import { useMemo, useRef, useState } from 'react'
import { AlertTriangle, Code2, Fingerprint, LoaderCircle, ScanLine, Sparkles } from 'lucide-react'
import { apiRequest } from '../api'
import { ErrorMessage, ResultActions, RiskGauge, SeverityTag } from './InvestigationUI'

const SAMPLE_LEAK = `# Synthetic incident log — all values are for testing
1  contact_email = alex@example.com
2  support_phone = +91 9876543210
3  aadhaar = 1234 5678 9012
4  pan = ABCDE1234F
5  aws_access_key_id = AKIAIOSFODNN7EXAMPLE
6  api_key = "sample_dev_token_7x9p2m4q"
7  test_card = 4111 1111 1111 1111`

export default function CodeScannerView({ token, notify }) {
  const [content, setContent] = useState('')
  const [result, setResult] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const gutterRef = useRef(null)
  const lineCount = useMemo(() => Math.max(1, content.split('\n').length), [content])

  async function submit(event) {
    event.preventDefault()
    setBusy(true)
    setError('')
    setResult(null)
    try {
      setResult(await apiRequest('/scan/text', token, {
        method: 'POST',
        body: JSON.stringify({ content }),
      }))
      notify?.('Text scan complete.')
    } catch (requestError) {
      setError(requestError.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div>
      <div className="mb-6"><p className="mb-2 flex items-center gap-2 text-[10px] font-bold uppercase tracking-[0.2em] text-rose-300"><Code2 size={13} />Content inspection</p><h1 className="text-2xl font-semibold tracking-tight text-white sm:text-3xl">Code & text scanner</h1><p className="mt-2 max-w-2xl text-sm leading-6 text-slate-400">Scan pasted source, logs, or configuration text. Findings include the exact line number and only display masked values.</p></div>
      <form onSubmit={submit} className="rounded-2xl border border-slate-800 bg-slate-900/65 p-4 sm:p-6">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2"><label htmlFor="code-input" className="text-xs font-medium text-slate-300">Input editor <span className="text-slate-600">· up to 1 MB</span></label><button type="button" onClick={() => { setContent(SAMPLE_LEAK); setResult(null); setError('') }} className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 px-3 py-1.5 text-[10px] font-medium text-slate-300 transition hover:border-rose-500/40 hover:text-rose-200"><Sparkles size={12} />Load sample leak</button></div>
        <div className="flex overflow-hidden rounded-xl border border-slate-700 bg-[#070b15] focus-within:border-rose-400/50">
          <div ref={gutterRef} aria-hidden="true" className="max-h-[440px] min-h-[300px] w-12 shrink-0 overflow-hidden border-r border-slate-800 py-3 text-right font-mono text-[11px] leading-6 text-slate-600">{Array.from({ length: lineCount }, (_, index) => <div key={index} className="pr-3">{index + 1}</div>)}</div>
          <textarea id="code-input" value={content} required maxLength={1_000_000} wrap="off" spellCheck="false" onChange={(event) => setContent(event.target.value)} onScroll={(event) => { if (gutterRef.current) gutterRef.current.scrollTop = event.currentTarget.scrollTop }} placeholder="// Paste logs, source code, or configuration here…" className="max-h-[440px] min-h-[300px] min-w-0 flex-1 resize-y overflow-auto bg-transparent px-4 py-3 font-mono text-[11px] leading-6 text-slate-200 outline-none placeholder:text-slate-600" />
        </div>
        <div className="mt-3 flex flex-wrap items-center justify-between gap-3"><p className="text-[10px] text-slate-500">Detected: email · Indian phone · Aadhaar · PAN · credit card · AWS key · API secret</p><button disabled={busy || !content.trim()} className="inline-flex items-center gap-2 rounded-xl bg-rose-500 px-4 py-2.5 text-xs font-semibold text-white transition hover:bg-rose-400 disabled:cursor-not-allowed disabled:opacity-40">{busy ? <LoaderCircle size={14} className="animate-spin" /> : <ScanLine size={14} />}{busy ? 'Scanning…' : 'Scan content'}</button></div>
        <ErrorMessage>{error}</ErrorMessage>
      </form>

      {result && <section id="print-report" className="mt-5 overflow-hidden rounded-2xl border border-slate-800 bg-slate-900/65">
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 p-5"><div><p className="text-[9px] font-bold uppercase tracking-[0.18em] text-slate-500">Scan results</p><h2 className="mt-1 text-lg font-semibold text-white">Sensitive data findings</h2><p className="mt-2 flex items-center gap-1.5 break-all font-mono text-[9px] text-slate-500"><Fingerprint size={12} className="shrink-0" />SHA-256 · {result.target_hash}</p></div><RiskGauge score={result.risk_score} /></div>
        <div className="p-5"><div className="mb-4 flex flex-wrap items-center justify-between gap-3"><p className="text-xs text-slate-400"><span className="font-semibold text-white">{result.total_leaks_found}</span> finding(s) · values are masked</p><ResultActions result={result} reportName="code-scan" /></div>
          {result.findings.length === 0 ? <div className="rounded-xl border border-emerald-500/20 bg-emerald-500/[0.04] p-5 text-xs text-emerald-200">No supported sensitive-data patterns detected.</div> : <div className="overflow-x-auto rounded-xl border border-slate-800"><table className="w-full min-w-[560px] text-left text-xs"><thead className="bg-slate-950/70 text-[9px] uppercase tracking-[0.15em] text-slate-500"><tr><th className="px-4 py-3">Line</th><th className="px-4 py-3">Finding type</th><th className="px-4 py-3">Masked value</th><th className="px-4 py-3">SHA-256</th><th className="px-4 py-3">Severity</th></tr></thead><tbody className="divide-y divide-slate-800/80">{result.findings.map((finding, index) => <tr key={`${finding.hash}-${finding.line_number}-${index}`} className="text-slate-300 hover:bg-slate-800/30"><td className="px-4 py-3 font-mono text-slate-500">{finding.line_number}</td><td className="whitespace-nowrap px-4 py-3 font-medium text-slate-200">{finding.type.replaceAll('_', ' ')}</td><td className="px-4 py-3 font-mono text-slate-300">{finding.masked_value}</td><td className="px-4 py-3 font-mono text-[9px] text-slate-600">{finding.hash.slice(0, 18)}…</td><td className="px-4 py-3"><SeverityTag severity={finding.severity} /></td></tr>)}</tbody></table></div>}
          <p className="mt-4 flex items-center gap-2 text-[10px] leading-5 text-slate-500"><AlertTriangle size={13} className="shrink-0 text-amber-300" />Pattern matches are heuristic. Verify each result before taking action.</p>
        </div>
      </section>}
    </div>
  )
}
