import { useMemo, useState } from 'react'
import { AlertTriangle, CheckCircle2, Fingerprint } from 'lucide-react'
import { ResultActions, RiskGauge, SeverityTag } from './InvestigationUI'

const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL']
const EMPTY_FINDINGS = []

export default function ScannerResults({ result, reportName = 'scan-report' }) {
  const [activeFilter, setActiveFilter] = useState('ALL')
  const [selectedKey, setSelectedKey] = useState('')
  const findings = result.findings || EMPTY_FINDINGS
  const counts = useMemo(
    () => Object.fromEntries(SEVERITIES.map((severity) => [
      severity,
      findings.filter((finding) => finding.severity === severity).length,
    ])),
    [findings],
  )
  const filteredFindings = activeFilter === 'ALL'
    ? findings
    : findings.filter((finding) => finding.severity === activeFilter)
  const selected = filteredFindings.find((finding) => (
    `${finding.hash}-${finding.line_number}-${finding.type}` === selectedKey
  )) || filteredFindings[0]

  return (
    <section id="print-report" className="mt-5 overflow-hidden rounded-2xl border border-slate-800 bg-slate-900/65">
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 p-5">
        <div>
          <p className="text-[9px] font-bold uppercase tracking-[0.18em] text-slate-500">Scan results</p>
          <h2 className="mt-1 text-lg font-semibold text-white">Sensitive data findings</h2>
          <p className="mt-2 text-xs text-slate-400">{result.file_name || 'pasted input'} · {result.total_leaks_found} finding(s)</p>
          {result.target_hash && <p className="mt-2 flex items-center gap-1.5 break-all font-mono text-[9px] text-slate-500"><Fingerprint size={12} className="shrink-0" />Input SHA-256 · {result.target_hash}</p>}
        </div>
        <RiskGauge score={result.risk_score} />
      </div>

      <div className="p-5">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <p className="text-xs text-slate-400"><span className="font-semibold text-white">{result.total_leaks_found}</span> pattern match(es) · detected values are masked</p>
          <ResultActions result={result} reportName={reportName} />
        </div>

        {findings.length === 0 ? (
          <div className="flex items-center gap-2 rounded-xl border border-emerald-500/20 bg-emerald-500/[0.04] p-4 text-xs text-emerald-200">
            <CheckCircle2 size={15} />No supported patterns detected. This does not guarantee the input is free of sensitive data.
          </div>
        ) : (
          <>
            <div className="mb-4 grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-5">
              {SEVERITIES.map((severity) => (
                <button
                  key={severity}
                  type="button"
                  aria-pressed={activeFilter === severity}
                  onClick={() => setActiveFilter(activeFilter === severity ? 'ALL' : severity)}
                  className={`rounded-xl border p-3 text-left transition ${activeFilter === severity ? 'border-rose-400/40 bg-rose-500/[0.08]' : 'border-slate-800 bg-slate-950/50 hover:border-slate-600'}`}
                >
                  <span className="block text-[9px] font-semibold tracking-[0.1em] text-slate-500">{severity}</span>
                  <span className="mt-1 block text-lg font-semibold tabular-nums text-white">{counts[severity]}</span>
                </button>
              ))}
            </div>

            <div className="mb-4 flex flex-wrap gap-2">
              <button
                type="button"
                aria-pressed={activeFilter === 'ALL'}
                onClick={() => setActiveFilter('ALL')}
                className={`rounded-full border px-3 py-1.5 text-[10px] font-semibold transition ${activeFilter === 'ALL' ? 'border-rose-400/40 bg-rose-500/10 text-rose-200' : 'border-slate-800 text-slate-400 hover:text-white'}`}
              >
                All findings
              </button>
              {SEVERITIES.map((severity) => (
                <button key={severity} type="button" aria-pressed={activeFilter === severity} onClick={() => setActiveFilter(severity)} className="rounded-full">
                  <SeverityTag severity={severity} />
                </button>
              ))}
            </div>

            {filteredFindings.length === 0 ? (
              <div className="rounded-xl border border-slate-800 bg-slate-950/50 p-5 text-xs text-slate-400">No findings at this severity.</div>
            ) : (
              <div className="grid gap-3 lg:grid-cols-[minmax(0,1.1fr)_minmax(280px,0.9fr)]">
                <div className="max-h-[520px] space-y-2 overflow-y-auto pr-1">
                  {filteredFindings.map((finding, index) => {
                    const key = `${finding.hash}-${finding.line_number}-${finding.type}`
                    const isSelected = selected && key === `${selected.hash}-${selected.line_number}-${selected.type}`
                    return (
                      <button
                        key={`${key}-${index}`}
                        type="button"
                        aria-pressed={Boolean(isSelected)}
                        onClick={() => setSelectedKey(key)}
                        className={`w-full rounded-xl border p-3 text-left transition ${isSelected ? 'border-rose-400/40 bg-rose-500/[0.07]' : 'border-slate-800 bg-slate-950/50 hover:border-slate-600'}`}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="text-xs font-semibold text-slate-100">{(finding.detection_type || finding.type).replaceAll('_', ' ')}</span>
                          <SeverityTag severity={finding.severity} />
                        </div>
                        <div className="mt-2 flex flex-wrap items-center justify-between gap-2">
                          <span className="font-mono text-[10px] text-slate-300">{finding.masked_value}</span>
                          <span className="font-mono text-[9px] text-slate-500">{finding.file_name || result.file_name} · L{finding.line_number}</span>
                        </div>
                      </button>
                    )
                  })}
                </div>

                {selected && (
                  <aside aria-live="polite" className="rounded-xl border border-slate-800 bg-slate-950/70 p-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h3 className="text-sm font-semibold text-white">{(selected.detection_type || selected.type).replaceAll('_', ' ')}</h3>
                      <SeverityTag severity={selected.severity} />
                    </div>
                    <p className="mt-2 font-mono text-xs text-slate-300">{selected.file_name || result.file_name} · line {selected.line_number}</p>
                    <p className="mt-4 text-[10px] font-bold uppercase tracking-[0.14em] text-slate-500">Masked match</p>
                    <p className="mt-1 break-all font-mono text-xs text-rose-200">{selected.masked_value}</p>
                    <p className="mt-4 text-[10px] font-bold uppercase tracking-[0.14em] text-slate-500">Why it was flagged</p>
                    <p className="mt-1 text-xs leading-5 text-slate-300">{selected.explanation || 'This value matched a configured detection pattern.'}</p>
                    <p className="mt-4 text-[10px] font-bold uppercase tracking-[0.14em] text-slate-500">Recommended remediation</p>
                    <p className="mt-1 text-xs leading-5 text-slate-300">{selected.remediation || 'Review the source and remove or securely manage the sensitive value.'}</p>
                  </aside>
                )}
              </div>
            )}
          </>
        )}

        <p className="mt-4 flex items-center gap-2 text-[10px] leading-5 text-slate-500">
          <AlertTriangle size={13} className="shrink-0 text-amber-300" />
          Pattern matches are heuristic. No credential was contacted or validated; verify findings through authorized processes.
        </p>
      </div>
    </section>
  )
}
