import { Download, FileText } from 'lucide-react'

export function SectionHeading({ eyebrow, title, description, icon: Icon }) {
  return <div className="mb-6 flex items-start gap-3"><div className="grid h-10 w-10 shrink-0 place-items-center rounded-xl border border-rose-500/20 bg-rose-500/10 text-rose-300"><Icon size={18} /></div><div><p className="text-[10px] font-bold uppercase tracking-[0.2em] text-rose-300">{eyebrow}</p><h2 className="mt-1 text-lg font-semibold tracking-tight text-white">{title}</h2><p className="mt-1 text-sm leading-6 text-slate-400">{description}</p></div></div>
}

export function RiskGauge({ score }) {
  const tone = score >= 70 ? 'text-rose-400' : score > 0 ? 'text-amber-300' : 'text-emerald-300'
  const circumference = 2 * Math.PI * 43
  return <div className="flex items-center gap-3 rounded-xl border border-slate-800 bg-slate-950/70 px-3 py-2"><div className="relative h-16 w-16 shrink-0"><svg viewBox="0 0 100 100" className="-rotate-90"><circle cx="50" cy="50" r="43" fill="none" stroke="currentColor" strokeWidth="7" className="text-slate-800" /><circle cx="50" cy="50" r="43" fill="none" stroke="currentColor" strokeWidth="7" strokeLinecap="round" strokeDasharray={circumference} strokeDashoffset={circumference * (1 - score / 100)} className={`${tone} transition-all duration-700`} /></svg><span className={`absolute inset-0 grid place-items-center text-base font-bold tabular-nums ${tone}`}>{score}</span></div><div><p className="text-[9px] uppercase tracking-[0.15em] text-slate-500">Risk score</p><p className={`mt-1 text-xs font-semibold ${tone}`}>{score >= 70 ? 'Critical' : score >= 40 ? 'Elevated' : score > 0 ? 'Some exposure' : 'No exposure'}</p><p className="text-[10px] text-slate-600">of 100</p></div></div>
}

export function SeverityTag({ severity }) {
  const tone = {
    CRITICAL: 'border-rose-500/30 bg-rose-500/10 text-rose-300',
    HIGH: 'border-orange-500/30 bg-orange-500/10 text-orange-300',
    MEDIUM: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
    LOW: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
    INFORMATIONAL: 'border-sky-500/30 bg-sky-500/10 text-sky-300',
  }[severity] || 'border-slate-700 bg-slate-800 text-slate-300'
  return <span className={`rounded-full border px-2.5 py-1 text-[9px] font-bold tracking-[0.12em] ${tone}`}>{severity === 'INFORMATIONAL' ? 'INFO' : severity}</span>
}

export function ResultActions({ result, reportName }) {
  function exportJson() {
    const blob = new Blob([JSON.stringify(result, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = `${reportName}-${new Date().toISOString().slice(0, 10)}.json`
    link.click()
    window.setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
  return <div className="flex flex-wrap gap-2 print:hidden"><button onClick={exportJson} className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-[10px] font-medium text-slate-300 transition hover:border-slate-500 hover:text-white"><Download size={13} />Export JSON</button><button onClick={() => window.print()} className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-[10px] font-medium text-slate-300 transition hover:border-slate-500 hover:text-white"><FileText size={13} />Print / PDF</button></div>
}

export function ErrorMessage({ children }) {
  return children ? <p role="alert" className="mt-4 rounded-xl border border-rose-500/20 bg-rose-500/[0.06] px-4 py-3 text-xs text-rose-200">{children}</p> : null
}
