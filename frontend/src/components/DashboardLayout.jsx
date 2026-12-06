import { useState } from 'react'
import {
  Activity, Bell, ChevronDown, Code2, FileSearch, Fingerprint, History,
  KeyRound, LogOut, Settings, ShieldAlert,
} from 'lucide-react'

const VIEWS = [
  { id: 'email', label: 'Breach & App Attribution', icon: Fingerprint },
  { id: 'code', label: 'Paste / Code PII Scanner', icon: Code2 },
  { id: 'file', label: 'File Leak Inspector', icon: FileSearch },
  { id: 'guard', label: 'Password & Alias Guard', icon: KeyRound },
  { id: 'history', label: 'Investigation History', icon: History },
  { id: 'settings', label: 'Settings', icon: Settings },
]

export default function DashboardLayout({ user, activeView, onNavigate, onLogout, alertCount = 0, toast, children }) {
  const [profileOpen, setProfileOpen] = useState(false)
  const initials = user.full_name.split(/\s+/).slice(0, 2).map((part) => part[0]).join('').toUpperCase()
  const currentLabel = VIEWS.find((view) => view.id === activeView)?.label || 'Investigation'

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <div className="pointer-events-none fixed inset-0 overflow-hidden" aria-hidden="true">
        <div className="absolute -left-48 top-20 h-96 w-96 rounded-full bg-rose-600/5 blur-3xl" />
        <div className="absolute -right-32 top-80 h-96 w-96 rounded-full bg-indigo-600/5 blur-3xl" />
      </div>
      <div className="relative mx-auto flex min-h-screen max-w-[1600px]">
        <aside className="fixed inset-y-0 left-0 z-20 hidden w-[250px] flex-col border-r border-slate-800/80 bg-slate-950/90 px-4 py-5 backdrop-blur-xl md:flex">
          <div className="flex items-center gap-3 px-2">
            <div className="grid h-10 w-10 place-items-center rounded-xl border border-rose-400/20 bg-rose-500/10 text-rose-300"><ShieldAlert size={20} /></div>
            <div><p className="text-xs font-semibold text-white">PERSONAL DATA</p><p className="mt-0.5 text-[10px] tracking-wide text-slate-500">LEAKAGE INVESTIGATOR</p></div>
          </div>
          <div className="mt-10">
            <p className="px-3 pb-3 text-[9px] font-bold uppercase tracking-[0.2em] text-slate-600">Workspace</p>
            <nav aria-label="Investigation views" className="space-y-1">
              {VIEWS.map(({ id, label, icon: Icon }) => <button key={id} onClick={() => onNavigate(id)} aria-current={activeView === id ? 'page' : undefined} className={`group flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-left text-xs transition ${activeView === id ? 'bg-rose-500/10 font-semibold text-rose-200 ring-1 ring-inset ring-rose-500/20' : 'text-slate-400 hover:bg-slate-900 hover:text-slate-100'}`}><Icon size={16} className={activeView === id ? 'text-rose-300' : 'text-slate-500 group-hover:text-slate-300'} /><span className="flex-1">{label}</span>{activeView === id && <span className="h-1.5 w-1.5 rounded-full bg-rose-400" />}</button>)}
            </nav>
          </div>
          <div className="mt-auto rounded-2xl border border-emerald-500/15 bg-emerald-500/[0.035] p-3">
            <div className="flex items-center gap-2 text-emerald-200"><Activity size={14} /><span className="text-[11px] font-semibold">Privacy safeguards on</span></div>
            <p className="mt-2 text-[10px] leading-5 text-slate-500">Scan history is scoped to your account. Raw scan contents are never persisted.</p>
          </div>
          <button onClick={onLogout} className="mt-3 flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-xs text-slate-500 transition hover:bg-rose-500/[0.06] hover:text-rose-300"><LogOut size={15} />Log out</button>
        </aside>

        <div className="flex min-w-0 flex-1 flex-col md:ml-[250px]">
          <header className="sticky top-0 z-10 flex min-h-[68px] items-center justify-between gap-3 border-b border-slate-800/80 bg-slate-950/85 px-4 backdrop-blur-xl sm:px-7">
            <div className="flex items-center gap-3">
              <ShieldAlert className="text-rose-300 md:hidden" size={19} />
              <div><p className="text-[9px] font-bold uppercase tracking-[0.18em] text-slate-600">Investigator console</p><p className="mt-0.5 text-xs font-medium text-slate-200">{currentLabel}</p></div>
            </div>
            <div className="flex items-center gap-2">
              <span className="hidden items-center gap-2 rounded-full border border-emerald-500/15 bg-emerald-500/[0.04] px-3 py-1.5 text-[10px] text-emerald-200 sm:flex"><span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-400" />Protection active</span>
              <button onClick={() => onNavigate('history')} aria-label={`${alertCount} high-risk alerts`} className="relative grid h-9 w-9 place-items-center rounded-xl border border-slate-800 text-slate-400 hover:border-slate-600 hover:text-white"><Bell size={15} />{alertCount > 0 && <span className="absolute -right-1 -top-1 grid min-h-4 min-w-4 place-items-center rounded-full bg-rose-500 px-1 text-[8px] font-bold text-white">{alertCount > 99 ? '99+' : alertCount}</span>}</button>
              <div className="relative">
              <button onClick={() => setProfileOpen(!profileOpen)} aria-expanded={profileOpen} className="flex items-center gap-2 rounded-xl border border-slate-800 bg-slate-900/70 py-1.5 pl-2 pr-1.5 hover:border-slate-600">
                <span className="grid h-7 w-7 place-items-center rounded-lg bg-indigo-500/15 text-[10px] font-bold text-indigo-200">{initials}</span>
                <span className="hidden max-w-36 sm:block"><span className="block truncate text-[11px] font-medium text-slate-200">{user.full_name}</span><span className="block max-w-36 truncate text-[9px] text-slate-500">{user.email}</span></span>
                <ChevronDown size={13} className="hidden text-slate-600 sm:block" />
              </button>
              {profileOpen && <div className="absolute right-0 top-12 z-30 w-48 rounded-xl border border-slate-700 bg-slate-900 p-2 shadow-xl"><button onClick={() => { onNavigate('settings'); setProfileOpen(false) }} className="w-full rounded-lg px-3 py-2 text-left text-xs text-slate-300 hover:bg-slate-800">Account settings</button><button onClick={onLogout} className="w-full rounded-lg px-3 py-2 text-left text-xs text-rose-300 hover:bg-rose-500/10">Log out</button></div>}
              </div>
            </div>
          </header>

          <nav aria-label="Investigation views" className="flex gap-1 overflow-x-auto border-b border-slate-800/70 px-4 py-2 md:hidden">
            {VIEWS.map(({ id, label, icon: Icon }) => <button key={id} onClick={() => onNavigate(id)} className={`flex shrink-0 items-center gap-2 rounded-lg px-3 py-2 text-[11px] ${activeView === id ? 'bg-rose-500/10 text-rose-200' : 'text-slate-500'}`}><Icon size={14} />{label}</button>)}
          </nav>

          <main className="flex-1 px-4 py-7 sm:px-7 lg:px-10">
            <div className="mx-auto w-full max-w-6xl">{children}</div>
          </main>
          <footer className="flex flex-wrap justify-between gap-2 border-t border-slate-800/70 px-4 py-3 text-[9px] text-slate-600 sm:px-7 lg:px-10"><span>Personal Data Leakage Investigator · Local-first security console</span><span>Never paste production secrets into a demo environment</span></footer>
        </div>
      </div>
      {toast && <div role="status" className={`fixed bottom-5 right-5 z-50 max-w-sm rounded-xl border px-4 py-3 text-xs shadow-xl ${toast.type === 'error' ? 'border-rose-500/25 bg-slate-900 text-rose-200' : 'border-emerald-500/20 bg-slate-900 text-emerald-200'}`}>{toast.message}</div>}
    </div>
  )
}
