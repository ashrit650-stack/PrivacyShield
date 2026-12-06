import { useState } from 'react'
import {
  Activity, Bell, Bot, ChevronDown, Code2, FileSearch, FileText,
  Fingerprint, Gauge, History, KeyRound, LogOut, Settings, Shield, Users,
} from 'lucide-react'

const NAV_GROUPS = [
  {
    label: 'Overview',
    items: [{ id: 'command', label: 'Command Center', shortLabel: 'Overview', icon: Gauge }],
  },
  {
    label: 'Investigate',
    items: [
      { id: 'email', label: 'Breach Investigation', shortLabel: 'Breach', icon: Fingerprint },
      { id: 'code', label: 'Code Security Scanner', shortLabel: 'Code scan', icon: Code2 },
      { id: 'file', label: 'File Leak Inspector', shortLabel: 'File scan', icon: FileSearch },
      { id: 'guard', label: 'Password & Alias Guard', shortLabel: 'Password', icon: KeyRound },
    ],
  },
  {
    label: 'Workspace',
    items: [
      { id: 'assistant', label: 'AI Security Assistant', shortLabel: 'Assistant', icon: Bot, badge: 'Planned' },
      { id: 'history', label: 'Investigation History', shortLabel: 'History', icon: History },
      { id: 'reports', label: 'Reports', shortLabel: 'Reports', icon: FileText },
      { id: 'notifications', label: 'Notifications', shortLabel: 'Alerts', icon: Bell },
      { id: 'team', label: 'Team & Billing', shortLabel: 'Team', icon: Users },
      { id: 'settings', label: 'Settings', shortLabel: 'Settings', icon: Settings },
    ],
  },
]

const NAV_ITEMS = NAV_GROUPS.flatMap((group) => group.items)

export default function DashboardLayout({
  user,
  activeView,
  onNavigate,
  onLogout,
  alertCount = 0,
  toast,
  organizations = [],
  organizationId = '',
  onOrganizationChange,
  children,
}) {
  const [profileOpen, setProfileOpen] = useState(false)
  const initials = user.full_name
    .split(/\s+/)
    .slice(0, 2)
    .map((part) => part[0])
    .join('')
    .toUpperCase()
  const currentLabel = NAV_ITEMS.find((item) => item.id === activeView)?.label || 'Command Center'

  function navigate(view) {
    onNavigate(view)
    setProfileOpen(false)
  }

  return (
    <div className="min-h-screen bg-[#070b14] text-slate-100">
      <div aria-hidden="true" className="pointer-events-none fixed inset-0 overflow-hidden">
        <div className="absolute -left-48 top-20 h-96 w-96 rounded-full bg-rose-500/[0.035] blur-3xl" />
        <div className="absolute -right-32 top-80 h-96 w-96 rounded-full bg-indigo-500/[0.04] blur-3xl" />
      </div>

      <div className="relative mx-auto flex min-h-screen max-w-[1720px]">
        <aside className="fixed inset-y-0 left-0 z-30 hidden w-[276px] flex-col border-r border-slate-800/80 bg-[#090e19]/95 px-4 py-5 backdrop-blur-xl lg:flex">
          <a href="#" onClick={(event) => { event.preventDefault(); navigate('command') }} className="flex items-center gap-3 rounded-xl px-2 py-1 focus-visible:outline focus-visible:outline-2 focus-visible:outline-indigo-300">
            <span className="grid h-11 w-11 place-items-center rounded-2xl border border-rose-400/20 bg-rose-400/[0.08] text-rose-300">
              <Shield size={21} />
            </span>
            <span>
              <span className="block text-base font-semibold tracking-tight text-white">PrivacyShield</span>
              <span className="mt-0.5 block text-[11px] text-slate-500">Security workspace</span>
            </span>
          </a>

          <nav aria-label="Main navigation" className="mt-8 flex-1 space-y-6 overflow-y-auto pb-5">
            {NAV_GROUPS.map((group) => (
              <div key={group.label}>
                <p className="mb-2 px-3 text-[11px] font-semibold uppercase tracking-[0.15em] text-slate-500">{group.label}</p>
                <ul className="space-y-1">
                  {group.items.map(({ id, label, icon: Icon, badge }) => {
                    const selected = activeView === id
                    return (
                      <li key={id}>
                        <button
                          type="button"
                          onClick={() => navigate(id)}
                          aria-current={selected ? 'page' : undefined}
                          className={`group flex min-h-11 w-full items-center gap-3 rounded-xl px-3 text-left text-sm transition focus-visible:outline focus-visible:outline-2 focus-visible:outline-indigo-300 ${selected ? 'bg-indigo-400/[0.12] font-semibold text-indigo-100 ring-1 ring-inset ring-indigo-300/15' : 'text-slate-400 hover:bg-slate-800/70 hover:text-slate-100'}`}
                        >
                          <Icon size={17} className={selected ? 'text-indigo-300' : 'text-slate-500 group-hover:text-slate-300'} />
                          <span className="flex-1">{label}</span>
                          {badge && <span className="rounded-md border border-slate-700 px-1.5 py-0.5 text-[9px] font-medium text-slate-500">{badge}</span>}
                          {id === 'notifications' && alertCount > 0 && (
                            <span className="min-w-5 rounded-full bg-rose-500/15 px-1.5 py-0.5 text-center text-[10px] font-semibold text-rose-200">
                              {alertCount > 99 ? '99+' : alertCount}
                            </span>
                          )}
                        </button>
                      </li>
                    )
                  })}
                </ul>
              </div>
            ))}
          </nav>

          <div className="rounded-2xl border border-emerald-400/15 bg-emerald-400/[0.035] p-4">
            <div className="flex items-center gap-2 text-emerald-200">
              <Activity size={15} />
              <span className="text-sm font-semibold">Privacy-first workflow</span>
            </div>
            <p className="mt-2 text-xs leading-5 text-slate-400">Raw scan content is excluded from saved investigation history. External lookups require consent.</p>
          </div>
          <button type="button" onClick={onLogout} className="mt-3 flex min-h-11 w-full items-center gap-3 rounded-xl px-3 text-sm text-slate-400 transition hover:bg-rose-400/[0.06] hover:text-rose-200 focus-visible:outline focus-visible:outline-2 focus-visible:outline-indigo-300">
            <LogOut size={16} /> Log out
          </button>
        </aside>

        <div className="flex min-w-0 flex-1 flex-col lg:ml-[276px]">
          <header className="sticky top-0 z-20 flex min-h-[72px] items-center justify-between gap-3 border-b border-slate-800/80 bg-[#070b14]/90 px-4 backdrop-blur-xl sm:px-7 lg:px-10">
            <div className="flex min-w-0 items-center gap-3">
              <span className="grid h-9 w-9 shrink-0 place-items-center rounded-xl border border-rose-400/15 bg-rose-400/[0.06] text-rose-300 lg:hidden"><Shield size={18} /></span>
              <div className="min-w-0">
                <p className="truncate text-sm font-semibold text-white">{currentLabel}</p>
                <p className="mt-0.5 text-xs text-slate-500">PrivacyShield security workspace</p>
              </div>
            </div>
            <div className="flex items-center gap-2 sm:gap-3">
              <select aria-label="Active security workspace" value={organizationId} onChange={(event) => onOrganizationChange?.(event.target.value)} className="max-w-36 rounded-lg border border-slate-800 bg-slate-900/70 px-2 py-2 text-[10px] text-slate-300 outline-none focus:border-indigo-400/50 sm:max-w-52">
                <option value="">Personal workspace</option>
                {organizations.map((organization) => <option key={organization.id} value={organization.id}>{organization.name} · {organization.role}</option>)}
              </select>
              <span className="hidden items-center gap-2 rounded-full border border-slate-800 bg-slate-900/70 px-3 py-2 text-xs text-slate-400 md:flex">
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" /> Local-first analysis
              </span>
              <button
                type="button"
                onClick={() => navigate('notifications')}
                aria-label={`${alertCount} saved investigations meet your alert threshold; open notifications`}
                className="relative grid h-10 w-10 shrink-0 place-items-center rounded-xl border border-slate-800 bg-slate-900/50 text-slate-400 transition hover:border-slate-600 hover:text-white focus-visible:outline focus-visible:outline-2 focus-visible:outline-indigo-300"
              >
                <Bell size={17} />
                {alertCount > 0 && <span className="absolute -right-1 -top-1 grid min-h-4 min-w-4 place-items-center rounded-full bg-rose-500 px-1 text-[9px] font-bold text-white">{alertCount > 99 ? '99+' : alertCount}</span>}
              </button>
              <div className="relative">
                <button
                  type="button"
                  onClick={() => setProfileOpen((open) => !open)}
                  aria-expanded={profileOpen}
                  aria-label="Account menu"
                  className="flex h-10 items-center gap-2 rounded-xl border border-slate-800 bg-slate-900/60 py-1 pl-1.5 pr-2 transition hover:border-slate-600 focus-visible:outline focus-visible:outline-2 focus-visible:outline-indigo-300"
                >
                  <span className="grid h-7 w-7 place-items-center rounded-lg bg-indigo-400/15 text-[11px] font-bold text-indigo-200">{initials}</span>
                  <span className="hidden max-w-36 text-left sm:block">
                    <span className="block truncate text-xs font-medium text-slate-200">{user.full_name}</span>
                    <span className="block max-w-36 truncate text-[10px] text-slate-500">{user.email}</span>
                  </span>
                  <ChevronDown size={14} className="hidden text-slate-500 sm:block" />
                </button>
                {profileOpen && (
                  <div className="absolute right-0 top-12 z-30 w-52 rounded-xl border border-slate-700 bg-slate-900 p-2 shadow-2xl">
                    <button type="button" onClick={() => navigate('settings')} className="min-h-10 w-full rounded-lg px-3 text-left text-sm text-slate-300 hover:bg-slate-800">Account settings</button>
                    <button type="button" onClick={onLogout} className="min-h-10 w-full rounded-lg px-3 text-left text-sm text-rose-300 hover:bg-rose-500/10">Log out</button>
                  </div>
                )}
              </div>
            </div>
          </header>

          <nav aria-label="Mobile navigation" className="flex gap-2 overflow-x-auto border-b border-slate-800/80 bg-[#090e19]/80 px-3 py-2.5 lg:hidden">
            {NAV_ITEMS.map(({ id, shortLabel, icon: Icon }) => (
              <button
                key={id}
                type="button"
                onClick={() => navigate(id)}
                aria-current={activeView === id ? 'page' : undefined}
                className={`flex min-h-10 shrink-0 items-center gap-2 rounded-xl px-3 text-xs font-medium transition focus-visible:outline focus-visible:outline-2 focus-visible:outline-indigo-300 ${activeView === id ? 'bg-indigo-400/[0.13] text-indigo-100' : 'text-slate-400 hover:bg-slate-800 hover:text-white'}`}
              >
                <Icon size={15} />{shortLabel}
              </button>
            ))}
          </nav>

          <main className="flex-1 px-4 py-7 sm:px-7 sm:py-9 lg:px-10 lg:py-10">
            <div className="mx-auto w-full max-w-[1320px]">{children}</div>
          </main>
          <footer className="flex flex-wrap justify-between gap-2 border-t border-slate-800/80 px-4 py-4 text-xs text-slate-500 sm:px-7 lg:px-10">
            <span>PrivacyShield · Personal security workspace</span>
            <span>Only investigate data you own or are authorized to assess.</span>
          </footer>
        </div>
      </div>
      {toast && (
        <div role={toast.type === 'error' ? 'alert' : 'status'} className={`fixed bottom-5 right-5 z-50 max-w-sm rounded-xl border px-4 py-3 text-sm shadow-xl ${toast.type === 'error' ? 'border-rose-400/25 bg-slate-900 text-rose-100' : 'border-emerald-400/20 bg-slate-900 text-emerald-100'}`}>
          {toast.message}
        </div>
      )}
    </div>
  )
}
