import { useMemo, useState } from 'react'
import {
  Activity, AlertTriangle, ArrowRight, CheckCircle2, Clock3, Code2,
  FileSearch, Fingerprint, KeyRound, RefreshCw, ShieldCheck, TrendingUp,
} from 'lucide-react'

const SCAN_LABELS = {
  email: 'Breach investigation',
  text: 'Code security scan',
  file: 'File leak inspection',
}

const SCAN_VIEWS = { email: 'email', text: 'code', file: 'file' }

function getUtcDate(offset) {
  const date = new Date()
  date.setUTCDate(date.getUTCDate() - offset)
  return date.toISOString().slice(0, 10)
}

function formatDay(value, options = { month: 'short', day: 'numeric' }) {
  return new Date(`${value}T00:00:00Z`).toLocaleDateString(undefined, options)
}

function formatTimestamp(value) {
  return new Date(value).toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  })
}

export default function CommandCenterView({
  data,
  loading,
  error,
  onRetry,
  onNavigate,
}) {
  const [range, setRange] = useState(7)
  const [chartMetric, setChartMetric] = useState('investigations')
  const [activePoint, setActivePoint] = useState(null)
  const metrics = data?.metrics
  const frequentCategories = Object.entries(data?.category_counts || {})
    .sort((left, right) => right[1] - left[1])
    .slice(0, 5)
  const hasInvestigations = (metrics?.total_investigations || 0) > 0
  const postureScore = metrics?.average_risk_score == null
    ? null
    : Math.max(0, Math.round(100 - metrics.average_risk_score))

  const trend = useMemo(() => {
    const savedDays = new Map((data?.daily_trend || []).map((item) => [item.day, item]))
    return Array.from({ length: range }, (_, index) => {
      const day = getUtcDate(range - index - 1)
      const saved = savedDays.get(day)
      return {
        day,
        investigations: saved?.investigations || 0,
        averageRisk: saved?.average_risk_score || 0,
      }
    })
  }, [data, range])

  const distribution = [
    { label: 'Low', count: metrics?.low_risk_investigations || 0, color: 'bg-emerald-400', text: 'text-emerald-300' },
    { label: 'Elevated', count: metrics?.elevated_investigations || 0, color: 'bg-amber-400', text: 'text-amber-300' },
    { label: 'Critical', count: metrics?.critical_investigations || 0, color: 'bg-rose-400', text: 'text-rose-300' },
  ]
  const chartValues = trend.map((point) => (
    chartMetric === 'investigations' ? point.investigations : point.averageRisk
  ))
  const chartMax = chartMetric === 'averageRisk'
    ? 100
    : Math.max(1, ...chartValues)
  const points = chartValues.map((value, index) => ({
    x: trend.length === 1 ? 285 : 40 + (index * 490) / (trend.length - 1),
    y: 148 - (value / chartMax) * 112,
    value,
  }))
  const linePath = points.map((point, index) => (
    `${index === 0 ? 'M' : 'L'} ${point.x} ${point.y}`
  )).join(' ')
  const hasTrend = trend.some((item) => item.investigations > 0)

  const recommendations = []
  if (!hasInvestigations) {
    recommendations.push({
      icon: Fingerprint,
      title: 'Establish your baseline',
      description: 'Run an authorized email investigation or scan text and files to populate your security overview.',
      action: 'Start an investigation',
      view: 'email',
    })
  } else if (metrics.critical_investigations > 0) {
    recommendations.push({
      icon: AlertTriangle,
      title: 'Review critical-risk investigations',
      description: `${metrics.critical_investigations} saved investigation(s) have a risk score of 70 or higher.`,
      action: 'Review alerts',
      view: 'notifications',
    })
  } else {
    recommendations.push({
      icon: CheckCircle2,
      title: 'No critical-risk investigations recorded',
      description: 'This reflects saved scan results only and is not a guarantee that no exposure exists.',
      action: 'View activity',
      view: 'history',
    })
  }
  if (metrics?.sensitive_data_detections > 0) {
    recommendations.push({
      icon: Code2,
      title: 'Review sensitive-data detections',
      description: `${metrics.sensitive_data_detections} text/file finding(s) are recorded. Repeat scans count again.`,
      action: 'Open code scanner',
      view: 'code',
    })
  } else {
    recommendations.push({
      icon: ShieldCheck,
      title: 'Keep credentials unique',
      description: 'Use unique passwords and rotate credentials if a scan identifies exposed secrets.',
      action: 'Check a password',
      view: 'guard',
    })
  }

  return (
    <div className="space-y-7">
      <header className="flex flex-col justify-between gap-5 sm:flex-row sm:items-end">
        <div>
          <p className="mb-2 flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.18em] text-rose-300">
            <Activity size={15} /> Security overview
          </p>
          <h1 className="text-3xl font-semibold tracking-tight text-white sm:text-4xl">Command Center</h1>
          <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-400">
            A live summary of saved investigations and their recorded risk scores.
          </p>
        </div>
        <button
          type="button"
          onClick={onRetry}
          disabled={loading}
          className="inline-flex min-h-10 items-center justify-center gap-2 self-start rounded-xl border border-slate-700 bg-slate-900 px-4 text-sm font-medium text-slate-200 transition hover:border-slate-500 disabled:opacity-50 sm:self-auto"
        >
          <RefreshCw size={15} className={loading ? 'animate-spin' : ''} />
          Refresh data
        </button>
      </header>

      <div className="flex items-start gap-3 rounded-xl border border-indigo-400/15 bg-indigo-400/[0.05] p-4 text-sm leading-6 text-indigo-100/80">
        <ShieldCheck className="mt-0.5 shrink-0 text-indigo-300" size={17} />
        <p>
          Metrics use saved, account-scoped summaries. Email investigations can include synthetic sample records;
          they are not real breach claims. Scans with auto-save disabled are not included.
        </p>
      </div>

      {error && (
        <div role="alert" className="flex flex-col gap-3 rounded-xl border border-rose-400/20 bg-rose-400/[0.06] p-4 sm:flex-row sm:items-center sm:justify-between">
          <p className="text-sm text-rose-200">{error}</p>
          <button type="button" onClick={onRetry} className="inline-flex items-center gap-2 self-start text-sm font-semibold text-rose-200 hover:text-white">
            Retry <ArrowRight size={15} />
          </button>
        </div>
      )}

      {loading && !data ? (
        <div role="status" className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          {Array.from({ length: 4 }, (_, index) => (
            <div key={index} className="h-36 animate-pulse rounded-2xl border border-slate-800 bg-slate-900/70" />
          ))}
          <span className="sr-only">Loading security overview…</span>
        </div>
      ) : !data ? (
        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-8 text-center">
          <p className="text-sm text-slate-300">Security overview is unavailable.</p>
          <button type="button" onClick={onRetry} className="mt-4 rounded-lg bg-rose-500 px-4 py-2 text-sm font-semibold text-white hover:bg-rose-400">
            Try again
          </button>
        </div>
      ) : (
        <>
          <section aria-label="Security metrics" className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <MetricCard
              label="Overall Security Score"
              value={postureScore == null ? '—' : postureScore}
              suffix={postureScore == null ? '' : '/100'}
              detail={postureScore == null ? 'Complete a saved investigation to establish a score.' : '100 minus average saved risk score; indicative only.'}
              icon={ShieldCheck}
              tone="indigo"
              loading={loading}
            />
            <MetricCard
              label="Total Investigations"
              value={metrics.total_investigations}
              detail="Saved investigations across your account."
              icon={Fingerprint}
              tone="blue"
              loading={loading}
            />
            <MetricCard
              label="Detected Sensitive Data"
              value={metrics.sensitive_data_detections}
              detail="Text/file findings; repeat scans count again."
              icon={Code2}
              tone="amber"
              loading={loading}
            />
            <MetricCard
              label="Critical Security Findings"
              value={metrics.critical_investigations}
              detail="Saved investigations with risk score ≥70."
              icon={AlertTriangle}
              tone="rose"
              loading={loading}
            />
          </section>

          <section className="grid gap-5 xl:grid-cols-[1.55fr_1fr]">
            <article className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5 sm:p-6">
              <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-start">
                <div>
                  <p className="text-xs font-semibold uppercase tracking-[0.16em] text-slate-500">Saved activity</p>
                  <h2 className="mt-1 text-lg font-semibold text-white">Security trends</h2>
                  <p className="mt-1 text-sm text-slate-400">Daily investigation volume and average risk score.</p>
                </div>
                <div className="flex flex-wrap gap-2">
                  <ChartToggle selected={chartMetric === 'investigations'} onClick={() => setChartMetric('investigations')}>Scans</ChartToggle>
                  <ChartToggle selected={chartMetric === 'averageRisk'} onClick={() => setChartMetric('averageRisk')}>Average risk</ChartToggle>
                </div>
              </div>
              <div className="mt-4 flex gap-2" aria-label="Trend range">
                {[7, 30].map((days) => (
                  <button
                    key={days}
                    type="button"
                    aria-pressed={range === days}
                    onClick={() => { setRange(days); setActivePoint(null) }}
                    className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${range === days ? 'bg-indigo-400/15 text-indigo-200' : 'text-slate-500 hover:bg-slate-800 hover:text-slate-200'}`}
                  >
                    {days} days
                  </button>
                ))}
              </div>
              {hasTrend ? (
                <TrendChart
                  points={points}
                  trend={trend}
                  chartMetric={chartMetric}
                  range={range}
                  linePath={linePath}
                  activePoint={activePoint}
                  onActivate={setActivePoint}
                />
              ) : (
                <div className="mt-5 grid min-h-52 place-items-center rounded-xl border border-dashed border-slate-800 bg-slate-950/40 px-5 text-center">
                  <div>
                    <TrendingUp className="mx-auto text-slate-600" size={24} />
                    <p className="mt-3 text-sm font-medium text-slate-300">No saved activity in this window</p>
                    <p className="mt-1 text-xs text-slate-500">Choose 30 days or complete a scan with auto-save enabled.</p>
                  </div>
                </div>
              )}
            </article>

            <article className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5 sm:p-6">
              <p className="text-xs font-semibold uppercase tracking-[0.16em] text-slate-500">Risk distribution</p>
              <h2 className="mt-1 text-lg font-semibold text-white">Threat severity</h2>
              <p className="mt-1 text-sm text-slate-400">Investigation counts grouped by recorded risk score.</p>
              {hasInvestigations ? (
                <>
                  <div
                    role="img"
                    aria-label={distribution.map((item) => `${item.label}: ${item.count}`).join(', ')}
                    className="mt-6 flex h-3 overflow-hidden rounded-full bg-slate-800"
                  >
                    {distribution.map((item) => (
                      <span key={item.label} className={`${item.color} transition-all`} style={{ width: `${(item.count / metrics.total_investigations) * 100}%` }} />
                    ))}
                  </div>
                  <ul className="mt-5 space-y-4">
                    {distribution.map((item) => (
                      <li key={item.label} className="flex items-center justify-between gap-3">
                        <span className="flex items-center gap-2.5 text-sm text-slate-300">
                          <span className={`h-2.5 w-2.5 rounded-full ${item.color}`} />
                          {item.label}
                          <span className="text-xs text-slate-500">{item.label === 'Critical' ? '70+' : item.label === 'Elevated' ? '40–69' : '0–39'}</span>
                        </span>
                        <span className={`text-sm font-semibold tabular-nums ${item.text}`}>{item.count}</span>
                      </li>
                    ))}
                  </ul>
                  <div className="mt-5 border-t border-slate-800 pt-4">
                    <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">Saved finding severity</p>
                    <div className="mt-2 flex flex-wrap gap-2">
                      {Object.entries(data.severity_counts || {}).length
                        ? Object.entries(data.severity_counts).map(([severity, count]) => (
                          <span key={severity} className="rounded-full border border-slate-700 px-2.5 py-1 text-[10px] text-slate-300">{severity}: {count}</span>
                        ))
                        : <span className="text-xs text-slate-500">No detailed masked findings were saved.</span>}
                    </div>
                    <p className="mt-2 text-[10px] leading-5 text-slate-500">Risk bands count investigations; severity counts summarize saved scanner findings.</p>
                    <p className="mt-3 text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">Frequent finding categories</p>
                    <div className="mt-2 flex flex-wrap gap-2">
                      {frequentCategories.length
                        ? frequentCategories.map(([category, count]) => (
                          <span key={category} className="rounded-full border border-slate-700 px-2.5 py-1 text-[10px] text-slate-300">{category}: {count}</span>
                        ))
                        : <span className="text-xs text-slate-500">No saved scanner categories.</span>}
                    </div>
                  </div>
                </>
              ) : (
                <EmptyPanel title="No risk data yet" body="Severity distribution will appear after a saved investigation." />
              )}
            </article>
          </section>

          <section className="grid gap-5 xl:grid-cols-[1.3fr_1fr]">
            <article className="overflow-hidden rounded-2xl border border-slate-800 bg-slate-900/70">
              <div className="flex items-center justify-between gap-4 border-b border-slate-800 px-5 py-4 sm:px-6">
                <div>
                  <p className="text-xs font-semibold uppercase tracking-[0.16em] text-slate-500">Account activity</p>
                  <h2 className="mt-1 text-lg font-semibold text-white">Recent investigations</h2>
                </div>
                <button type="button" onClick={() => onNavigate('history')} className="inline-flex items-center gap-1.5 whitespace-nowrap text-sm font-medium text-indigo-300 hover:text-indigo-200">
                  View history <ArrowRight size={15} />
                </button>
              </div>
              {data.recent_activity.length ? (
                <ul className="divide-y divide-slate-800/80">
                  {data.recent_activity.map((item) => (
                    <li key={item.id}>
                      <button
                        type="button"
                        onClick={() => onNavigate(SCAN_VIEWS[item.scan_type] || 'history')}
                        className="flex w-full items-center gap-3 px-5 py-4 text-left transition hover:bg-slate-800/40 sm:px-6"
                      >
                        <span className="grid h-10 w-10 shrink-0 place-items-center rounded-xl border border-slate-700 bg-slate-950 text-indigo-300">
                          {item.scan_type === 'file' ? <FileSearch size={17} /> : item.scan_type === 'text' ? <Code2 size={17} /> : <Fingerprint size={17} />}
                        </span>
                        <span className="min-w-0 flex-1">
                          <span className="block truncate text-sm font-medium text-slate-200">{SCAN_LABELS[item.scan_type] || 'Investigation'}</span>
                          <span className="mt-1 flex items-center gap-1.5 text-xs text-slate-500"><Clock3 size={12} />{formatTimestamp(item.created_at)}</span>
                        </span>
                        <span className="text-right">
                          <span className={`block text-sm font-semibold tabular-nums ${item.risk_score >= 70 ? 'text-rose-300' : item.risk_score >= 40 ? 'text-amber-300' : 'text-emerald-300'}`}>{item.risk_score}<span className="text-xs font-normal text-slate-500"> / 100</span></span>
                          <span className="mt-1 block text-xs text-slate-500">{item.leak_count} recorded</span>
                        </span>
                      </button>
                    </li>
                  ))}
                </ul>
              ) : (
                <EmptyPanel title="Your activity will appear here" body="Complete an investigation with auto-save enabled to see recent activity." />
              )}
            </article>

            <article className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5 sm:p-6">
              <div className="flex items-center gap-2 text-emerald-300">
                <ShieldCheck size={17} />
                <p className="text-xs font-semibold uppercase tracking-[0.16em]">Next best actions</p>
              </div>
              <h2 className="mt-1 text-lg font-semibold text-white">Security recommendations</h2>
              <div className="mt-5 space-y-3">
                {recommendations.map((item) => {
                  const Icon = item.icon
                  return (
                    <div key={item.title} className="rounded-xl border border-slate-800 bg-slate-950/50 p-4">
                      <div className="flex gap-3">
                        <Icon className="mt-0.5 shrink-0 text-indigo-300" size={17} />
                        <div>
                          <h3 className="text-sm font-semibold text-slate-200">{item.title}</h3>
                          <p className="mt-1 text-xs leading-5 text-slate-400">{item.description}</p>
                          <button type="button" onClick={() => onNavigate(item.view)} className="mt-3 inline-flex items-center gap-1.5 text-xs font-semibold text-indigo-300 hover:text-indigo-200">
                            {item.action} <ArrowRight size={13} />
                          </button>
                        </div>
                      </div>
                    </div>
                  )
                })}
              </div>
            </article>
          </section>
        </>
      )}
    </div>
  )
}

function MetricCard({ label, value, suffix = '', detail, icon: Icon, tone, loading }) {
  const colors = {
    indigo: 'border-indigo-400/15 bg-indigo-400/[0.06] text-indigo-300',
    blue: 'border-sky-400/15 bg-sky-400/[0.06] text-sky-300',
    amber: 'border-amber-400/15 bg-amber-400/[0.06] text-amber-300',
    rose: 'border-rose-400/15 bg-rose-400/[0.06] text-rose-300',
  }
  return (
    <article className={`rounded-2xl border border-slate-800 bg-slate-900/70 p-5 transition hover:border-slate-700 ${loading ? 'opacity-75' : ''}`}>
      <div className="flex items-start justify-between gap-3">
        <p className="text-sm font-medium text-slate-400">{label}</p>
        <span className={`grid h-10 w-10 shrink-0 place-items-center rounded-xl border ${colors[tone]}`}><Icon size={18} /></span>
      </div>
      <p className="mt-5 text-3xl font-semibold tracking-tight text-white">
        {value}
        {suffix && <span className="ml-1 text-sm font-medium text-slate-500">{suffix}</span>}
      </p>
      <p className="mt-2 min-h-10 text-xs leading-5 text-slate-500">{detail}</p>
    </article>
  )
}

function ChartToggle({ selected, onClick, children }) {
  return (
    <button
      type="button"
      aria-pressed={selected}
      onClick={onClick}
      className={`rounded-lg px-3 py-2 text-xs font-medium transition ${selected ? 'bg-indigo-400/15 text-indigo-200' : 'border border-slate-800 text-slate-400 hover:border-slate-600 hover:text-white'}`}
    >
      {children}
    </button>
  )
}

function TrendChart({ points, trend, chartMetric, range, linePath, activePoint, onActivate }) {
  const active = activePoint == null ? null : trend[activePoint]
  const valueLabel = (point) => chartMetric === 'investigations'
    ? `${point.investigations} investigation(s)`
    : `Average risk ${point.averageRisk.toFixed(1)} out of 100`

  return (
    <div className="mt-2">
      <div className="flex min-h-8 items-center justify-between gap-3 text-xs text-slate-400" aria-live="polite">
        <span>{active ? formatDay(active.day, { weekday: 'short', month: 'short', day: 'numeric' }) : `${range}-day view`}</span>
        <span className="font-medium text-slate-200">{active ? valueLabel(active) : 'Hover or focus a point for details'}</span>
      </div>
      <div className="overflow-x-auto">
        <svg viewBox="0 0 570 190" role="img" aria-label={`${range}-day ${chartMetric === 'investigations' ? 'investigation count' : 'average risk'} trend`} className="mt-2 h-52 min-w-[510px] w-full">
          <defs>
            <linearGradient id="trendFill" x1="0" x2="0" y1="0" y2="1">
              <stop offset="0%" stopColor="#818cf8" stopOpacity=".22" />
              <stop offset="100%" stopColor="#818cf8" stopOpacity="0" />
            </linearGradient>
          </defs>
          {[36, 92, 148].map((y) => <line key={y} x1="40" x2="530" y1={y} y2={y} stroke="#1e293b" strokeDasharray="4 5" />)}
          {chartMetric === 'averageRisk' && (
            <>
              <text x="5" y="40" fill="#64748b" fontSize="10">100</text>
              <text x="13" y="96" fill="#64748b" fontSize="10">50</text>
              <text x="20" y="152" fill="#64748b" fontSize="10">0</text>
            </>
          )}
          {points.length > 1 && (
            <path d={`${linePath} L ${points[points.length - 1].x} 158 L ${points[0].x} 158 Z`} fill="url(#trendFill)" />
          )}
          <path d={linePath} fill="none" stroke="#a5b4fc" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" />
          {points.map((point, index) => (
            <circle
              key={trend[index].day}
              cx={point.x}
              cy={point.y}
              r={activePoint === index ? 6 : 4}
              fill={activePoint === index ? '#fda4af' : '#a5b4fc'}
              stroke="#0f172a"
              strokeWidth="2"
              tabIndex="0"
              role="img"
              aria-label={`${formatDay(trend[index].day)}: ${valueLabel(trend[index])}`}
              onMouseEnter={() => onActivate(index)}
              onMouseLeave={() => onActivate(null)}
              onFocus={() => onActivate(index)}
              onBlur={() => onActivate(null)}
            >
              <title>{`${formatDay(trend[index].day)}: ${valueLabel(trend[index])}`}</title>
            </circle>
          ))}
          {[0, Math.floor((range - 1) / 2), range - 1].map((index) => (
            <text key={index} x={points[index].x} y="181" textAnchor={index === 0 ? 'start' : index === range - 1 ? 'end' : 'middle'} fill="#64748b" fontSize="10">
              {formatDay(trend[index].day)}
            </text>
          ))}
        </svg>
      </div>
    </div>
  )
}

function EmptyPanel({ title, body }) {
  return (
    <div className="grid min-h-48 place-items-center px-5 text-center">
      <div>
        <KeyRound className="mx-auto text-slate-600" size={23} />
        <p className="mt-3 text-sm font-medium text-slate-300">{title}</p>
        <p className="mt-1 max-w-xs text-xs leading-5 text-slate-500">{body}</p>
      </div>
    </div>
  )
}
