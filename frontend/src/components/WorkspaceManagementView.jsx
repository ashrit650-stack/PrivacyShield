import { useCallback, useEffect, useState } from 'react'
import { Building2, CreditCard, LoaderCircle, MailPlus, RefreshCw, Shield, Users } from 'lucide-react'
import { apiRequest } from '../api'

export default function WorkspaceManagementView({
  token,
  notify,
  organizationId: activeOrganizationId,
  onOrganizationChange,
  onOrganizationsChanged,
}) {
  const [organizations, setOrganizations] = useState([])
  const organizationId = activeOrganizationId || ''
  const [members, setMembers] = useState([])
  const [usage, setUsage] = useState(null)
  const [analytics, setAnalytics] = useState(null)
  const [billingStatus, setBillingStatus] = useState(null)
  const [organizationName, setOrganizationName] = useState('')
  const [inviteEmail, setInviteEmail] = useState('')
  const [inviteRole, setInviteRole] = useState('member')
  const [inviteToken, setInviteToken] = useState('')
  const [acceptToken, setAcceptToken] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const refresh = useCallback(async () => {
    try {
      await onOrganizationsChanged?.()
      const [nextOrganizations, billing] = await Promise.all([
        apiRequest('/organizations', token),
        apiRequest('/billing/status', token),
      ])
      setError('')
      setOrganizations(nextOrganizations)
      setBillingStatus(billing)
      if (organizationId && !nextOrganizations.some((organization) => String(organization.id) === organizationId)) {
        onOrganizationChange?.('')
      } else if (!organizationId && nextOrganizations.length) {
        onOrganizationChange?.(String(nextOrganizations[0].id))
      }
    } catch (requestError) {
      setError(requestError.message)
    } finally {
      setLoading(false)
    }
  }, [token, organizationId, onOrganizationChange, onOrganizationsChanged])

  useEffect(() => {
    let active = true
    Promise.all([
      apiRequest('/organizations', token),
      apiRequest('/billing/status', token),
    ])
      .then(([nextOrganizations, billing]) => {
        if (!active) return
        setError('')
        setOrganizations(nextOrganizations)
        setBillingStatus(billing)
        if (organizationId && !nextOrganizations.some((organization) => String(organization.id) === organizationId)) {
          onOrganizationChange?.('')
        } else if (!organizationId && nextOrganizations.length) {
          onOrganizationChange?.(String(nextOrganizations[0].id))
        }
      })
      .catch((requestError) => { if (active) setError(requestError.message) })
      .finally(() => { if (active) setLoading(false) })
    return () => { active = false }
  }, [token, organizationId, onOrganizationChange])

  function refreshFromButton() {
    setLoading(true)
    setError('')
    refresh()
  }

  useEffect(() => {
    let active = true
    const query = organizationId ? `?organization_id=${encodeURIComponent(organizationId)}` : ''
    const requests = [
      apiRequest(`/billing/usage${query}`, token),
      apiRequest(`/analytics${query}`, token),
    ]
    if (organizationId) requests.push(apiRequest(`/organizations/${organizationId}/members`, token))
    Promise.all(requests)
      .then(([nextUsage, nextAnalytics, nextMembers]) => {
        if (!active) return
        setUsage(nextUsage)
        setAnalytics(nextAnalytics)
        setMembers(nextMembers || [])
      })
      .catch((requestError) => { if (active) setError(requestError.message) })
    return () => { active = false }
  }, [token, organizationId])

  async function createOrganization(event) {
    event.preventDefault()
    setBusy(true)
    setError('')
    try {
      const created = await apiRequest('/organizations', token, {
        method: 'POST',
        body: JSON.stringify({ name: organizationName }),
      })
      setOrganizationName('')
      onOrganizationChange?.(String(created.id))
      const nextOrganizations = await apiRequest('/organizations', token)
      setOrganizations(nextOrganizations)
      await onOrganizationsChanged?.()
      notify?.('Organization created.')
    } catch (requestError) {
      setError(requestError.message)
    } finally {
      setBusy(false)
    }
  }

  async function createInvitation(event) {
    event.preventDefault()
    if (!organizationId) return
    setBusy(true)
    setError('')
    try {
      const invitation = await apiRequest(`/organizations/${organizationId}/invitations`, token, {
        method: 'POST',
        body: JSON.stringify({ email: inviteEmail, role: inviteRole }),
      })
      setInviteToken(invitation.invitation_token)
      setInviteEmail('')
      notify?.('Invitation token generated. Copy and share it with the invited user.')
    } catch (requestError) {
      setError(requestError.message)
    } finally {
      setBusy(false)
    }
  }

  async function acceptInvitation(event) {
    event.preventDefault()
    setBusy(true)
    setError('')
    try {
      const accepted = await apiRequest('/organizations/invitations/accept', token, {
        method: 'POST',
        body: JSON.stringify({ token: acceptToken }),
      })
      setAcceptToken('')
      onOrganizationChange?.(String(accepted.id))
      const nextOrganizations = await apiRequest('/organizations', token)
      setOrganizations(nextOrganizations)
      await onOrganizationsChanged?.()
      notify?.('Organization invitation accepted.')
    } catch (requestError) {
      setError(requestError.message)
    } finally {
      setBusy(false)
    }
  }

  async function updateMember(member, nextRole) {
    setError('')
    try {
      await apiRequest(`/organizations/${organizationId}/members/${member.user_id}`, token, {
        method: 'PUT',
        body: JSON.stringify({ role: nextRole }),
      })
      setMembers((current) => current.map((item) => item.user_id === member.user_id ? { ...item, role: nextRole } : item))
    } catch (requestError) {
      setError(requestError.message)
    }
  }

  async function removeMember(member) {
    if (!window.confirm(`Remove ${member.email} from this organization?`)) return
    setError('')
    try {
      await apiRequest(`/organizations/${organizationId}/members/${member.user_id}`, token, { method: 'DELETE' })
      setMembers((current) => current.filter((item) => item.user_id !== member.user_id))
    } catch (requestError) {
      setError(requestError.message)
    }
  }

  async function downgrade() {
    setBusy(true)
    setError('')
    try {
      const query = organizationId ? `?organization_id=${encodeURIComponent(organizationId)}` : ''
      await apiRequest(`/billing/plan${query}`, token, {
        method: 'PUT',
        body: JSON.stringify({ plan: 'free' }),
      })
      const nextUsage = await apiRequest(`/billing/usage${query}`, token)
      setUsage(nextUsage)
      notify?.('Plan set to Free.')
    } catch (requestError) {
      setError(requestError.message)
    } finally {
      setBusy(false)
    }
  }

  const selectedOrganization = organizations.find((item) => String(item.id) === organizationId)
  const canManage = !selectedOrganization || selectedOrganization.role === 'admin'

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="mb-2 flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.18em] text-indigo-300"><Building2 size={15} />Workspace administration</p>
          <h1 className="text-3xl font-semibold tracking-tight text-white sm:text-4xl">Team & billing</h1>
          <p className="mt-2 text-sm leading-6 text-slate-400">Manage organization access, role permissions, plan limits, and database-backed workspace analytics.</p>
        </div>
        <button type="button" onClick={refreshFromButton} disabled={loading} className="inline-flex min-h-10 items-center gap-2 rounded-xl border border-slate-700 px-4 text-sm text-slate-300 hover:border-slate-500 disabled:opacity-50"><RefreshCw size={14} className={loading ? 'animate-spin' : ''} />Refresh</button>
      </header>

      {error && <p role="alert" className="rounded-xl border border-rose-400/20 bg-rose-400/[0.05] p-4 text-sm text-rose-200">{error}</p>}
      {loading && !usage ? <div role="status" className="grid min-h-52 place-items-center rounded-2xl border border-slate-800 bg-slate-900/70 text-sm text-slate-400"><LoaderCircle size={16} className="mr-2 animate-spin" />Loading workspace data…</div> : <>
        <section className="grid gap-4 lg:grid-cols-[1.2fr_.8fr]">
          <article className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5 sm:p-6">
            <h2 className="flex items-center gap-2 text-base font-semibold text-white"><Users size={17} className="text-indigo-300" />Organization</h2>
            <label className="mt-4 block text-xs text-slate-400">Active workspace
              <select value={organizationId} onChange={(event) => onOrganizationChange?.(event.target.value)} className="field-control mt-2">
                <option value="">Personal workspace</option>
                {organizations.map((organization) => <option key={organization.id} value={organization.id}>{organization.name} · {organization.role}</option>)}
              </select>
            </label>
            {!organizationId && <form onSubmit={createOrganization} className="mt-4 flex flex-wrap gap-2">
              <input required minLength={2} maxLength={100} value={organizationName} onChange={(event) => setOrganizationName(event.target.value)} placeholder="New organization name" className="field-control min-w-48 flex-1" />
              <button disabled={busy} className="rounded-lg bg-indigo-500 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-400 disabled:opacity-50">Create organization</button>
            </form>}
            <form onSubmit={acceptInvitation} className="mt-4 border-t border-slate-800 pt-4">
              <label className="block text-xs text-slate-400">Accept an invitation token</label>
              <div className="mt-2 flex flex-wrap gap-2"><input required value={acceptToken} onChange={(event) => setAcceptToken(event.target.value)} placeholder="Paste invitation token" className="field-control min-w-48 flex-1" /><button disabled={busy} className="rounded-lg border border-slate-700 px-4 py-2 text-xs text-slate-200 hover:border-slate-500">Join workspace</button></div>
            </form>
          </article>

          <article className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5 sm:p-6">
            <h2 className="flex items-center gap-2 text-base font-semibold text-white"><CreditCard size={17} className="text-amber-300" />Subscription & usage</h2>
            {usage ? <>
              <div className="mt-4 flex items-end justify-between"><div><p className="text-2xl font-semibold capitalize text-white">{usage.plan}</p><p className="mt-1 text-xs text-slate-500">Status: {usage.subscription_status}</p></div><p className="text-right text-sm font-semibold text-slate-200">{usage.used} / {usage.monthly_limit}<span className="block text-[10px] font-normal text-slate-500">investigations this month</span></p></div>
              <div className="mt-4 h-2 overflow-hidden rounded-full bg-slate-800"><div className="h-full rounded-full bg-indigo-400" style={{ width: `${Math.min(100, usage.used / usage.monthly_limit * 100)}%` }} /></div>
              <p className="mt-2 text-[10px] text-slate-500">{usage.remaining} investigations remaining · renews {new Date(usage.period_end).toLocaleDateString()}</p>
            </> : <p className="mt-4 text-sm text-slate-500">Usage is unavailable.</p>}
            <div className="mt-4 rounded-lg border border-amber-400/15 bg-amber-400/[0.04] p-3 text-xs leading-5 text-amber-100/70">{billingStatus?.message || 'Payment provider not configured.'} Paid upgrades are disabled; no payment is simulated.</div>
            <div className="mt-4 flex flex-wrap gap-2">
              {['Pro', 'Business'].map((plan) => <button key={plan} type="button" disabled title="Billing provider integration is not configured" className="cursor-not-allowed rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-500">{plan} · unavailable</button>)}
              {usage?.plan !== 'free' && <button type="button" onClick={downgrade} disabled={busy} className="rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-300 hover:border-slate-500">Switch to Free</button>}
            </div>
          </article>
        </section>

        {selectedOrganization && <section className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5 sm:p-6">
          <div className="flex flex-wrap items-center justify-between gap-3"><div><h2 className="flex items-center gap-2 text-base font-semibold text-white"><Users size={17} className="text-indigo-300" />{selectedOrganization.name} members</h2><p className="mt-1 text-xs text-slate-500">Admins manage access, Members can investigate, Viewers have read-only access.</p></div><span className="rounded-full border border-slate-700 px-3 py-1 text-xs capitalize text-slate-300">Your role: {selectedOrganization.role}</span></div>
          {canManage && <form onSubmit={createInvitation} className="mt-4 grid gap-2 sm:grid-cols-[1fr_150px_auto]">
            <input required type="email" maxLength={254} value={inviteEmail} onChange={(event) => setInviteEmail(event.target.value)} placeholder="teammate@company.com" className="field-control" />
            <select value={inviteRole} onChange={(event) => setInviteRole(event.target.value)} className="field-control"><option value="member">Member</option><option value="viewer">Viewer</option><option value="admin">Admin</option></select>
            <button disabled={busy} className="inline-flex items-center justify-center gap-2 rounded-lg bg-indigo-500 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-400 disabled:opacity-50"><MailPlus size={14} />Invite</button>
          </form>}
          {inviteToken && <div className="mt-3 rounded-xl border border-emerald-400/20 bg-emerald-400/[0.04] p-3"><p className="text-xs font-semibold text-emerald-200">Invitation token — copy and share it once</p><code className="mt-2 block break-all text-[10px] text-slate-300">{inviteToken}</code><button type="button" onClick={() => { navigator.clipboard.writeText(inviteToken).then(() => notify?.('Invitation token copied.')).catch(() => setError('Clipboard access is unavailable.')) }} className="mt-2 text-[10px] text-emerald-300 hover:text-emerald-200">Copy token</button></div>}
          <div className="mt-4 divide-y divide-slate-800 border-t border-slate-800">
            {members.map((member) => <div key={member.user_id} className="flex flex-wrap items-center gap-3 py-3"><span className="min-w-0 flex-1"><span className="block truncate text-sm text-slate-200">{member.full_name}</span><span className="block truncate text-xs text-slate-500">{member.email}</span></span>{canManage && <><select aria-label={`Role for ${member.email}`} value={member.role} onChange={(event) => updateMember(member, event.target.value)} className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-2 text-xs capitalize text-slate-300"><option value="admin">Admin</option><option value="member">Member</option><option value="viewer">Viewer</option></select><button type="button" onClick={() => removeMember(member)} className="text-xs text-rose-300 hover:text-rose-200">Remove</button></>}</div>)}
            {!members.length && <p className="py-6 text-center text-sm text-slate-500">No members found.</p>}
          </div>
        </section>}

        <section className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5 sm:p-6">
          <h2 className="flex items-center gap-2 text-base font-semibold text-white"><Shield size={17} className="text-emerald-300" />Analytics for {selectedOrganization?.name || 'your personal workspace'}</h2>
          {!analytics ? <p className="mt-4 text-sm text-slate-500">No analytics data is available.</p> : <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <AnalyticsMetric label="Investigations" value={analytics.metrics.total_investigations} />
            <AnalyticsMetric label="Critical risk" value={analytics.metrics.critical_investigations} />
            <AnalyticsMetric label="Sensitive findings" value={analytics.metrics.sensitive_data_detections} />
            <AnalyticsMetric label="Average risk" value={analytics.metrics.average_risk_score == null ? '—' : `${Math.round(analytics.metrics.average_risk_score)}/100`} />
          </div>}
          {!!Object.keys(analytics?.severity_counts || {}).length && <div className="mt-4 flex flex-wrap gap-2">{Object.entries(analytics.severity_counts).map(([severity, count]) => <span key={severity} className="rounded-full border border-slate-700 px-3 py-1 text-xs text-slate-300">{severity}: {count}</span>)}</div>}
        </section>
      </>}
    </div>
  )
}

function AnalyticsMetric({ label, value }) {
  return <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4"><p className="text-xs text-slate-500">{label}</p><p className="mt-2 text-xl font-semibold text-white">{value}</p></div>
}
