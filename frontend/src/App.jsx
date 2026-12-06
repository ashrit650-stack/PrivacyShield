import { useCallback, useEffect, useState } from 'react'
import AliasAndPasswordView from './components/AliasAndPasswordView'
import CommandCenterView from './components/CommandCenterView'
import AuthPage from './components/AuthPage'
import CodeScannerView from './components/CodeScannerView'
import DashboardLayout from './components/DashboardLayout'
import EmailLookupView from './components/EmailLookupView'
import FileScannerView from './components/FileScannerView'
import HistoryView from './components/HistoryView'
import SettingsView from './components/SettingsView'
import WorkspaceManagementView from './components/WorkspaceManagementView'
import { AssistantView, NotificationsView, ReportsView } from './components/WorkspaceViews'
import { apiRequest } from './api'

function readSession() {
  try {
    const stored = JSON.parse(sessionStorage.getItem('investigator-session') || 'null')
    return stored?.access_token && stored?.user ? stored : null
  } catch {
    sessionStorage.removeItem('investigator-session')
    return null
  }
}

export default function App() {
  const [session, setSession] = useState(readSession)
  const [activeView, setActiveView] = useState('command')
  const [restoring, setRestoring] = useState(() => Boolean(readSession()))
  const [alertCount, setAlertCount] = useState(0)
  const [toast, setToast] = useState(null)
  const [dashboard, setDashboard] = useState(null)
  const [dashboardLoading, setDashboardLoading] = useState(() => Boolean(readSession()))
  const [dashboardError, setDashboardError] = useState('')
  const [dashboardRevision, setDashboardRevision] = useState(0)
  const [logoutWarning, setLogoutWarning] = useState('')
  const [organizations, setOrganizations] = useState([])
  const [organizationId, setOrganizationId] = useState(() => sessionStorage.getItem('investigator-organization-id') || '')

  const signOut = useCallback((revoke = true) => {
    const currentSession = readSession()
    if (revoke && currentSession?.access_token) {
      apiRequest('/auth/logout', currentSession.access_token, { method: 'POST' })
        .catch((error) => setLogoutWarning(`Local sign-out completed, but server revocation could not be confirmed: ${error.message}`))
    }
    sessionStorage.removeItem('investigator-session')
    sessionStorage.removeItem('investigator-organization-id')
    setOrganizations([])
    setOrganizationId('')
    setSession(null)
    setActiveView('command')
    setAlertCount(0)
    setDashboard(null)
    setDashboardLoading(false)
  }, [])

  const refreshDashboard = useCallback(() => {
    setDashboardLoading(true)
    setDashboardError('')
    setDashboardRevision((revision) => revision + 1)
  }, [])

  const notify = useCallback((message, type = 'success') => {
    setToast({ message, type })
    window.setTimeout(() => setToast(null), 3500)
    if (type !== 'error') refreshDashboard()
  }, [refreshDashboard])

  function signIn(authSession) {
    setLogoutWarning('')
    sessionStorage.removeItem('investigator-organization-id')
    setOrganizationId('')
    sessionStorage.setItem('investigator-session', JSON.stringify(authSession))
    setSession(authSession)
    setActiveView('command')
    setDashboardLoading(true)
  }

  useEffect(() => {
    function expireSession() {
      signOut(false)
    }
    window.addEventListener('investigator-auth-expired', expireSession)
    return () => window.removeEventListener('investigator-auth-expired', expireSession)
  }, [signOut])

  useEffect(() => {
    if (!session) return
    let active = true
    apiRequest('/auth/me', session.access_token)
      .catch((error) => {
        if (active && error.message !== 'Authentication required.') {
          setToast({ message: `Could not verify your session: ${error.message}`, type: 'error' })
        }
      })
      .finally(() => {
        if (active) setRestoring(false)
      })
    return () => { active = false }
  }, [session, signOut])

  useEffect(() => {
    if (!session?.access_token) return
    let active = true
    apiRequest('/organizations', session.access_token)
      .then((items) => {
        if (!active) return
        setOrganizations(items)
        const savedId = sessionStorage.getItem('investigator-organization-id')
        if (savedId && items.some((item) => String(item.id) === savedId)) {
          setOrganizationId(savedId)
        } else {
          sessionStorage.removeItem('investigator-organization-id')
          setOrganizationId('')
        }
      })
      .catch((error) => {
        if (active) setToast({ message: `Could not load organizations: ${error.message}`, type: 'error' })
      })
    return () => { active = false }
  }, [session])

  const changeOrganization = useCallback((nextId) => {
    if (nextId) sessionStorage.setItem('investigator-organization-id', nextId)
    else sessionStorage.removeItem('investigator-organization-id')
    setOrganizationId(nextId)
  }, [])

  const refreshOrganizations = useCallback(async () => {
    if (!session?.access_token) return
    const items = await apiRequest('/organizations', session.access_token)
    setOrganizations(items)
  }, [session])

  useEffect(() => {
    if (!session?.access_token) return
    let active = true
    apiRequest('/dashboard/summary', session.access_token)
      .then((data) => {
        if (!active) return
        setDashboard(data)
        setAlertCount(data.metrics.alert_count)
      })
      .catch((error) => {
        if (active) setDashboardError(error.message)
      })
      .finally(() => {
        if (active) setDashboardLoading(false)
      })
    return () => { active = false }
  }, [session?.access_token, organizationId, dashboardRevision])

  if (restoring) return <main className="grid min-h-screen place-items-center bg-slate-950 text-sm text-slate-400">Restoring secure session…</main>
  if (!session) return <AuthPage onAuthenticated={signIn} logoutWarning={logoutWarning} />

  let view
  switch (activeView) {
    case 'command':
      view = <CommandCenterView data={dashboard} loading={dashboardLoading} error={dashboardError} onRetry={refreshDashboard} onNavigate={setActiveView} />
      break
    case 'email':
      view = <EmailLookupView token={session.access_token} notify={notify} />
      break
    case 'code':
      view = <CodeScannerView token={session.access_token} notify={notify} />
      break
    case 'file':
      view = <FileScannerView token={session.access_token} notify={notify} />
      break
    case 'guard':
      view = <AliasAndPasswordView token={session.access_token} notify={notify} />
      break
    case 'assistant':
      view = <AssistantView onNavigate={setActiveView} />
      break
    case 'history':
      view = <HistoryView
        token={session.access_token}
        notify={notify}
        organizationId={organizationId}
        organizationRole={organizations.find((item) => String(item.id) === organizationId)?.role || ''}
      />
      break
    case 'reports':
      view = <ReportsView token={session.access_token} organizationId={organizationId} />
      break
    case 'notifications':
      view = <NotificationsView data={dashboard} loading={dashboardLoading} error={dashboardError} onRetry={refreshDashboard} onNavigate={setActiveView} />
      break
    case 'settings':
      view = <SettingsView token={session.access_token} notify={notify} onUserUpdated={(user) => {
        setSession((current) => {
          const updated = { ...current, user: { ...current.user, ...user } }
          sessionStorage.setItem('investigator-session', JSON.stringify(updated))
          return updated
        })
      }} />
      break
    case 'team':
      view = <WorkspaceManagementView token={session.access_token} notify={notify} organizationId={organizationId} onOrganizationChange={changeOrganization} onOrganizationsChanged={refreshOrganizations} />
      break
    default:
      view = <CommandCenterView data={dashboard} loading={dashboardLoading} error={dashboardError} onRetry={refreshDashboard} onNavigate={setActiveView} />
  }

  return <DashboardLayout user={session.user} activeView={activeView} onNavigate={setActiveView} onLogout={signOut} alertCount={alertCount} toast={toast} organizations={organizations} organizationId={organizationId} onOrganizationChange={changeOrganization}>{view}</DashboardLayout>
}
