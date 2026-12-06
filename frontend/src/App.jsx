import { useCallback, useEffect, useState } from 'react'
import AliasAndPasswordView from './components/AliasAndPasswordView'
import AuthPage from './components/AuthPage'
import CodeScannerView from './components/CodeScannerView'
import DashboardLayout from './components/DashboardLayout'
import EmailLookupView from './components/EmailLookupView'
import FileScannerView from './components/FileScannerView'
import HistoryView from './components/HistoryView'
import SettingsView from './components/SettingsView'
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
  const [activeView, setActiveView] = useState('email')
  const [restoring, setRestoring] = useState(() => Boolean(readSession()))
  const [alertCount, setAlertCount] = useState(0)
  const [toast, setToast] = useState(null)

  const signOut = useCallback(() => {
    sessionStorage.removeItem('investigator-session')
    setSession(null)
    setActiveView('email')
    setAlertCount(0)
  }, [])

  const notify = useCallback((message, type = 'success') => {
    setToast({ message, type })
    window.setTimeout(() => setToast(null), 3500)
    if (type !== 'error' && session?.access_token) {
      Promise.all([
        apiRequest('/history', session.access_token),
        apiRequest('/settings', session.access_token),
      ]).then(([history, settings]) => {
        setAlertCount(history.filter((item) => item.risk_score >= settings.risk_threshold).length)
      }).catch((error) => {
        setToast({ message: error.message, type: 'error' })
      })
    }
  }, [session])

  function signIn(authSession) {
    sessionStorage.setItem('investigator-session', JSON.stringify(authSession))
    setSession(authSession)
    setActiveView('email')
  }

  useEffect(() => {
    function expireSession() {
      signOut()
    }
    window.addEventListener('investigator-auth-expired', expireSession)
    return () => window.removeEventListener('investigator-auth-expired', expireSession)
  }, [signOut])

  useEffect(() => {
    if (!session) return
    let active = true
    apiRequest('/auth/me', session.access_token)
      .catch(() => {
        if (active) signOut()
      })
      .finally(() => {
        if (active) setRestoring(false)
      })
    return () => { active = false }
  }, [session, signOut])

  useEffect(() => {
    if (!session?.access_token) return
    let active = true
    Promise.all([
      apiRequest('/history', session.access_token),
      apiRequest('/settings', session.access_token),
    ]).then(([history, settings]) => {
      if (active) setAlertCount(history.filter((item) => item.risk_score >= settings.risk_threshold).length)
    }).catch((error) => {
      if (active) notify(error.message, 'error')
    })
    return () => { active = false }
  }, [session, notify])

  if (restoring) return <main className="grid min-h-screen place-items-center bg-slate-950 text-xs text-slate-400">Restoring secure session…</main>
  if (!session) return <AuthPage onAuthenticated={signIn} />

  let view
  switch (activeView) {
    case 'code':
      view = <CodeScannerView token={session.access_token} notify={notify} />
      break
    case 'file':
      view = <FileScannerView token={session.access_token} notify={notify} />
      break
    case 'guard':
      view = <AliasAndPasswordView token={session.access_token} notify={notify} />
      break
    case 'history':
      view = <HistoryView token={session.access_token} notify={notify} />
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
    default:
      view = <EmailLookupView token={session.access_token} notify={notify} />
  }

  return <DashboardLayout user={session.user} activeView={activeView} onNavigate={setActiveView} onLogout={signOut} alertCount={alertCount} toast={toast}>{view}</DashboardLayout>
}
