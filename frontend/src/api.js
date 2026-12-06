const API_BASE_URL =
  import.meta.env.VITE_API_URL ||
  `${window.location.protocol}//${window.location.hostname}:8000`

function getRequestUrl(path, token) {
  const url = new URL(`${API_BASE_URL}${path}`)
  const organizationId = token && sessionStorage.getItem('investigator-organization-id')
  if (organizationId && !path.startsWith('/organizations') && !path.startsWith('/auth') && !path.startsWith('/settings') && !path.startsWith('/aliases')) {
    url.searchParams.set('organization_id', organizationId)
  }
  return url.toString()
}

export async function apiRequest(path, token, options = {}) {
  const headers = new Headers(options.headers || {})
  if (token) headers.set('Authorization', `Bearer ${token}`)
  if (options.body && !(options.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }

  let response
  try {
    response = await fetch(getRequestUrl(path, token), { ...options, headers })
  } catch {
    throw new Error('Cannot reach the API. Ensure the backend is running on http://127.0.0.1:8000.')
  }
  let data = null
  if (response.status !== 204) {
    const body = await response.text()
    if (body.trim()) {
      try {
        data = JSON.parse(body)
      } catch {
        if (response.ok) throw new Error('The API returned an invalid response.')
      }
    }
  }
  if (response.status === 401 && token) {
    window.dispatchEvent(new Event('investigator-auth-expired'))
  }
  if (!response.ok) {
    const message = Array.isArray(data?.detail)
      ? data.detail.map((item) => item.msg).join(', ')
      : data?.detail || `Request failed (${response.status})`
    throw new Error(message)
  }
  return data
}

export async function apiDownload(path, token) {
  const headers = new Headers()
  if (token) headers.set('Authorization', `Bearer ${token}`)
  let response
  try {
    response = await fetch(getRequestUrl(path, token), { headers })
  } catch {
    throw new Error('Cannot reach the API. Ensure the backend is running.')
  }
  if (response.status === 401 && token) {
    window.dispatchEvent(new Event('investigator-auth-expired'))
  }
  if (!response.ok) {
    let message = `Request failed (${response.status})`
    try {
      const data = await response.json()
      message = data?.detail || message
    } catch {
      // The response body is not a JSON error payload.
    }
    throw new Error(message)
  }
  return response.blob()
}
