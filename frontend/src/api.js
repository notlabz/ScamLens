const API_URL = import.meta.env.VITE_API_URL || 'http://localhost:5000/api'

export async function api(path, options = {}) {
  const token = localStorage.getItem('scamlens_token')
  const headers = {'Content-Type': 'application/json', ...(options.headers || {})}
  if (token) headers.Authorization = `Bearer ${token}`
  const response = await fetch(`${API_URL}${path}`, {...options, headers})
  const data = await response.json().catch(() => ({error:'The server returned an invalid response'}))
  if (!response.ok) throw new Error(data.error || 'Request failed')
  return data
}
