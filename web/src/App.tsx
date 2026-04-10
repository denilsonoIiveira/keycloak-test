import { useState, useEffect, useCallback } from 'react'
import './App.css'

const API_BASE = import.meta.env.VITE_API_URL ?? 'http://localhost:8081'

// --- Types ---
type MeResponse = {
  username: string
  email: string
  name: string
  tenant: string
  roles: string[]
}

type UserItem = {
  id: string
  username: string
  email: string
  firstName: string
  lastName: string
  enabled: boolean
}

type CreateUserResponse = {
  id: string
  username: string
  email: string
  emailSent: boolean
}

type ErrorBody = { error?: string }

// --- API helpers ---
function getToken(): string | null {
  return sessionStorage.getItem('token')
}

function setToken(token: string): void {
  sessionStorage.setItem('token', token)
}

function clearToken(): void {
  sessionStorage.removeItem('token')
}

async function login(username: string, password: string): Promise<string> {
  const res = await fetch(`${API_BASE}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  })
  if (!res.ok) {
    const body = (await res.json().catch(() => ({}))) as ErrorBody
    if (res.status === 401) throw new Error('Usuário ou senha inválidos')
    throw new Error(body.error ?? 'Erro ao conectar')
  }
  const data = await res.json() as { access_token: string }
  return data.access_token
}

async function fetchApi<T>(path: string, options: RequestInit = {}): Promise<{ data: T; ok: true } | { ok: false; status: number; message: string }> {
  const token = getToken()
  if (!token) {
    return { ok: false, status: 401, message: 'Não autenticado' }
  }
  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers: {
      ...options.headers,
      Authorization: `Bearer ${token}`,
      ...(options.body && typeof options.body === 'string' ? { 'Content-Type': 'application/json' } : {}),
    },
  })
  const body = await res.json().catch(() => ({})) as ErrorBody
  if (!res.ok) {
    if (res.status === 401) return { ok: false, status: 401, message: 'Sessão inválida' }
    if (res.status === 403) return { ok: false, status: 403, message: 'Sem permissão para esta ação' }
    if (res.status === 409) return { ok: false, status: 409, message: 'Usuário ou e-mail já existente' }
    return { ok: false, status: res.status, message: body.error ?? `Erro ${res.status}` }
  }
  return { ok: true, data: body as T }
}

// --- App ---
function App() {
  const [token, setTokenState] = useState<string | null>(() => getToken())
  const [user, setUser] = useState<MeResponse | null>(null)
  const [users, setUsers] = useState<UserItem[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [usersError, setUsersError] = useState<string | null>(null)
  const [createSuccess, setCreateSuccess] = useState<string | null>(null)
  const [createError, setCreateError] = useState<string | null>(null)

  // Form state for login
  const [loginUsername, setLoginUsername] = useState('')
  const [loginPassword, setLoginPassword] = useState('')

  // Form state for create user
  const [newUsername, setNewUsername] = useState('')
  const [newEmail, setNewEmail] = useState('')
  const [newFirstName, setNewFirstName] = useState('')
  const [newLastName, setNewLastName] = useState('')
  const [newPassword, setNewPassword] = useState('')

  const loadMe = useCallback(async () => {
    const out = await fetchApi<MeResponse>('/api/me')
    if (!out.ok) {
      if (out.status === 401) {
        clearToken()
        setTokenState(null)
        setUser(null)
      }
      return
    }
    setUser(out.data)
  }, [])

  const loadUsers = useCallback(async () => {
    setUsersError(null)
    setLoading(true)
    const out = await fetchApi<UserItem[]>('/api/users')
    setLoading(false)
    if (!out.ok) {
      setUsersError(out.message)
      return
    }
    setUsers(out.data)
  }, [])

  // When we have a token, load /api/me (and optionally users)
  useEffect(() => {
    if (!token) return
    loadMe()
  }, [token, loadMe])

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    setLoading(true)
    try {
      const accessToken = await login(loginUsername, loginPassword)
      setToken(accessToken)
      setTokenState(accessToken)
      setLoginPassword('')
      await loadMe()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erro ao fazer login')
    } finally {
      setLoading(false)
    }
  }

  const handleLogout = () => {
    clearToken()
    setTokenState(null)
    setUser(null)
    setUsers([])
    setUsersError(null)
    setCreateSuccess(null)
    setCreateError(null)
  }

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault()
    setCreateError(null)
    setCreateSuccess(null)
    if (!newUsername.trim() || !newEmail.trim()) {
      setCreateError('Username e email são obrigatórios')
      return
    }
    setLoading(true)
    const out = await fetchApi<CreateUserResponse>('/api/users', {
      method: 'POST',
      body: JSON.stringify({
        username: newUsername.trim(),
        email: newEmail.trim(),
        firstName: newFirstName.trim() || undefined,
        lastName: newLastName.trim() || undefined,
        password: newPassword.trim() || undefined,
      }),
    })
    setLoading(false)
    if (!out.ok) {
      setCreateError(out.message)
      return
    }
    setCreateSuccess(`Usuário ${out.data.username} criado. ${out.data.emailSent ? 'E-mail de primeiro acesso enviado.' : ''}`)
    setNewUsername('')
    setNewEmail('')
    setNewFirstName('')
    setNewLastName('')
    setNewPassword('')
    loadUsers()
  }

  // --- Login screen ---
  if (!token) {
    return (
      <div className="app app--login">
        <h1>Login</h1>
        <form onSubmit={handleLogin} className="form">
          <div className="form-row">
            <label htmlFor="username">Usuário</label>
            <input
              id="username"
              type="text"
              value={loginUsername}
              onChange={(e) => setLoginUsername(e.target.value)}
              required
              autoComplete="username"
            />
          </div>
          <div className="form-row">
            <label htmlFor="password">Senha</label>
            <input
              id="password"
              type="password"
              value={loginPassword}
              onChange={(e) => setLoginPassword(e.target.value)}
              required
              autoComplete="current-password"
            />
          </div>
          {error && <p className="error">{error}</p>}
          <button type="submit" disabled={loading}>Entrar</button>
        </form>
      </div>
    )
  }

  // --- Logged-in area ---
  return (
    <div className="app">
      <header className="header">
        <div>
          {user ? (
            <span>Logado como <strong>{user.username}</strong> (tenant: {user.tenant || '—'}, roles: {user.roles?.join(', ') || '—'})</span>
          ) : (
            <span>Carregando…</span>
          )}
        </div>
        <button type="button" onClick={handleLogout}>Sair</button>
      </header>

      <section className="section">
        <h2>Usuários do tenant</h2>
        <button type="button" onClick={loadUsers} disabled={loading}>Atualizar</button>
        {usersError && <p className="error">{usersError}</p>}
        {loading && users.length === 0 && <p>Carregando…</p>}
        {!loading && users.length === 0 && !usersError && <p>Nenhum usuário ou clique em Atualizar.</p>}
        {users.length > 0 && (
          <table className="table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Username</th>
                <th>Email</th>
                <th>Nome</th>
                <th>Ativo</th>
              </tr>
            </thead>
            <tbody>
              {users.map((u) => (
                <tr key={u.id}>
                  <td>{u.id}</td>
                  <td>{u.username}</td>
                  <td>{u.email}</td>
                  <td>{u.firstName} {u.lastName}</td>
                  <td>{u.enabled ? 'Sim' : 'Não'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <section className="section section--form">
        <h2>Criar usuário</h2>
        <form onSubmit={handleCreateUser} className="form">
          <div className="form-row">
            <label htmlFor="new-username">Username *</label>
            <input
              id="new-username"
              type="text"
              value={newUsername}
              onChange={(e) => setNewUsername(e.target.value)}
              required
            />
          </div>
          <div className="form-row">
            <label htmlFor="new-email">Email *</label>
            <input
              id="new-email"
              type="email"
              value={newEmail}
              onChange={(e) => setNewEmail(e.target.value)}
              required
            />
          </div>
          <div className="form-row">
            <label htmlFor="new-firstName">Nome</label>
            <input
              id="new-firstName"
              type="text"
              value={newFirstName}
              onChange={(e) => setNewFirstName(e.target.value)}
            />
          </div>
          <div className="form-row">
            <label htmlFor="new-lastName">Sobrenome</label>
            <input
              id="new-lastName"
              type="text"
              value={newLastName}
              onChange={(e) => setNewLastName(e.target.value)}
            />
          </div>
          <div className="form-row">
            <label htmlFor="new-password">Senha (opcional)</label>
            <input
              id="new-password"
              type="password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
            />
          </div>
          {createSuccess && <p className="success">{createSuccess}</p>}
          {createError && <p className="error">{createError}</p>}
          <button type="submit" disabled={loading}>Criar</button>
        </form>
      </section>
    </div>
  )
}

export default App
