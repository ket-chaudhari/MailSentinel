import { useEffect, useMemo, useState } from 'react'
import {
  ShieldCheck, LayoutDashboard, Mail, ShieldAlert,
  ChartNoAxesCombined, Settings, Bell, Search,
  LockKeyhole, RefreshCw, ArrowUpRight, Activity,
  AlertTriangle, CheckCircle2, Clock3, Wifi,
  Menu, X, ExternalLink
} from 'lucide-react'

const API = 'http://127.0.0.1:5000'

const navItems = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'activity', label: 'Email Activity', icon: Mail },
  { id: 'threats', label: 'Threat Center', icon: ShieldAlert },
  { id: 'analytics', label: 'Analytics', icon: ChartNoAxesCombined },
  { id: 'settings', label: 'Settings', icon: Settings }
]

function Stat({ label, value, note, icon: Icon, tone }) {
  return (
    <div className="stat card">
      <div className={`stat-icon ${tone}`}><Icon size={23} /></div>
      <div className="stat-label">{label}</div>
      <div className="stat-value">{value}</div>
      <div className="stat-note">{note}</div>
    </div>
  )
}

function RiskBadge({ level }) {
  const value = (level || 'Unknown').toLowerCase()
  return <span className={`risk-badge ${value}`}>{level || 'Unknown'}</span>
}

function App() {
  const [activeTab, setActiveTab] = useState('overview')
  const [apiStatus, setApiStatus] = useState('Checking')
  const [gmailConnected, setGmailConnected] = useState(false)
  const [gmailEmail, setGmailEmail] = useState('')
  const [emails, setEmails] = useState([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [search, setSearch] = useState('')
  const [notificationsOpen, setNotificationsOpen] = useState(false)
  const [mobileMenu, setMobileMenu] = useState(false)
  const [lastUpdated, setLastUpdated] = useState('Not yet updated')

  const loadDashboard = async () => {
    setLoading(true)
    setError('')

    try {
      const health = await fetch(`${API}/api/health`)
      if (!health.ok) throw new Error('Backend unavailable')
      const healthData = await health.json()
      setApiStatus(healthData.status === 'healthy' ? 'Connected' : 'Unavailable')
    } catch {
      setApiStatus('Offline')
    }

    try {
      const auth = await fetch(`${API}/api/auth/status`)
      const authData = await auth.json()
      const connected = authData.connected === true || authData.authenticated === true
      setGmailConnected(connected)
      setGmailEmail(authData.email || '')
    } catch {
      setGmailConnected(false)
      setGmailEmail('')
    }

    try {
      const response = await fetch(`${API}/api/emails?limit=25`)
      const data = await response.json()
      if (!response.ok) throw new Error(data.details || data.error || 'Email fetch failed')
      setEmails(data.emails || [])
      setLastUpdated(new Date().toLocaleTimeString())
    } catch (err) {
      setEmails([])
      setError(err.message || 'Could not load emails')
    }

    setLoading(false)
  }

  useEffect(() => {
    loadDashboard()
    const params = new URLSearchParams(window.location.search)
    if (params.get('gmail_connected') === 'true') {
      window.history.replaceState({}, document.title, window.location.pathname)
    }
  }, [])

  const connectGmail = () => {
    window.location.href = `${API}/api/auth/google`
  }

  // NEW: disconnect the current Gmail account so another one can be connected
  const disconnectGmail = async () => {
    const sure = window.confirm(
      'Disconnect this Gmail account? You can connect the same or a different account afterwards.'
    )
    if (!sure) return

    setLoading(true)
    setError('')

    try {
      const response = await fetch(`${API}/api/auth/disconnect`, { method: 'POST' })
      const data = await response.json()
      if (!response.ok) throw new Error(data.details || data.error || 'Disconnect failed')

      setGmailConnected(false)
      setGmailEmail('')
      setEmails([])
      setLastUpdated('Not yet updated')
    } catch (err) {
      setError(err.message || 'Could not disconnect Gmail')
    }

    setLoading(false)
  }

  const counts = useMemo(() => ({
    total: emails.length,
    safe: emails.filter(e => e.threat_level === 'Safe').length,
    suspicious: emails.filter(e => e.threat_level === 'Suspicious').length,
    phishing: emails.filter(e => e.threat_level === 'Phishing').length,
    unknown: emails.filter(e => !e.threat_level || e.threat_level === 'Unknown').length
  }), [emails])

  const alerts = useMemo(
    () => emails.filter(e => ['Phishing', 'Suspicious'].includes(e.threat_level)),
    [emails]
  )

  const filteredEmails = useMemo(() => {
    const q = search.toLowerCase()
    return emails.filter(e =>
      `${e.sender} ${e.subject} ${e.snippet} ${e.threat_level}`.toLowerCase().includes(q)
    )
  }, [emails, search])

  const pageTitle = navItems.find(item => item.id === activeTab)?.label || 'Overview'

  const goTo = (id) => {
    setActiveTab(id)
    setMobileMenu(false)
    setNotificationsOpen(false)
  }

  const EmailTable = ({ items }) => (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>EMAIL / SENDER</th>
            <th>SUBJECT</th>
            <th>RISK SCORE</th>
            <th>THREAT STATUS</th>
          </tr>
        </thead>
        <tbody>
          {items.map(email => (
            <tr key={email.id}>
              <td>
                <div className="sender-cell">
                  <div className="sender-avatar"><Mail size={17} /></div>
                  <div><b>{email.sender || 'Unknown sender'}</b><small>{email.date || 'Date unavailable'}</small></div>
                </div>
              </td>
              <td className="subject-cell">
                <b>{email.subject || '(No subject)'}</b>
                <small>{email.snippet || ''}</small>
              </td>
              <td><strong className="score">{email.risk_score ?? '—'}{email.risk_score != null ? '%' : ''}</strong></td>
              <td><RiskBadge level={email.threat_level} /></td>
            </tr>
          ))}
        </tbody>
      </table>
      {items.length === 0 && (
        <div className="empty-state">
          <Mail size={35} />
          <b>No emails found</b>
          <span>Connect Gmail or change your search.</span>
        </div>
      )}
    </div>
  )

  return (
    <div className="shell">
      <aside className={`sidebar ${mobileMenu ? 'mobile-open' : ''}`}>
        <div className="brand">
          <div className="brand-mark"><ShieldCheck size={27} /></div>
          <div><b>MailSentinel</b><small>AI EMAIL SECURITY</small></div>
          <button className="mobile-close" onClick={() => setMobileMenu(false)}><X /></button>
        </div>

        <div className="nav-caption">MAIN WORKSPACE</div>
        <nav>
          {navItems.map(item => {
            const Icon = item.icon
            return (
              <button key={item.id} className={`nav-link ${activeTab === item.id ? 'active' : ''}`} onClick={() => goTo(item.id)}>
                <Icon size={21} />
                <span>{item.label}</span>
                {item.id === 'threats' && alerts.length > 0 && <span className="nav-count">{alerts.length}</span>}
              </button>
            )
          })}
        </nav>

        <div className="sidebar-bottom">
          <div className="secure-box">
            <LockKeyhole size={21} />
            <div><b>Privacy protected</b><small>Gmail read-only access</small></div>
          </div>
          <div className="profile">
            <div className="avatar">M</div>
            <div><b>My Workspace</b><small>Local development</small></div>
          </div>
        </div>
      </aside>

      <main className="main">
        <header className="topbar">
          <div className="top-left">
            <button className="mobile-menu" onClick={() => setMobileMenu(true)}><Menu /></button>
            <div><span className="eyebrow">SECURITY OPERATIONS CENTER</span><h1>{pageTitle}</h1></div>
          </div>
          <div className="top-actions">
            <div className="system-status"><i className={apiStatus === 'Connected' ? 'online' : 'offline'} /> API {apiStatus}</div>
            <button className="icon-btn notification-btn" onClick={() => setNotificationsOpen(!notificationsOpen)} title="Notifications">
              <Bell size={21} />
              {alerts.length > 0 && <span className="notification-dot">{alerts.length}</span>}
            </button>
            <div className="avatar top-avatar">M</div>
            {notificationsOpen && (
              <div className="notification-panel">
                <div className="notification-head"><b>Security alerts</b><span>{alerts.length} alerts</span></div>
                {alerts.length ? alerts.slice(0, 6).map(e => (
                  <button className="notification-item" key={e.id} onClick={() => goTo('threats')}>
                    <AlertTriangle size={19} />
                    <span><b>{e.threat_level} email detected</b><small>{e.subject || e.sender}</small></span>
                  </button>
                )) : <div className="notification-empty">No threat alerts in the latest scan.</div>}
              </div>
            )}
          </div>
        </header>

        {activeTab === 'overview' && (
          <>
            <section className="hero">
              <div className="hero-content">
                <span className="hero-tag"><Activity size={16} /> AI-POWERED EMAIL DEFENSE</span>
                <h2>Stay one step ahead<br />of email threats.</h2>
                <p>Monitor your inbox. Detect suspicious messages. Protect your digital workspace.</p>
                <div className="hero-actions">
                  <button className="primary-btn" onClick={gmailConnected ? loadDashboard : connectGmail}>
                    {gmailConnected ? <RefreshCw size={19} /> : <ShieldCheck size={19} />}
                    {gmailConnected ? 'Scan latest emails' : 'Connect Gmail'}
                  </button>
                  <button className="outline-btn" onClick={() => goTo('threats')}>View threat center <ArrowUpRight size={18} /></button>
                </div>
              </div>
              <div className="hero-visual"><div className="hero-glow"></div><div className="hero-shield"><ShieldCheck size={76} /></div><span className="orbit orbit-a"></span><span className="orbit orbit-b"></span><span className="orbit orbit-c"></span></div>
            </section>

            <div className="section-heading">
              <div><h3>Security overview</h3><p>Latest results from your Gmail inbox</p></div>
              <button className="secondary-btn" onClick={loadDashboard} disabled={loading}><RefreshCw size={18} className={loading ? 'spin' : ''} /> {loading ? 'Scanning...' : 'Refresh scan'}</button>
            </div>

            <section className="stats">
              <Stat label="Emails scanned" value={counts.total} note="Latest inbox scan" icon={Mail} tone="blue" />
              <Stat label="Safe emails" value={counts.safe} note="Low detected risk" icon={CheckCircle2} tone="green" />
              <Stat label="Suspicious emails" value={counts.suspicious} note="Needs review" icon={AlertTriangle} tone="amber" />
              <Stat label="Phishing threats" value={counts.phishing} note="High detected risk" icon={ShieldAlert} tone="red" />
            </section>

            {error && <div className="error-banner"><AlertTriangle size={19} /> {error} <button onClick={loadDashboard}>Retry</button></div>}

            <section className="content-grid">
              <div className="card connection-card">
                <div className="card-head"><div><h3>Gmail connection</h3><p>Google account authorization status</p></div><span className={`status-pill ${gmailConnected ? 'connected' : ''}`}><i />{gmailConnected ? 'Connected' : 'Not connected'}</span></div>
                <div className="gmail-placeholder"><div className="gmail-icon"><Mail size={29} /></div><div><b>{gmailConnected ? 'Gmail account connected' : 'Connect your Gmail account'}</b><p>{gmailEmail || (gmailConnected ? 'Authorization successful' : 'Authorize read-only access to analyze emails')}</p></div></div>
                <button className="google-btn" onClick={gmailConnected ? loadDashboard : connectGmail} disabled={loading}><LockKeyhole size={18} />{gmailConnected ? 'Refresh Gmail data' : 'Connect with Google'}</button>
                <small className="muted">Your Gmail password is never shared with this app.</small>
              </div>
              <div className="card monitor-card">
                <div className="card-head"><div><h3>System monitoring</h3><p>Application service status</p></div><span className="live-pill"><i /> LIVE API</span></div>
                <div className="monitor-center"><div className="monitor-ring"><ShieldCheck size={38} /></div><b>{gmailConnected ? 'Gmail authorized' : 'Awaiting Gmail connection'}</b><span>{gmailConnected ? 'Email analysis is available on demand.' : 'Connect Gmail to begin email analysis.'}</span></div>
                <div className="monitor-foot"><span><Wifi size={16} /> Backend</span><b className={apiStatus === 'Connected' ? 'good' : 'warn'}>{apiStatus}</b></div>
              </div>
            </section>

            <section className="card activity-card">
              <div className="card-head"><div><h3>Recent email activity</h3><p>Latest messages analyzed by the AI model</p></div><button className="text-btn" onClick={() => goTo('activity')}>View all <ArrowUpRight size={17} /></button></div>
              <EmailTable items={emails.slice(0, 5)} />
            </section>
          </>
        )}

        {activeTab === 'activity' && (
          <section className="card page-card">
            <div className="page-intro"><div><h2>Email activity</h2><p>Messages fetched from your connected Gmail inbox</p></div><button className="secondary-btn" onClick={loadDashboard} disabled={loading}><RefreshCw size={18} className={loading ? 'spin' : ''} /> Refresh emails</button></div>
            <div className="search-bar"><Search size={20} /><input value={search} onChange={e => setSearch(e.target.value)} placeholder="Search sender, subject or threat status..." /></div>
            <div className="table-summary">Showing {filteredEmails.length} of {emails.length} analyzed emails</div>
            <EmailTable items={filteredEmails} />
          </section>
        )}

        {activeTab === 'threats' && (
          <section className="card page-card">
            <div className="page-intro"><div><h2>Threat center</h2><p>Review suspicious and high-risk messages detected in your inbox</p></div><button className="secondary-btn" onClick={loadDashboard} disabled={loading}><RefreshCw size={18} /> Rescan inbox</button></div>
            <div className="threat-banner"><ShieldAlert size={27} /><div><b>{alerts.length} messages need attention</b><span>AI risk classification is an indicator, not proof of phishing.</span></div></div>
            <EmailTable items={alerts} />
          </section>
        )}

        {activeTab === 'analytics' && (
          <section className="page-card">
            <div className="page-intro"><div><h2>Security analytics</h2><p>Risk distribution across the latest Gmail scan</p></div><button className="secondary-btn" onClick={loadDashboard} disabled={loading}><RefreshCw size={18} /> Refresh</button></div>
            <div className="stats analytics-stats">
              <Stat label="Total analyzed" value={counts.total} note="Latest scan" icon={Mail} tone="blue" />
              <Stat label="Safe" value={counts.safe} note="Low risk" icon={CheckCircle2} tone="green" />
              <Stat label="Suspicious" value={counts.suspicious} note="Review advised" icon={AlertTriangle} tone="amber" />
              <Stat label="Phishing" value={counts.phishing} note="High risk" icon={ShieldAlert} tone="red" />
            </div>
            <div className="card chart-card"><h3>Threat distribution</h3><p>Share of emails by AI classification</p>
              {[
                { name: 'Safe', value: counts.safe, color: 'bar-green' },
                { name: 'Suspicious', value: counts.suspicious, color: 'bar-amber' },
                { name: 'Phishing', value: counts.phishing, color: 'bar-red' },
                { name: 'Unknown', value: counts.unknown, color: 'bar-blue' }
              ].map(item => (
                <div className="bar-row" key={item.name}><div><span>{item.name}</span><b>{item.value}</b></div><div className="bar-track"><span className={item.color} style={{ width: `${counts.total ? item.value / counts.total * 100 : 0}%` }} /></div></div>
              ))}
            </div>
          </section>
        )}

        {activeTab === 'settings' && (
          <section className="card page-card settings-card">
            <div className="page-intro"><div><h2>Settings</h2><p>Application connection and security information</p></div></div>

            {error && <div className="error-banner"><AlertTriangle size={19} /> {error}</div>}

            <div className="setting-row">
              <div className="setting-icon"><Mail /></div>
              <div>
                <b>Google Gmail connection</b>
                <span>
                  {gmailConnected ? (gmailEmail || 'Connected') : 'Not connected'}
                  {' · Read-only access'}
                </span>
              </div>
              {gmailConnected ? (
                <button className="secondary-btn" onClick={disconnectGmail} disabled={loading}>
                  Disconnect Gmail
                </button>
              ) : (
                <button className="secondary-btn" onClick={connectGmail}>
                  Connect Gmail
                </button>
              )}
            </div>

            <div className="setting-row"><div className="setting-icon"><Activity /></div><div><b>Backend API</b><span>http://127.0.0.1:5000 · {apiStatus}</span></div><button className="secondary-btn" onClick={loadDashboard}>Check status</button></div>
            <div className="setting-row"><div className="setting-icon"><LockKeyhole /></div><div><b>Permission scope</b><span>Gmail read-only · This app does not send or delete emails</span></div><span className="live-pill">READ ONLY</span></div>
            <div className="setting-row"><div className="setting-icon"><Clock3 /></div><div><b>Last successful refresh</b><span>{lastUpdated}</span></div><button className="secondary-btn" onClick={loadDashboard}>Refresh now</button></div>
          </section>
        )}

        <footer><span>MailSentinel AI · Email Security Dashboard</span><span>Last refresh: {lastUpdated}</span></footer>
      </main>
    </div>
  )
}

export default App