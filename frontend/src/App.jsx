import { useEffect, useState } from 'react'
import { BrowserRouter, Navigate, NavLink, Route, Routes, useNavigate } from 'react-router-dom'
import { Chart as ChartJS, ArcElement, CategoryScale, LinearScale, PointElement, LineElement, Tooltip, Legend, Filler } from 'chart.js'
import { Doughnut } from 'react-chartjs-2'
import { Activity, ArrowRight, Bell, BrainCircuit, ChevronRight, CircleHelp, Clock3, CreditCard, Fingerprint, Globe2, History, LayoutDashboard, LockKeyhole, LogOut, Menu, MessageSquareText, Plus, Scale, Search, Shield, ShieldCheck, ShieldAlert, Sparkles, Trash2, User, X } from 'lucide-react'
import { api } from './api'
import './App.css'

ChartJS.register(ArcElement, CategoryScale, LinearScale, PointElement, LineElement, Tooltip, Legend, Filler)

function Logo({ compact=false }) {
  return <div className="brand"><span className="brand-mark"><ShieldCheck size={compact ? 18 : 21}/></span><span>Scam<span>Lens</span></span></div>
}

function useAuth() {
  const [user, setUser] = useState(() => JSON.parse(localStorage.getItem('scamlens_user') || 'null'))
  const login = (data) => { localStorage.setItem('scamlens_token', data.token); localStorage.setItem('scamlens_user', JSON.stringify(data.user)); setUser(data.user) }
  const logout = () => { localStorage.removeItem('scamlens_token'); localStorage.removeItem('scamlens_user'); setUser(null) }
  return { user, login, logout, setUser }
}

function Landing({ user }) {
  return <>
    <header className="landing-nav"><Logo/><nav><a href="#features">Features</a><a href="#how">How it works</a><a href="#awareness">Awareness</a></nav><div className="nav-actions">{user ? <NavLink to="/dashboard" className="btn btn-primary">Dashboard</NavLink> : <><NavLink to="/login" className="btn btn-ghost">Sign in</NavLink><NavLink to="/register" className="btn btn-primary">Create account</NavLink></>}</div></header>
    <main>
      <section className="hero-section">
        <div className="hero-copy"><div className="eyebrow"><Sparkles size={14}/> AI-powered scam detection</div><h1>Don’t get fooled.<br/><span>Verify in seconds.</span></h1><p>Analyze suspicious messages and links before you respond, click or send money. ScamLens gives you clear, actionable risk insights.</p><div className="hero-actions"><NavLink to={user ? '/scan/message' : '/register'} className="btn btn-primary btn-large"><Search size={18}/> Scan a message</NavLink><NavLink to={user ? '/scan/url' : '/register'} className="btn btn-outline btn-large"><Globe2 size={18}/> Check a URL</NavLink></div><div className="trust-row"><span><ShieldCheck size={16}/> Private scans</span><span><Activity size={16}/> Instant analysis</span><span><LockKeyhole size={16}/> Secure accounts</span></div></div>
        <div className="hero-visual"><div className="scan-window"><div className="window-bar"><div className="window-dots"><i/><i/><i/></div><span>Live analysis</span><Activity size={16}/></div><div className="message-preview"><div className="avatar">B</div><div><span>Bank Security Alert</span><p>URGENT: Your account will be locked. Verify now at http://secure-bank-check.xyz</p></div></div><div className="risk-panel"><div className="risk-ring danger"><strong>91</strong><small>RISK</small></div><div><span className="status-badge danger">Dangerous</span><h3>Likely phishing attempt</h3><p>Urgency · fake verification · suspicious link</p></div></div><div className="warning-row"><ShieldAlert size={17}/><span>Do not click or share any OTP</span></div></div></div>
      </section>
      <section className="feature-strip" id="features"><div><span className="feature-icon blue"><MessageSquareText/></span><h3>Message scanner</h3><p>Detect urgent language, OTP requests, impersonation and payment pressure.</p></div><div><span className="feature-icon cyan"><Globe2/></span><h3>URL scanner</h3><p>Check suspicious domains, structure and optional threat intelligence.</p></div><div><span className="feature-icon purple"><Fingerprint/></span><h3>Clear explanations</h3><p>Understand why content is risky with practical next steps.</p></div></section>
      <section className="how-section" id="how"><div className="section-heading"><div className="eyebrow">Simple protection</div><h2>Three steps to safer decisions</h2></div><div className="steps"><article><b>01</b><span><Plus/></span><h3>Submit</h3><p>Paste a message or URL into the secure scanner.</p></article><article><b>02</b><span><Sparkles/></span><h3>Analyze</h3><p>ScamLens combines heuristics and optional AI insight.</p></article><article><b>03</b><span><ShieldCheck/></span><h3>Act safely</h3><p>Review the score, warning signs and recommendations.</p></article></div></section>
      <section className="awareness" id="awareness"><div><div className="eyebrow">Security awareness</div><h2>Pause before you act.</h2><p>Scammers create urgency to stop you from thinking. Independent verification is the strongest defense.</p><div className="awareness-tips"><div><Clock3/><span><b>Never rush</b><small>Urgency is a classic warning sign.</small></span></div><div><CreditCard/><span><b>Protect secrets</b><small>No legitimate agent needs your OTP or PIN.</small></span></div></div></div><div className="awareness-card"><div className="mini-icon"><Shield/></div><h3>Simple rule for risky requests</h3><div className="rule"><span>1</span><p>Stop and do not respond</p></div><div className="rule"><span>2</span><p>Verify using an official source</p></div><div className="rule"><span>3</span><p>Report and block suspicious contact</p></div></div></section>
    </main>
    <footer><Logo/><p>AI-assisted scam awareness for safer online decisions.</p><div><a href="#features">Features</a><a href="#how">How it works</a><NavLink to="/login">Sign in</NavLink></div></footer>
  </>
}

function AuthPage({ mode, auth }) {
  const navigate = useNavigate(); const [form,setForm]=useState({name:'',email:'',password:''}); const [error,setError]=useState(''); const [loading,setLoading]=useState(false)
  const submit=async(e)=>{e.preventDefault(); setLoading(true); setError(''); try { const data=await api(`/auth/${mode==='register'?'register':'login'}`,{method:'POST',body:JSON.stringify(form)}); auth.login(data); navigate('/dashboard') } catch(err) { setError(err.message) } finally {setLoading(false)}}
  return <main className="auth-page"><div className="auth-brand"><NavLink to="/"><Logo/></NavLink><p>See the signs.<br/>Stop the scam.</p></div><div className="auth-card"><div className="eyebrow"><LockKeyhole size={14}/> Secure account</div><h1>{mode==='register'?'Create your account':'Welcome back'}</h1><p>{mode==='register'?'Start protecting yourself from suspicious messages and links.':'Sign in to access your scan history and dashboard.'}</p>{error&&<div className="form-error">{error}</div>}<form onSubmit={submit}>{mode==='register'&&<label>Full name<input value={form.name} onChange={e=>setForm({...form,name:e.target.value})} placeholder="Alex Morgan" required/></label>}<label>Email address<input type="email" value={form.email} onChange={e=>setForm({...form,email:e.target.value})} placeholder="you@example.com" required/></label><label>Password<input type="password" value={form.password} onChange={e=>setForm({...form,password:e.target.value})} placeholder="Minimum 8 characters" required/></label><button className="btn btn-primary btn-full" disabled={loading}>{loading?'Please wait…':mode==='register'?'Create account':'Sign in'}<ArrowRight size={18}/></button></form><p className="auth-switch">{mode==='register'?<>Already have an account? <NavLink to="/login">Sign in</NavLink></>:<>New to ScamLens? <NavLink to="/register">Create account</NavLink></>}</p></div></main>
}

function Protected({ user, children }) { return user ? children : <Navigate to="/login" replace/> }

function Sidebar({ auth, mobileOpen, setMobileOpen }) {
  const navigate=useNavigate(); const logout=()=>{auth.logout(); navigate('/')};
  return <><aside className={`sidebar ${mobileOpen?'open':''}`}><Logo/><nav><NavLink to="/dashboard" onClick={()=>setMobileOpen(false)}><LayoutDashboard/>Overview</NavLink><NavLink to="/scan/message" onClick={()=>setMobileOpen(false)}><MessageSquareText/>Message scan</NavLink><NavLink to="/scan/url" onClick={()=>setMobileOpen(false)}><Globe2/>URL scan</NavLink><NavLink to="/history" onClick={()=>setMobileOpen(false)}><History/>Scan history</NavLink></nav><div className="sidebar-bottom"><NavLink to="/profile" onClick={()=>setMobileOpen(false)}><User/>Profile</NavLink><button onClick={logout}><LogOut/>Log out</button></div></aside>{mobileOpen&&<div className="sidebar-backdrop" onClick={()=>setMobileOpen(false)}/>}</>
}

function AppShell({ auth, page }) {
  const [mobileOpen,setMobileOpen]=useState(false)
  return <div className="app-shell"><Sidebar auth={auth} mobileOpen={mobileOpen} setMobileOpen={setMobileOpen}/><section className="app-main"><header className="app-header"><button className="mobile-menu" onClick={()=>setMobileOpen(true)}><Menu/></button><div className="header-search"><Search/><span>Search or scan anything</span></div><div className="header-actions"><button className="icon-button"><Bell/></button><NavLink to="/profile" className="user-chip"><span>{auth.user?.name?.charAt(0)||'U'}</span><div><b>{auth.user?.name}</b><small>Personal account</small></div></NavLink></div></header><main className="app-content">{page}</main></section></div>
}

function Dashboard() {
  const [data,setData]=useState(null); const [error,setError]=useState('')
  useEffect(()=>{api('/dashboard').then(setData).catch(e=>setError(e.message))},[])
  const doughnut={labels:['Safe','Suspicious','Dangerous','Insufficient evidence'],datasets:[{data:[data?.distribution?.Safe||0,data?.distribution?.Suspicious||0,data?.distribution?.Dangerous||0,data?.distribution?.['Insufficient evidence']||0],backgroundColor:['#22c55e','#f59e0b','#ef4444','#60a5fa'],borderWidth:0,cutout:'72%'}]}
  return <><div className="page-heading"><div><div className="eyebrow">Security overview</div><h1>Good morning</h1><p>Your latest threat protection activity.</p></div><div className="heading-actions"><NavLink to="/scan/message" className="btn btn-primary"><Plus/> New scan</NavLink></div></div>{error&&<div className="form-error">{error}</div>}<div className="stat-grid"><Stat label="Total scans" value={data?.stats?.total||0} icon={<Activity/>} tone="blue"/><Stat label="Safe" value={data?.stats?.safe||0} icon={<ShieldCheck/>} tone="green"/><Stat label="Suspicious" value={data?.stats?.suspicious||0} icon={<ShieldAlert/>} tone="amber"/><Stat label="Dangerous" value={data?.stats?.dangerous||0} icon={<ShieldAlert/>} tone="red"/><Stat label="Insufficient evidence" value={data?.stats?.insufficient||0} icon={<CircleHelp/>} tone="blue"/></div><div className="dashboard-grid"><section className="panel risk-chart"><div className="panel-heading"><div><h2>Risk distribution</h2><p>All stored scan results</p></div></div><div className="doughnut-wrap">{data&&<Doughnut data={doughnut} options={{plugins:{legend:{position:'bottom',labels:{color:'#94a3b8',usePointStyle:true,padding:18}}}}}/>}<div className="doughnut-center"><b>{data?.stats?.total||0}</b><small>Scans</small></div></div></section><section className="panel recent-panel"><div className="panel-heading"><div><h2>Recent activity</h2><p>Latest scan records</p></div><NavLink to="/history">View all <ChevronRight/></NavLink></div><div className="recent-list">{data?.recent?.length?data.recent.map(scan=><ScanRow key={scan.id} scan={scan}/>):<div className="empty-mini">No scans yet. Start with a message or URL scan.</div>}</div></section></div></>
}

function Stat({label,value,icon,tone}) { return <div className="stat-card"><div className={`stat-icon ${tone}`}>{icon}</div><div><span>{label}</span><strong>{value}</strong></div></div> }

function statusClass(status) { return status?.toLowerCase() === 'insufficient evidence' ? 'insufficient' : status?.toLowerCase() || 'safe' }

function ScanRow({ scan }) { const navigate=useNavigate(); return <button className="scan-row" onClick={()=>navigate('/history',{state:{selected:scan.id}})}><div className={`scan-row-icon ${scan.scan_type}`}>{scan.scan_type==='url'?<Globe2/>:<MessageSquareText/>}</div><div className="scan-row-main"><b>{scan.category||'Scan analysis'}</b><span>{scan.scan_type==='url'?'URL':'Message'} · {new Date(scan.created_at).toLocaleDateString()}</span></div><span className={`status-badge ${statusClass(scan.classification)}`}>{scan.classification}</span><b className="score-text">{scan.risk_score}</b></button> }

function Scanner({ type }) {
  const [value,setValue]=useState(''); const [loading,setLoading]=useState(false); const [result,setResult]=useState(null); const [error,setError]=useState('')
  const submit=async(e)=>{e.preventDefault(); setLoading(true);setError('');setResult(null);try{const data=await api(`/scan/${type}`,{method:'POST',body:JSON.stringify(type==='url'?{url:value}:{content:value})});setResult(data)}catch(err){setError(err.message)}finally{setLoading(false)}}
  return <><div className="page-heading"><div><div className="eyebrow">Threat analysis</div><h1>{type==='url'?'URL Scanner':'Message Scanner'}</h1><p>{type==='url'?'Inspect links without directly visiting the submitted destination.':'Check SMS, WhatsApp, email or suspicious text.'}</p></div></div><div className="scanner-layout"><form className="panel scanner-form" onSubmit={submit}><div className="scanner-form-heading"><span className="feature-icon blue">{type==='url'?<Globe2/>:<MessageSquareText/>}</span><div><h2>{type==='url'?'Analyze a website link':'Paste suspicious content'}</h2><p>{type==='url'?'Domain and reputation checks':'Independent Gemini + rule-based analysis'}</p></div></div>{type==='url'?<input className="url-input" value={value} onChange={e=>setValue(e.target.value)} placeholder="https://example.com" required/>:<textarea value={value} onChange={e=>setValue(e.target.value)} placeholder="Paste the suspicious message here…" required/>}{error&&<div className="form-error">{error}</div>}<button className="btn btn-primary btn-full" disabled={loading} aria-live="polite">{loading?<><Activity className="analysis-spinner"/> {type==='message'?'Running both engines…':'Checking URL…'}</>:<><Search/> Analyze {type==='url'?'URL':'message'}</>}</button><div className="privacy-note"><LockKeyhole/><span>Analysis is processed securely and stored in your private account.</span></div></form>{result?<ResultCard result={result}/>:<div className="panel scan-placeholder"><div className="placeholder-radar"><ShieldCheck/></div><h2>Ready to analyze</h2><p>{type==='url'?'Submit a link to check its structure and threat reputation.':'Rule-based detection and Gemini will analyze the same message independently.'}</p></div>}</div></>
}

function EngineBreakdown({result}) {
  const rule = result.rule_analysis
  const gemini = result.gemini_analysis
  const ai = gemini?.result
  const comparison = result.hybrid_analysis
  if (!rule && !gemini) return null
  const reason = {
    not_configured: 'Gemini is not configured. Add GEMINI_API_KEY to backend/.env.',
    rate_limited: 'Gemini rate limit reached. This scan used the available rule result.',
    timeout: 'Gemini timed out. This scan used the available rule result.',
    invalid_response: 'Gemini returned an invalid response. No AI result was used.',
    provider_error: 'Gemini could not complete this request. No AI result was used.',
  }[gemini?.reason] || 'Gemini did not return a usable analysis.'
  return <div className="engine-breakdown">
    <div className="engine-heading"><div><h3><Scale size={16}/> Engine comparison</h3><p>Independent analysis before score fusion</p></div><span className={`engine-state ${ai ? 'available' : 'unavailable'}`}>{ai ? 'Gemini connected' : 'Rules-only fallback'}</span></div>
    <div className="engine-grid">
      <article className="engine-card rule-engine">
        <div className="engine-card-title"><ShieldCheck size={17}/><b>Rule-based findings</b><strong>{rule ? `${rule.risk_score}/100` : 'Unavailable'}</strong></div>
        {rule ? <>
          <div className="engine-meter"><i style={{width:`${rule.risk_score}%`}}/></div>
          <span className="engine-level">{rule.risk_level} · {rule.findings?.length || 0} findings</span>
          <div className="engine-findings">{rule.findings?.length ? rule.findings.map((item,index)=><div key={`${item.indicator}-${index}`}><b>{item.indicator}</b><small>{item.evidence}</small></div>) : <small>No rule findings.</small>}</div>
          {rule.matched_phrases?.length>0&&<div className="engine-phrases">Matched: {rule.matched_phrases.join(' · ')}</div>}
        </> : <p>The rule engine did not complete for this scan.</p>}
      </article>
      <article className="engine-card gemini-engine">
        <div className="engine-card-title"><BrainCircuit size={17}/><b>Gemini findings</b><strong>{ai ? `${ai.risk_score}/100` : 'Unavailable'}</strong></div>
        {ai ? <>
          <div className="engine-meter ai-meter"><i style={{width:`${ai.risk_score}%`}}/></div>
          <span className="engine-level">{ai.risk_level} · {Math.round(ai.confidence * 100)}% confidence</span>
          <b className="engine-category">{ai.scam_category}</b>
          <p>{ai.explanation}</p>
          {ai.inferred_warnings?.length>0&&<div className="engine-findings">{ai.inferred_warnings.map((item,index)=><div key={`${item.warning}-${index}`}><b>{item.warning}</b><small>Based on: {item.supporting_quotes.join(' · ')}</small></div>)}</div>}
        </> : <p className="engine-unavailable-message">{reason}</p>}
      </article>
    </div>
    {comparison&&<div className="hybrid-rationale"><b>Hybrid assessment · {comparison.agreement}</b><p>{comparison.rationale}</p></div>}
  </div>
}

function ResultCard({result}) {
  const tone=result.risk_level?.toLowerCase() || result.classification?.toLowerCase() || 'safe'; const [feedback,setFeedback]=useState(null)
  const toneClass=statusClass(tone)
  const giveFeedback=async(value)=>{try{await api('/feedback',{method:'POST',body:JSON.stringify({scan_id:result.id,is_accurate:value})});setFeedback(value?'Thanks for confirming':'Feedback submitted')}catch{setFeedback('Feedback could not be submitted')}}
  const isHybrid = String(result.analysis_mode||'').startsWith('Hybrid:')
  return <section className={`panel result-card ${toneClass}`}>
    <div className="result-top"><div className={`risk-ring ${toneClass}`}><strong>{result.risk_score}</strong><small>RISK</small></div><div><span className={`status-badge ${toneClass}`}>{result.risk_level || result.classification}</span><h2>{result.scam_category || result.category}</h2><small className="analysis-mode">{isHybrid?'Hybrid analysis':result.analysis_mode?.startsWith('Rules only:')?'Rule-based fallback':'Analysis status'} · {result.analysis_mode}</small></div></div>
    {result.summary&&<div className="result-section"><h3><ShieldAlert/> Final assessment</h3><p><b>{result.summary}</b></p></div>}
    <div className="result-section"><h3><ShieldAlert/> Explanation</h3><p>{result.explanation}</p></div>
    {result.uncertainty&&<div className="evidence-caution"><CircleHelp size={15}/><span>{result.uncertainty}</span></div>}
    <div className="result-section"><h3><Fingerprint/> Evidence found in the message</h3>{result.evidence_found?.length?<div className="evidence-list">{result.evidence_found.map((item,index)=><div key={`${item.quote}-${index}`}><q>{item.quote}</q><small>Observed by {(item.found_by||[]).join(' and ')}</small></div>)}</div>:<p>No directly quoted evidence was reported by either engine.</p>}{result.information_gaps?.map((gap,index)=><div className="information-gap" key={`${gap}-${index}`}>{gap}</div>)}</div>
    {result.benign_signals?.length>0&&<div className="result-section"><h3><ShieldCheck/> Benign context observed</h3><div className="indicator-list benign-list">{result.benign_signals.map((signal,index)=><span key={`${signal}-${index}`}>{signal}</span>)}</div></div>}
    {result.ai_inferred_warnings?.length>0&&<div className="result-section"><h3><BrainCircuit/> AI-inferred warning signs</h3><div className="engine-findings">{result.ai_inferred_warnings.map((item,index)=><div key={`${item.warning}-${index}`}><b>{item.warning}</b><small>Supported by: {(item.supporting_quotes||[]).join(' · ')}</small></div>)}</div></div>}
    <div className="result-section"><h3><Fingerprint/> Combined risk signals</h3><div className="indicator-list">{(result.warning_signs || result.indicators || []).map((item,i)=><span key={i}><X size={13}/>{item}</span>)}</div></div>
    {result.suspicious_phrases?.length>0&&<div className="result-section"><h3><MessageSquareText/> Suspicious phrases</h3><div className="indicator-list">{result.suspicious_phrases.map((item,i)=><span key={i}>{item}</span>)}</div></div>}
    <div className="result-section"><h3><ShieldCheck/> Recommended actions</h3><ul>{(result.recommended_actions || result.recommendations || []).map((item,i)=><li key={i}>{item}</li>)}</ul></div>
    <EngineBreakdown result={result}/>
    {result.details?.threat_intelligence&&<div className="threat-note"><b>Threat intelligence:</b> {result.details.threat_intelligence.status}</div>}
    <div className="feedback-row"><span>Was this analysis useful?</span>{feedback?<b>{feedback}</b>:<><button onClick={()=>giveFeedback(true)}>Yes</button><button onClick={()=>giveFeedback(false)}>No</button></>}</div>
  </section>
}

function HistoryPage() {
  const [scans,setScans]=useState([]); const [filter,setFilter]=useState('all'); const [selected,setSelected]=useState(null); const [error,setError]=useState('')
  const load=async(type='all')=>{try{const data=await api(`/history?type=${type}`);setScans(data.scans)}catch(err){setError(err.message)}}
  useEffect(()=>{let active=true;const fetchHistory=async()=>{try{const data=await api(`/history?type=${filter}`);if(active)setScans(data.scans)}catch(err){if(active)setError(err.message)}};fetchHistory();return()=>{active=false}},[filter])
  const remove=async(id)=>{await api(`/scans/${id}`,{method:'DELETE'});load(filter)}
  const clear=async()=>{if(confirm('Delete all scan history?')){await api('/history',{method:'DELETE'});load(filter)}}
  return <><div className="page-heading"><div><div className="eyebrow">Records</div><h1>Scan history</h1><p>Review and manage your previous analyses.</p></div><button className="btn btn-danger-ghost" onClick={clear}><Trash2/> Clear history</button></div>{error&&<div className="form-error">{error}</div>}<div className="history-toolbar"><div className="filter-tabs">{['all','message','url'].map(item=><button className={filter===item?'active':''} onClick={()=>setFilter(item)} key={item}>{item==='all'?'All scans':item==='message'?'Messages':'URLs'}<span>{filter===item&&scans.length}</span></button>)}</div></div><div className="history-layout"><section className="panel history-table"><div className="table-head"><span>Analysis</span><span>Risk</span><span>Status</span><span>Date</span><span/></div>{scans.length?scans.map(scan=><button className={`table-row ${selected?.id===scan.id?'selected':''}`} key={scan.id} onClick={()=>setSelected(scan)}><span><div className={`scan-row-icon ${scan.scan_type}`}>{scan.scan_type==='url'?<Globe2/>:<MessageSquareText/>}</div><div><b>{scan.category||'Scan analysis'}</b><small>{scan.scan_type==='url'?scan.submitted_content.slice(0,28):scan.submitted_content.slice(0,38)}</small></div></span><span><b>{scan.risk_score}</b>/100</span><span><span className={`status-badge ${statusClass(scan.classification)}`}>{scan.classification}</span></span><span>{new Date(scan.created_at).toLocaleDateString()}</span><span><button className="row-delete" onClick={(e)=>{e.stopPropagation();remove(scan.id)}}><Trash2/></button></span></button>):<div className="empty-state"><History/><h3>No scan records found</h3><p>Your saved analyses will appear here.</p></div>}</section>{selected&&<aside className="panel detail-panel"><button className="detail-close" onClick={()=>setSelected(null)}><X/></button><span className={`status-badge ${statusClass(selected.classification)}`}>{selected.classification}</span><h2>{selected.category}</h2><div className="detail-score"><b>{selected.risk_score}</b><span>Risk score</span></div><p>{selected.explanation}</p><div className="detail-meta"><span>Type</span><b>{selected.scan_type}</b><span>Analyzed</span><b>{new Date(selected.created_at).toLocaleString()}</b></div></aside>}</div></>
}

function Profile({ auth }) {
  const [name,setName]=useState(auth.user?.name||''); const [saved,setSaved]=useState('')
  const save=async(e)=>{e.preventDefault();try{const data=await api('/auth/me',{method:'PATCH',body:JSON.stringify({name})});auth.setUser(data.user);localStorage.setItem('scamlens_user',JSON.stringify(data.user));setSaved('Profile updated')}catch(err){setSaved(err.message)}}
  return <><div className="page-heading"><div><div className="eyebrow">Account</div><h1>Profile & settings</h1><p>Manage your personal account information.</p></div></div><div className="profile-layout"><section className="panel profile-card"><div className="profile-avatar">{auth.user?.name?.charAt(0)||'U'}</div><h2>{auth.user?.name}</h2><p>{auth.user?.email}</p><span className="status-badge safe">Active account</span></section><section className="panel settings-card"><div className="panel-heading"><div><h2>Profile information</h2><p>Update the details used across your account.</p></div></div><form onSubmit={save}><label>Full name<input value={name} onChange={e=>setName(e.target.value)}/></label><label>Email address<input value={auth.user?.email||''} disabled/></label><button className="btn btn-primary">Save changes</button>{saved&&<span className="saved-note">{saved}</span>}</form></section></div></>
}

function App() {
  const auth=useAuth()
  return <BrowserRouter><Routes><Route path="/" element={<Landing user={auth.user}/>}/><Route path="/login" element={auth.user?<Navigate to="/dashboard"/>:<AuthPage mode="login" auth={auth}/>}/><Route path="/register" element={auth.user?<Navigate to="/dashboard"/>:<AuthPage mode="register" auth={auth}/>}/><Route path="/dashboard" element={<Protected user={auth.user}><AppShell auth={auth} page={<Dashboard/>}/></Protected>}/><Route path="/scan/message" element={<Protected user={auth.user}><AppShell auth={auth} page={<Scanner type="message"/>}/></Protected>}/><Route path="/scan/url" element={<Protected user={auth.user}><AppShell auth={auth} page={<Scanner type="url"/>}/></Protected>}/><Route path="/history" element={<Protected user={auth.user}><AppShell auth={auth} page={<HistoryPage/>}/></Protected>}/><Route path="/profile" element={<Protected user={auth.user}><AppShell auth={auth} page={<Profile auth={auth}/>}/></Protected>}/></Routes></BrowserRouter>
}
export default App
