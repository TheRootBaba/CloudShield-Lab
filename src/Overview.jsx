import React,{useState} from 'react';
import {ResponsiveContainer,AreaChart,Area,CartesianGrid,XAxis,YAxis,Tooltip,PieChart,Pie,Cell,BarChart,Bar} from 'recharts';
import {Activity,ScanLine,AlertTriangle,ShieldAlert,Cloud,Server,LockKeyhole,ArrowRight,ArrowUpRight,Database,Play,Upload,CheckCircle2,AlertCircle,ChartNoAxesCombined,Layers3,BookOpen} from 'lucide-react';
import {MetricCard,Panel,Button,Badge,StatusIndicator,SegmentedTabs} from './components/ui.jsx';
import {SecurityTopology} from './components/visuals.jsx';

const COLORS={CRITICAL:'#c34c5b',HIGH:'#bd812b',MEDIUM:'#9b8538',LOW:'#26866c',INFO:'#477bd0'};
function ChartTip({active,payload,label}){if(!active||!payload?.length)return null;return <div className="chart-tip"><small>{label}</small>{payload.map((item,i)=><div key={i}><i style={{background:item.color}}/>{item.name}: <b>{item.value}</b></div>)}</div>}
function Empty({icon:Icon=Database,title='No data yet',desc='Import telemetry or run an offline simulation to populate this view.'}){return <div className="empty-state"><div className="empty-icon"><Icon size={20}/></div><b>{title}</b><p>{desc}</p></div>}
function Provider({provider,onManage}){const configured=Boolean(provider?.configured),connected=provider?.status==='connected';return <article className="readiness-provider"><span className={'readiness-indicator '+(connected?'is-connected':configured?'is-pending':'')}/><div className="readiness-provider-copy"><b>{provider?.id==='aws'?'Amazon Web Services':'Microsoft Azure'}</b><small>{connected?'Connected':configured?(provider.status||'Configured'):'Not configured'} · {provider?.enabled?'collection enabled':'collection paused'}</small></div><button className="readiness-link" onClick={onManage}>Manage <ArrowUpRight size={13}/></button></article>}
export default function Overview({dashboard={},activity=[],severityData=[],topRules=[],incidents=[],sources={},onIncident,range,setRange,go,events=0,IncidentTable,PALETTE=COLORS,onRunSimulation,onImport,scenario,setScenario,busy,providers=[],readiness={}}){
 const aws=providers.find(p=>p.id==='aws')||{id:'aws'},azure=providers.find(p=>p.id==='azure')||{id:'azure'};
 const workerHealthy=readiness?.ok===true||['running','healthy','not_required'].includes(readiness?.worker);
 const workerLabel=readiness?.worker==='not_required'?'Local mode · no worker required':workerHealthy?'Collector healthy':readiness?.worker||'Status unavailable';
 return <div className="overview">
  <section className="overview-intro">
   <div className="overview-intro-copy"><div className="overview-kicker"><span className="overview-kicker-dot"/>SECURITY OPERATIONS / LIVE WORKSPACE</div><h2>Security posture, in context.</h2><p>Connect telemetry, understand risk and move from signals to evidence-backed investigations.</p><div className="overview-intro-actions"><Button variant="outline" onClick={onImport}><Upload size={15}/>Import events</Button><Button onClick={onRunSimulation} disabled={busy}><Play size={14} fill="currentColor"/>{busy?'Running…':'Run simulation'}</Button></div><div className="overview-trust-line"><span><i/>Evidence-linked activity</span><span><i/>Read-only cloud posture</span><span><i/>Local-first analysis</span></div></div>
   <SecurityTopology className="overview-topology"/>
  </section>
  <div className="metric-grid">
   <MetricCard label="Events analyzed" value={dashboard.events_total} sub="Normalized audit records" icon={Activity} tone="blue"/>
   <MetricCard label="Detection findings" value={dashboard.findings_total} sub="Rule-matched signals" icon={ScanLine} tone="green"/>
   <MetricCard label="Correlated incidents" value={dashboard.incidents_total} sub="Investigation candidates" icon={AlertTriangle} tone="amber"/>
   <MetricCard label="Critical incidents" value={dashboard.critical_incidents} sub="Require analyst review" icon={ShieldAlert} tone="rose"/>
  </div>
  <section className="readiness-panel">
   <div className="readiness-heading"><div><div className="ui-eyebrow">COLLECTION & CONNECTIVITY</div><h2>Environment readiness</h2></div><StatusIndicator tone={workerHealthy?'success':'warning'}>{workerLabel}</StatusIndicator></div>
   <div className="readiness-grid">
    <Provider provider={aws} onManage={()=>go('data-sources')}/>
    <Provider provider={azure} onManage={()=>go('data-sources')}/>
    <article className="readiness-provider"><span className={'readiness-indicator '+(workerHealthy?'is-connected':'is-pending')}/><div className="readiness-provider-copy"><b>Scheduled collector</b><small>{readiness?.worker_heartbeat_at?new Date(readiness.worker_heartbeat_at).toLocaleString():'No heartbeat reported'}</small></div><span className="readiness-static"><Server size={14}/>Worker</span></article>
    <article className="readiness-provider"><span className="readiness-indicator is-locked"/><div className="readiness-provider-copy"><b>Cloud response actions</b><small>Disabled pending approval and adapter review</small></div><span className="readiness-static"><LockKeyhole size={14}/>Read-only</span></article>
   </div>
   <p className="readiness-footnote">Provider state reflects this workspace. Offline simulations do not contact AWS or Azure.</p>
  </section>
  {Number(dashboard.events_total||0)===0&&<SetupGuide providers={providers} events={dashboard.events_total} findings={dashboard.findings_total} go={go} onRunSimulation={onRunSimulation} onImport={onImport} busy={busy} scenario={scenario} setScenario={setScenario}/>}
  <div className="analytics-grid">
   <Panel className="activity-panel" eyebrow="TELEMETRY" title="Event activity" description="Observed events and finding matches over time." action={<SegmentedTabs ariaLabel="Activity time range" value={range} onValueChange={setRange} items={[{value:'1h',label:'1h'},{value:'24h',label:'24h'},{value:'7d',label:'7d'},{value:'all',label:'All'}]}/>}>
    <div className="chart-legend"><span><i className="legend-mint"/>Events</span><span><i className="legend-blue"/>Findings</span><b>{Number(events||0).toLocaleString()} observed</b></div>
    <div className="chart-area">{activity.some(x=>x.events)?<ResponsiveContainer width="100%" height="100%"><AreaChart data={activity} margin={{top:12,right:12,left:-20,bottom:0}}><defs><linearGradient id="activityFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#2d927e" stopOpacity={.18}/><stop offset="100%" stopColor="#2d927e" stopOpacity={0}/></linearGradient></defs><CartesianGrid stroke="#e9edf3" strokeDasharray="3 6" vertical={false}/><XAxis dataKey="label" tick={{fill:'#8997a8',fontSize:10}} axisLine={false} tickLine={false} minTickGap={24}/><YAxis tick={{fill:'#8997a8',fontSize:10}} axisLine={false} tickLine={false} allowDecimals={false}/><Tooltip content={<ChartTip/>}/><Area type="monotone" dataKey="events" name="Events" stroke="#238b76" strokeWidth={2.2} fill="url(#activityFill)" activeDot={{r:4,strokeWidth:0}}/><Area type="monotone" dataKey="findings" name="Findings" stroke="#4c79cf" strokeWidth={1.8} fill="transparent" activeDot={{r:4}}/></AreaChart></ResponsiveContainer>:<Empty icon={ChartNoAxesCombined} title="Waiting for telemetry" desc="Import events or run a simulation to populate the activity chart."/>}</div>
    <div className="panel-note"><span><i className="pulse-dot"/>Stored event timestamps</span><span>No synthetic projections</span></div>
   </Panel>
   <Panel className="severity-panel" eyebrow="RISK DISTRIBUTION" title="Findings by severity" description="Current evidence set" action={<button className="link-button" onClick={()=>go('detections')}>View findings <ArrowUpRight size={14}/></button>}>
    <div className="donut-wrap">{severityData.length?<><ResponsiveContainer width="100%" height="100%"><PieChart><Pie data={severityData} dataKey="value" nameKey="name" innerRadius="68%" outerRadius="89%" paddingAngle={3} stroke="none">{severityData.map(item=><Cell key={item.name} fill={PALETTE[item.name]||'#477bd0'}/>)}</Pie><Tooltip content={<ChartTip/>}/></PieChart></ResponsiveContainer><div className="donut-label"><b>{Number(dashboard.findings_total||0).toLocaleString()}</b><small>FINDINGS</small></div></>:<div className="donut-empty"><CheckCircle2 size={26}/><b>No findings recorded</b><small>Severity distribution appears after ingestion</small></div>}</div>
    <div className="severity-legend">{['CRITICAL','HIGH','MEDIUM','LOW','INFO'].map(key=><div key={key}><span><i style={{background:PALETTE[key]||COLORS[key]}}/>{key}</span><b>{Number(dashboard.severity?.[key]||0).toLocaleString()}</b></div>)}</div>
   </Panel>
  </div>
  <div className="lower-grid">
   <Panel className="incidents-panel" eyebrow="INVESTIGATION QUEUE" title="Recent incidents" description="Correlated cases requiring analyst review." action={<button className="link-button" onClick={()=>go('incidents')}>All incidents <ArrowRight size={14}/></button>}>
    <IncidentTable rows={incidents.slice(0,5)} onOpen={onIncident}/>
   </Panel>
   <div className="right-stack">
    <Panel className="compact-panel" eyebrow="DETECTION COVERAGE" title="Most triggered rules" action={<button className="ui-icon-button" onClick={()=>go('rules')} aria-label="Open detection library"><ArrowUpRight size={16}/></button>}>
     {topRules.length?<div className="rule-chart"><ResponsiveContainer width="100%" height={190}><BarChart data={topRules} layout="vertical" margin={{top:2,right:18,left:2,bottom:2}}><CartesianGrid stroke="#e9edf3" strokeDasharray="3 6" horizontal={false}/><XAxis type="number" hide allowDecimals={false}/><YAxis type="category" dataKey="rule" width={100} tick={{fill:'#7d8da0',fontSize:9,fontFamily:'Geist Mono'}} axisLine={false} tickLine={false}/><Tooltip content={<ChartTip/>}/><Bar dataKey="count" name="Findings" fill="#477bd0" radius={[0,4,4,0]} barSize={12}/></BarChart></ResponsiveContainer></div>:<Empty icon={Layers3} title="No rule matches" desc="Detection activity appears after telemetry ingestion."/>}
    </Panel>
    <Panel className="source-panel" eyebrow="DATA PROVENANCE" title="Ingestion sources" action={<button className="ui-icon-button" onClick={()=>go('data-sources')} aria-label="Manage data sources"><ArrowUpRight size={16}/></button>}>
     {Object.keys(sources).length?Object.entries(sources).map(([key,value])=><div className="source-row" key={key}><span className="source-glyph"><Database size={14}/></span><span>{key||'Unknown source'}</span><b>{value}</b></div>):<div className="source-empty">No source data available yet.</div>}
    </Panel>
   </div>
  </div>
 </div>;
}
function SetupGuide({providers,events,findings,go,onRunSimulation,onImport,busy,scenario,setScenario}){
 const [dismissed,setDismissed]=useState(()=>{try{return window.localStorage.getItem('cloudshield.setup-guide.dismissed')==='1'}catch{return false}});
 const [expanded,setExpanded]=useState(true);
 const connected=providers.some(item=>item.status==='connected');
 const steps=[
  {title:'Connect a cloud data source',detail:'Configure a workspace-scoped AWS or Azure read-only identity.',done:connected,action:()=>go('data-sources'),label:'Configure'},
  {title:'Collect or import audit events',detail:'Use an offline scenario or import supported provider records.',done:Number(events)>0,action:onImport,label:'Import'},
  {title:'Review detection coverage',detail:'Inspect rule logic, severity and known coverage limitations.',done:Number(findings)>0,action:()=>go('rules'),label:'Review rules'},
  {title:'Investigate and preserve evidence',detail:'Review incidents and verify exported evidence bundles.',done:Number(findings)>0,action:()=>go('evidence'),label:'Open evidence'}
 ];
 const completed=steps.filter(step=>step.done).length;
 if(dismissed)return <button className="setup-guide-reopen" onClick={()=>{setDismissed(false);setExpanded(true)}}>Show workspace setup guide <ArrowRight size={14}/></button>;
 return <section className="setup-guide"><div className="setup-guide-head"><div><div className="ui-eyebrow">FIRST-RUN WORKFLOW</div><h2>Set up your security workspace</h2><p>Follow the steps to move from an empty lab to an evidence-backed investigation workflow.</p></div><div className="setup-guide-progress"><b>{completed}/4</b><small>COMPLETE</small><div><i style={{width:(completed/4*100)+'%'}}/></div></div></div><div className="setup-guide-track"><div className="setup-guide-track-fill" style={{width:(completed/4*100)+'%'}}/></div>{expanded&&<div className="setup-guide-steps">{steps.map((step,index)=><article className={'setup-step '+(step.done?'is-done':'')} key={step.title}><span className="setup-step-number">{step.done?<CheckCircle2 size={16}/>:String(index+1).padStart(2,'0')}</span><div className="setup-step-copy"><b>{step.title}</b><small>{step.detail}</small></div>{step.done?<Badge tone="success">Complete</Badge>:<button onClick={step.action}>{step.label}<ArrowUpRight size={13}/></button>}</article>)}</div>}<div className="setup-guide-foot"><button className="setup-guide-toggle" onClick={()=>setExpanded(v=>!v)}>{expanded?'Collapse':'Expand'} guide</button><div><label className="quickstart-select"><span>SCENARIO</span><select value={scenario} onChange={e=>setScenario(e.target.value)}><option value="all">All scenarios</option><option value="multi-stage-compromise">Multi-stage compromise</option><option value="iam-policy-escalation">IAM privilege escalation</option><option value="public-s3-policy">Public S3 policy</option><option value="public-admin-ingress">Public admin ingress</option></select></label><button className="setup-guide-sim" onClick={onRunSimulation} disabled={busy}><Play size={13}/>Run offline simulation</button><button className="setup-guide-sim" onClick={onImport}><Upload size={13}/>Import</button><button className="setup-guide-dismiss" onClick={()=>{try{window.localStorage.setItem('cloudshield.setup-guide.dismissed','1')}catch{}setDismissed(true)}}>Dismiss</button></div></div></section>;
}
