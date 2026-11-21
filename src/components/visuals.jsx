import React from 'react';
import { motion, useReducedMotion } from 'motion/react';
import { ArrowUpRight, Activity, ShieldCheck, Network, RadioTower } from 'lucide-react';

const nodes = [
  {x:190,y:112},{x:500,y:105},{x:500,y:318},{x:180,y:320},{x:340,y:65},{x:340,y:350}
];
export function SecurityTopology({ className = '' }) {
  const reduce = useReducedMotion();
  return <div className={'security-topology '+className} aria-label="CloudShield security topology illustration" role="img">
    <img src="/security-topology.svg" alt="" />
    {!reduce && <svg className="topology-motion" viewBox="0 0 680 420" aria-hidden="true">
      {nodes.map((node,i)=><motion.circle key={i} cx={node.x} cy={node.y} r="5" fill="#79D7C2"
        initial={{opacity:.35,scale:.7}} animate={{opacity:[.3,1,.3],scale:[.7,1.35,.7]}}
        transition={{duration:2.8,delay:i*.32,repeat:Infinity,ease:'easeInOut'}} style={{transformBox:'fill-box',transformOrigin:'center'}}/>)}
      <motion.path d="M190 112 340 205 500 105 500 318 340 205 180 320" fill="none" stroke="#4B9D91" strokeWidth="2" strokeDasharray="5 9" initial={{pathLength:0,opacity:0}} animate={{pathLength:1,opacity:.7}} transition={{duration:2.2,ease:'easeInOut'}}/>
    </svg>}
    <div className="topology-caption"><span><i/>LIVE GRAPH MODEL</span><b>Identity · Assets · Events</b></div>
  </div>;
}
export function FeatureRail() {
 return <div className="feature-rail">
  <div><span><Activity size={17}/></span><b>Telemetry</b><small>Normalized event streams</small></div>
  <div><span><ShieldCheck size={17}/></span><b>Detections</b><small>Explainable rule matches</small></div>
  <div><span><Network size={17}/></span><b>Relationships</b><small>Evidence-linked context</small></div>
  <div><span><RadioTower size={17}/></span><b>Response</b><small>Approval-gated actions</small></div>
 </div>;
}
export function AnimatedMetric({value, label, caption, icon:Icon, tone='blue'}) {
 return <motion.div className={'animated-metric tone-'+tone} initial={{opacity:0,y:12}} animate={{opacity:1,y:0}} transition={{duration:.42,ease:[.22,1,.36,1]}}>
  <span className="animated-metric-icon">{Icon&&<Icon size={17}/>}</span><small>{label}</small><strong>{Number(value||0).toLocaleString()}</strong><span>{caption}</span>
 </motion.div>;
}
