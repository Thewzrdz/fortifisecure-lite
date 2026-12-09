import { FormEvent, ReactNode, useEffect, useMemo, useState } from "react";
import { useLocation, Link } from "wouter";
import { ArrowUpRight, ClipboardList, Crosshair, Database, Eraser, Search, ShieldAlert } from "lucide-react";
import type { TargetType, ThreatScan } from "@shared/types";
import { clearHistory, readHistory, saveScan, type ScanHistoryItem } from "../lib/scan-history";

const labels: Record<TargetType,string> = { ipv4:"IPv4", ipv6:"IPv6", domain:"DOMAIN", url:"URL", md5:"MD5", sha1:"SHA-1", sha256:"SHA-256" };
function detect(value: string): {type?:TargetType; error?:string} {
  const v=value.trim();
  if (/^[a-fA-F0-9]{32}$/.test(v)) return {type:"md5"}; if (/^[a-fA-F0-9]{40}$/.test(v)) return {type:"sha1"}; if (/^[a-fA-F0-9]{64}$/.test(v)) return {type:"sha256"};
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(v)) return {type:"ipv4"};
  if (v.includes(":") && /^[0-9a-fA-F:]+$/.test(v)) return {type:"ipv6"};
  if (/^https?:\/\//i.test(v)) { try { const u=new URL(v); if (u.username||u.password) return {error:"URLs with credentials are not accepted."}; return {type:"url"}; } catch { return {error:"Enter a valid HTTP or HTTPS URL."}; } }
  if (v.length<=253 && !v.includes("..") && v.split(".").length>=2 && v.split(".").every(x=>/^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(x))) return {type:"domain"};
  return v ? {error:"Not a supported IP, domain, URL, or hash."} : {};
}
export default function Home() {
  const [, setLocation] = useLocation(); const [target,setTarget]=useState(""); const [busy,setBusy]=useState(false); const [error,setError]=useState(""); const [history,setHistory]=useState<ScanHistoryItem[]>([]);
  useEffect(()=>setHistory(readHistory()),[]);
  const detected=useMemo(()=>detect(target),[target]);
  async function submit(e:FormEvent) { e.preventDefault(); setError(""); if (!detected.type) { setError(detected.error||"Enter a target to scan."); return; } setBusy(true); try {
    const res=await fetch("/api/scans",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({target:target.trim()})});
    const body=await res.json(); if(!res.ok) throw new Error(body.error||"Scan could not be started.");
    saveScan(body as ThreatScan); setHistory(readHistory()); setLocation(`/results/${body.id}`);
  } catch(err) { setError(err instanceof Error?err.message:"Unable to start scan."); } finally { setBusy(false); } }
  function clear(){clearHistory();setHistory([]);}
  return <div className="space-y-10">
    <section className="grid gap-8 lg:grid-cols-[1.25fr_.75fr] lg:items-end">
      <div><div className="eyebrow mb-5 flex items-center gap-2"><span className="h-px w-8 bg-primary"/> live incident triage</div><h1 className="max-w-3xl text-4xl font-semibold leading-[1.04] tracking-[-.04em] sm:text-6xl">One target.<br/><span className="text-primary">Three perspectives.</span></h1><p className="mt-5 max-w-xl text-base leading-7 text-muted-foreground">A free, no-account console for fast threat intelligence checks across reputation, browser behavior, and abuse history.</p></div>
      <div className="border-l border-primary/30 pl-5"><p className="eyebrow mb-3">analysis perimeter</p><p className="mono text-sm leading-6 text-foreground/80">IP // DOMAIN // URL<br/>MD5 // SHA-1 // SHA-256</p><p className="mt-3 text-xs text-muted-foreground">Completed reports stay on this device so they remain available after the server cache expires.</p></div>
    </section>
    <section className="panel p-4 sm:p-6">
      <div className="mb-5 flex items-center justify-between"><div><p className="eyebrow">new assessment</p><h2 className="mt-1 text-lg font-semibold">Inspect a target</h2></div><Crosshair size={20} className="text-primary"/></div>
      <form onSubmit={submit}><label htmlFor="target" className="sr-only">IP, domain, URL, or hash</label><div className="flex flex-col gap-3 sm:flex-row"><div className="relative flex-1"><input id="target" value={target} onChange={e=>setTarget(e.target.value)} placeholder="Paste an IP, domain, URL, or file hash" autoComplete="off" spellCheck={false} className="mono h-14 w-full border bg-background px-4 pr-28 text-sm outline-none transition focus:border-primary focus:ring-2 focus:ring-primary/20"/>{detected.type&&<span className="mono absolute right-3 top-1/2 -translate-y-1/2 text-[10px] text-primary">{labels[detected.type]}</span>}</div><button disabled={busy} className="h-14 border border-primary bg-primary px-7 font-semibold text-primary-foreground transition hover:bg-primary/85 disabled:cursor-wait disabled:opacity-60">{busy?"QUEUING…":"RUN TRIAGE"}<ArrowUpRight className="ml-2 inline" size={16}/></button></div></form>
      <div className="mt-3 min-h-5">{error?<p role="alert" className="text-xs text-destructive">{error}</p>:detected.type?<p className="mono text-[11px] text-muted-foreground">Detected as {labels[detected.type]} · server validation will be authoritative</p>:<p className="text-xs text-muted-foreground">Input is classified locally before submission.</p>}</div>
      <p className="mt-4 border-l-2 border-accent/60 pl-3 text-xs leading-5 text-muted-foreground"><span className="font-semibold text-foreground">What is shared:</span> URLs and domains are submitted to urlscan.io as unlisted scans (hidden from public listings but visible to urlscan's vetted researchers) and to VirusTotal, which shares submitted URLs with its community. IPs and hashes are only looked up (VirusTotal, AbuseIPDB). Do not submit URLs that contain tokens, session IDs or personal data.</p>
      <div className="mt-5 grid gap-3 border-t pt-5 sm:grid-cols-3"><Info icon={<Database size={15}/>} title="VirusTotal" text="Engine detections and file or URL reputation."/><Info icon={<Search size={15}/>} title="urlscan" text="Browser capture, infrastructure, and verdicts."/><Info icon={<ShieldAlert size={15}/>} title="AbuseIPDB" text="IP confidence, reports, and network context." /></div>
    </section>
    <section className="panel overflow-hidden"><div className="flex items-center justify-between border-b px-4 py-4 sm:px-6"><div><p className="eyebrow">device-local index</p><h2 className="mt-1 font-semibold">Recent assessments</h2></div>{history.length>0&&<button onClick={clear} className="flex items-center gap-2 text-xs text-muted-foreground transition hover:text-destructive"><Eraser size={14}/> clear history</button>}</div>{history.length===0?<div className="flex flex-col items-center px-6 py-14 text-center"><ClipboardList size={25} className="mb-3 text-muted-foreground"/><p className="text-sm">No local assessments yet</p><p className="mt-1 text-xs text-muted-foreground">Completed and pending scans will appear here.</p></div>:<div className="divide-y">{history.map(item=><Link key={item.resultId} href={`/results/${item.resultId}`} className="flex items-center justify-between gap-4 px-4 py-4 transition hover:bg-secondary/40 sm:px-6"><div className="min-w-0"><div className="flex items-center gap-3"><span className="mono truncate text-sm">{item.target}</span><span className="eyebrow shrink-0">{labels[item.targetType]}</span></div><p className="mono mt-1 text-[10px] text-muted-foreground">{new Date(item.timestamp).toLocaleString()} · {item.resultId.slice(0,10)}…</p></div><Verdict value={item.verdict}/></Link>)}</div>}</section>
  </div>;
}
function Info({icon,title,text}:{icon:ReactNode;title:string;text:string}){return <div className="flex gap-3"><span className="mt-0.5 text-primary">{icon}</span><div><p className="text-xs font-semibold">{title}</p><p className="mt-1 text-xs leading-5 text-muted-foreground">{text}</p></div></div>}
export function Verdict({value}:{value:string}){const safe=typeof value==="string"&&value?value:"unknown";const label=safe==="no_threats_detected"?"no threats detected":safe.replaceAll("_"," ");return <span className={`mono shrink-0 text-[10px] uppercase tracking-wider ${safe==="malicious"?"text-destructive":safe==="suspicious"||safe==="low_risk"?"text-accent":safe==="no_threats_detected"?"text-primary":"text-muted-foreground"}`}>{label}</span>}