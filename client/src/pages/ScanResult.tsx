import { ReactNode, useEffect, useMemo, useState } from "react";
import { Link } from "wouter";
import { ArrowLeft, Check, Clipboard, ExternalLink, FileWarning, Loader2, Share2, WifiOff } from "lucide-react";
import type { AbuseIpData, ProviderResult, ThreatScan, UrlscanData, VirusTotalData } from "@shared/types";
import { Verdict } from "./Home";
import { findStoredResult, saveScan } from "../lib/scan-history";

function statusLabel(status: string) {
  return status.replace("_", " ");
}

function useScan(id: string) {
  const [scan, setScan] = useState<ThreatScan | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [deviceStored, setDeviceStored] = useState(false);

  useEffect(() => {
    let alive = true;
    let timer: number | undefined;
    const stored = findStoredResult(id);
    if (stored && stored.status !== "pending") {
      setScan(stored);
      setDeviceStored(true);
      setLoading(false);
      return () => { alive = false; };
    }
    const load = async () => {
      try {
        const response = await fetch(`/api/scans/${encodeURIComponent(id)}`, { cache: "no-store" });
        if (!response.ok) {
          const body = await response.json().catch(() => ({}));
          throw new Error(body.error || `Request failed (${response.status})`);
        }
        const value = await response.json() as ThreatScan;
        if (alive) {
          setScan(value);
          setDeviceStored(false);
          setLoading(false);
          saveScan(value);
          if (value.status === "pending") timer = window.setTimeout(load, 2500);
        }
      } catch (caught) {
        if (alive) {
          setError(caught instanceof Error ? caught.message : "Unable to load scan.");
          setLoading(false);
        }
      }
    };
    void load();
    return () => {
      alive = false;
      if (timer) window.clearTimeout(timer);
    };
  }, [id]);

  return { scan, error, loading, deviceStored };
}

function CopyButton({ children, onClick, done }: { children: ReactNode; onClick: () => void; done: boolean }) {
  return <button onClick={onClick} className="flex items-center gap-2 border px-3 py-2 text-xs transition hover:border-primary hover:text-primary focus:outline-none focus-visible:ring-2 focus-visible:ring-primary">{done ? <Check size={14} /> : children}</button>;
}

function ProviderFrame({ name, provider, children }: { name: string; provider: ProviderResult; children: ReactNode }) {
  return <section className="panel overflow-hidden">
    <div className="flex items-center justify-between border-b px-4 py-4 sm:px-5">
      <div><p className="eyebrow">provider signal</p><h2 className="mt-1 font-semibold">{name}</h2></div>
      <span className={`mono text-[10px] uppercase tracking-wider ${provider.status === "complete" ? "text-primary" : provider.status === "error" ? "text-destructive" : provider.status === "pending" ? "text-accent" : "text-muted-foreground"}`}>{statusLabel(provider.status)}</span>
    </div>
    <div className="px-4 py-5 sm:px-5">
      <p className="mb-5 border-l-2 border-border pl-3 text-xs leading-5 text-muted-foreground">{provider.reason}</p>
      {provider.data ? children : <div className="flex items-center gap-2 text-xs text-muted-foreground"><FileWarning size={15} />{provider.status === "pending" ? "Provider analysis is still in progress." : "No provider data is available for this target."}</div>}
    </div>
  </section>;
}

function Value({ label, value, mono = true }: { label: string; value: unknown; mono?: boolean }) {
  if (value === undefined || value === null || value === "") return null;
  return <div><p className="eyebrow mb-1">{label}</p><p className={mono ? "mono break-all text-xs" : "text-xs"}>{String(value)}</p></div>;
}

function Chips({ values }: { values: string[] }) {
  return values.length ? <div className="flex flex-wrap gap-2">{values.map(value => <span key={value} className="mono border px-2 py-1 text-[10px] text-foreground/80">{value}</span>)}</div> : null;
}

function VT({ data }: { data: VirusTotalData }) {
  const flagged = (data.detections ?? [])
    .filter(detection => detection.category === "malicious" || detection.category === "suspicious")
    .sort((a, b) => Number(b.category === "malicious") - Number(a.category === "malicious"));
  return <div className="space-y-5">
    {data.lastAnalysisDate && <Value label="analysis date" value={new Date(data.lastAnalysisDate).toLocaleString()} mono={false} />}
    {data.stats && <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">{Object.entries(data.stats).map(([key, value]) => <div key={key} className="border bg-background/40 p-3"><p className="eyebrow">{key}</p><p className="mono mt-2 text-lg">{value}</p></div>)}</div>}
    <div>
      <p className="eyebrow mb-2">raw engine detections ({flagged.length})</p>
      {flagged.length ? <div className="max-h-64 overflow-auto border">{flagged.map((detection, index) => <div key={`${detection.engine}-${index}`} className="grid grid-cols-[1fr_auto] gap-3 border-b px-3 py-2 text-xs last:border-0"><span>{detection.engine}</span><span className={detection.category === "malicious" ? "text-destructive" : "text-accent"}>{detection.result || detection.category}</span></div>)}</div> : <p className="text-xs text-muted-foreground">No malicious or suspicious engine results.</p>}
    </div>
    {data.categories && <div><p className="eyebrow mb-2">provider categories</p><Chips values={Object.entries(data.categories).map(([source, value]) => `${source}: ${value}`)} /></div>}
    {data.permalink && <a href={data.permalink} target="_blank" rel="noreferrer" className="inline-flex items-center gap-2 text-xs text-primary hover:underline">Open VirusTotal report <ExternalLink size={13} /></a>}
  </div>;
}

function ScreenshotPreview({ src, reportUrl }: { src: string; reportUrl?: string }) {
  const [failed, setFailed] = useState(false);
  if (failed) return reportUrl ? <a href={reportUrl} target="_blank" rel="noreferrer" className="flex items-center gap-2 border p-4 text-xs text-primary hover:underline">Screenshot could not be embedded. View it on urlscan <ExternalLink size={13} /></a> : null;
  return <img src={src} onError={() => setFailed(true)} alt="urlscan capture of target" className="max-h-72 w-full object-contain border bg-background" />;
}

function Urlscan({ data, scanId }: { data: UrlscanData; scanId: string }) {
  const overall = data.verdicts?.overall;
  return <div className="space-y-5">
    {data.screenshot && <ScreenshotPreview src={`/api/scans/${encodeURIComponent(scanId)}/urlscan-screenshot`} reportUrl={data.reportUrl} />}
    <div className="grid gap-4 sm:grid-cols-2">
      <Value label="score" value={overall?.score ?? data.scores} />
      <Value label="malicious" value={overall?.malicious === undefined ? undefined : overall.malicious ? "yes" : "no"} />
      <Value label="resolved IPs" value={data.resolvedIps?.join(", ")} />
      <Value label="domains" value={data.domains?.join(", ")} />
      <Value label="countries" value={data.countries?.join(", ")} />
    </div>
    {overall?.categories?.length ? <div><p className="eyebrow mb-2">categories</p><Chips values={overall.categories} /></div> : null}
    {overall?.brands?.length ? <div><p className="eyebrow mb-2">brands</p><Chips values={overall.brands} /></div> : null}
    {overall?.tags?.length ? <div><p className="eyebrow mb-2">tags</p><Chips values={overall.tags} /></div> : null}
    {data.reportUrl && <a href={data.reportUrl} target="_blank" rel="noreferrer" className="inline-flex items-center gap-2 text-xs text-primary hover:underline">Open urlscan report <ExternalLink size={13} /></a>}
  </div>;
}

const ABUSE_CATEGORIES: Record<number, string> = {
  3: "Fraud Orders", 4: "DDoS Attack", 5: "FTP Brute-Force", 6: "Ping of Death", 7: "Phishing",
  8: "Fraud VoIP", 9: "Open Proxy", 10: "Web Spam", 11: "Email Spam", 12: "Blog Spam",
  13: "VPN IP", 14: "Port Scan", 15: "Hacking", 16: "SQL Injection", 17: "Spoofing",
  18: "Brute-Force", 19: "Bad Web Bot", 20: "Exploited Host", 21: "Web App Attack", 22: "SSH", 23: "IoT Targeted",
};

function Abuse({ data }: { data: AbuseIpData }) {
  return <div className="space-y-5">{data.ips.map((item, index) => {
    const counts = new Map<number, number>();
    for (const report of item.reports ?? []) for (const category of report.categories ?? []) counts.set(category, (counts.get(category) ?? 0) + 1);
    if (!counts.size) for (const category of item.recentCategories ?? []) counts.set(category, 1);
    const categories = Array.from(counts.entries()).sort((a, b) => b[1] - a[1]).map(([id, count]) => `${ABUSE_CATEGORIES[id] ?? `Category ${id}`} (${count})`);
    const confidence = item.confidence ?? 0;
    return <div key={item.ip || index} className="border p-4">
      <div className="mb-4 flex items-center justify-between"><span className="mono text-sm">{item.ip}</span><span className={`mono text-xs ${confidence === 0 ? "text-primary" : confidence < 40 ? "text-accent" : "text-destructive"}`}>{confidence}% confidence</span></div>
      {item.isWhitelisted && <div className="mb-4 border border-primary/30 bg-primary/5 p-3"><span className="mono text-[10px] uppercase text-primary">Whitelisted by AbuseIPDB</span><p className="mt-1 text-xs text-muted-foreground">Reports on whitelisted IPs are typically noise and do not increase this provider score.</p></div>}
      <div className="grid gap-4 sm:grid-cols-2">
        <Value label="ISP" value={item.isp} mono={false} /><Value label="usage type" value={item.usageType} mono={false} />
        <Value label="country" value={item.country} mono={false} /><Value label="total reports" value={item.totalReports} />
        <Value label="last report" value={item.lastReportedAt ? new Date(item.lastReportedAt).toLocaleString() : undefined} mono={false} />
      </div>
      {categories.length ? <div className="mt-4"><p className="eyebrow mb-2">recent categories</p><Chips values={categories} /></div> : null}
      {item.reports?.length ? <div className="mt-4 border-t pt-4"><p className="eyebrow mb-2">recent reports</p><div className="space-y-3">{item.reports.map((report, reportIndex) => <div key={reportIndex} className="border-l-2 border-border pl-3 text-xs"><p className="mono text-[10px] text-muted-foreground">{report.reportedAt ? new Date(report.reportedAt).toLocaleString() : "Date unavailable"}</p><p className="mt-1 leading-5">{report.comment || "No comment supplied."}</p><div className="mt-2"><Chips values={(report.categories ?? []).map(id => ABUSE_CATEGORIES[id] ?? `Category ${id}`)} /></div></div>)}</div></div> : null}
      <a href={item.reportUrl} target="_blank" rel="noreferrer" className="mt-4 inline-flex items-center gap-2 text-xs text-primary hover:underline">Open AbuseIPDB report <ExternalLink size={13} /></a>
    </div>;
  })}</div>;
}

export default function ScanResult({ params }: { params: { id: string } }) {
  const { scan, error, loading, deviceStored } = useScan(params.id);
  const [copied, setCopied] = useState("");
  const [shareError, setShareError] = useState("");
  const summary = useMemo(() => scan ? `${scan.evidence}\n\nFortifiSecure triage report\nTarget: ${scan.target}\nType: ${scan.targetType}\nVerdict: ${scan.status === "pending" ? "pending" : scan.verdict.replaceAll("_", " ")}${scan.partialEvidence && scan.verdict !== "inconclusive" ? " (partial evidence)" : ""}\nThreat confidence: ${scan.status === "pending" ? "pending" : scan.confidence === null ? "not available" : `${scan.confidence}%`}\nStatus: ${scan.status}\nContributing providers: ${scan.contributingProviders.join(", ") || "none"}\nCreated: ${scan.createdAt}` : "", [scan]);
  async function copy(value: string, key: string) {
    try {
      if (navigator.clipboard) await navigator.clipboard.writeText(value);
      else {
        const element = document.createElement("textarea");
        element.value = value;
        document.body.appendChild(element);
        element.select();
        document.execCommand("copy");
        element.remove();
      }
      setCopied(key);
      setTimeout(() => setCopied(""), 1800);
    } catch {
      setShareError("Clipboard access was blocked. Select and copy the report URL manually.");
    }
  }
  if (loading) return <div className="space-y-5"><div className="h-28 animate-pulse border bg-card" /><div className="grid gap-5 lg:grid-cols-3">{[1, 2, 3].map(value => <div key={value} className="h-56 animate-pulse border bg-card" />)}</div></div>;
  if (error || !scan) return <div className="mx-auto max-w-xl py-16 text-center"><WifiOff size={30} className="mx-auto mb-4 text-destructive" /><h1 className="text-xl font-semibold">Result unavailable</h1><p className="mt-2 text-sm text-muted-foreground">{error || "This result was not found or has expired."}</p><Link href="/" className="mt-6 inline-flex items-center gap-2 border px-4 py-2 text-sm hover:border-primary"><ArrowLeft size={14} /> return to console</Link></div>;
  const pending = scan.status === "pending";
  return <div className="space-y-6">
    <div className="flex items-center justify-between"><Link href="/" className="inline-flex items-center gap-2 text-xs text-muted-foreground hover:text-primary"><ArrowLeft size={14} /> new assessment</Link><span className="mono text-[10px] text-muted-foreground">RESULT ID {scan.id}</span></div>
    <section className="panel p-5 sm:p-7">
      <div className="flex flex-col gap-6 lg:flex-row lg:items-start lg:justify-between">
        <div className="min-w-0"><div className="eyebrow mb-3">triage result / {scan.targetType}</div><h1 className="mono break-all text-xl sm:text-2xl">{scan.target}</h1><p className="mono mt-3 text-[10px] text-muted-foreground">created {new Date(scan.createdAt).toLocaleString()} · {deviceStored ? "saved on this device" : `server cache expires ${new Date(scan.expiresAt).toLocaleString()}`}</p></div>
        <div className="flex shrink-0 items-center gap-5 border-l border-border pl-5">
          <div><p className="eyebrow">overall verdict</p><div className="mt-2 flex items-center gap-3">{pending && <Loader2 size={18} className="scan-pulse animate-spin text-accent" />}<Verdict value={pending ? "pending" : scan.verdict} />{!pending && scan.partialEvidence && scan.verdict !== "inconclusive" ? <span className="mono text-[10px] text-muted-foreground">(partial evidence)</span> : null}</div><p className="mt-2 max-w-xl text-xs leading-5 text-muted-foreground">{scan.evidence}</p></div>
          <div className="border-l pl-5"><p className="eyebrow">threat confidence</p><p className="mono mt-2 text-2xl">{pending ? "PENDING" : scan.confidence === null ? "—" : `${scan.confidence}%`}</p></div>
        </div>
      </div>
      <div className="mt-6 flex flex-wrap items-center gap-2 border-t pt-4">
        <span className="eyebrow mr-2">contributing</span>{scan.contributingProviders.length ? scan.contributingProviders.map(provider => <span key={provider} className="mono border px-2 py-1 text-[10px] text-primary">{provider}</span>) : <span className="text-xs text-muted-foreground">No complete provider signal yet</span>}
        <div className="ml-auto flex gap-2"><CopyButton done={copied === "summary"} onClick={() => copy(summary, "summary")}><Clipboard size={14} /> copy summary</CopyButton><CopyButton done={copied === "link"} onClick={() => copy(window.location.href, "link")}><Share2 size={14} /> copy link</CopyButton></div>
      </div>
      {shareError && <p role="alert" className="mt-3 text-right text-xs text-destructive">{shareError}</p>}
    </section>
    {pending && <div className="flex items-center gap-3 border border-accent/30 bg-accent/5 px-4 py-3 text-xs text-accent"><Loader2 size={15} className="scan-pulse animate-spin" /> Provider work is still in progress. This page will refresh automatically.</div>}
    <div className="grid gap-5 lg:grid-cols-3">
      <ProviderFrame name="VirusTotal" provider={scan.providers.virusTotal}><VT data={scan.providers.virusTotal.data!} /></ProviderFrame>
      <ProviderFrame name="urlscan" provider={scan.providers.urlscan}><Urlscan data={scan.providers.urlscan.data!} scanId={scan.id} /></ProviderFrame>
      <ProviderFrame name="AbuseIPDB" provider={scan.providers.abuseIPDB}><Abuse data={scan.providers.abuseIPDB.data!} /></ProviderFrame>
    </div>
  </div>;
}