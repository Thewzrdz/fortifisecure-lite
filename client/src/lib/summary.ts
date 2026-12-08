import type { ThreatScan } from "@shared/types";

/** Plain-text summary of what each provider reported. It restates provider data only. */
export function providerSummary(scan: ThreatScan): string {
  const lines: string[] = [
    "FortifiSecure Lite lookup",
    `Target: ${scan.target}`,
    `Type: ${scan.targetType}`,
    `Status: ${scan.status}`,
    `Created: ${scan.createdAt}`,
    "",
  ];

  const vt = scan.providers.virusTotal;
  if (vt.status === "complete" && vt.data?.stats) {
    const counts = Object.entries(vt.data.stats).map(([category, count]) => `${category} ${count}`).join(", ");
    lines.push(`VirusTotal: ${counts}`);
  } else {
    lines.push(`VirusTotal: ${vt.status} (${vt.reason})`);
  }

  const us = scan.providers.urlscan;
  if (us.status === "complete" && us.data) {
    const overall = us.data.overall;
    const malicious = overall?.malicious === undefined ? "not reported" : overall.malicious ? "yes" : "no";
    lines.push(`urlscan: malicious ${malicious}, score ${overall?.score ?? "not reported"}${us.data.reportUrl ? `, ${us.data.reportUrl}` : ""}`);
  } else {
    lines.push(`urlscan: ${us.status} (${us.reason})`);
  }

  const ab = scan.providers.abuseIPDB;
  if (ab.status === "complete" && ab.data) {
    for (const entry of ab.data.ips) {
      lines.push(`AbuseIPDB ${entry.ip}: abuse confidence ${entry.abuseConfidenceScore ?? "not reported"}, ${entry.totalReports ?? 0} reports${entry.isWhitelisted ? ", whitelisted" : ""}`);
    }
  } else {
    lines.push(`AbuseIPDB: ${ab.status} (${ab.reason})`);
  }
  return lines.join("\n");
}
