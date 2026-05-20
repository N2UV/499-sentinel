const FIX_CATALOG = {
  isolateHost: {
    id: "isolate-host",
    title: "Isolate affected host",
    detail:
      "Move the endpoint to a quarantine VLAN and disable outbound connections until cleared.",
    category: "containment",
  },
  blockIp: {
    id: "block-ip",
    title: "Block source IP/domain",
    detail:
      "Push a deny rule to the perimeter firewall and update the DNS RPZ.",
    category: "containment",
  },
  blockDomain: {
    id: "block-domain",
    title: "Block domain at DNS / proxy",
    detail: "Sinkhole the domain on internal resolvers and proxy blocklists.",
    category: "containment",
  },
  escalateIR: {
    id: "escalate-ir",
    title: "Escalate to incident response",
    detail:
      "Open an IR ticket, notify the on-call responder, and preserve evidence.",
    category: "escalation",
  },
  investigateHost: {
    id: "investigate-host",
    title: "Investigate host activity",
    detail:
      "Review EDR timeline for the past 24h, focusing on parent-child process trees.",
    category: "investigation",
  },
  monitorTraffic: {
    id: "monitor-traffic",
    title: "Monitor related traffic",
    detail:
      "Increase packet capture verbosity for the subnet and tag the source for 72h.",
    category: "monitoring",
  },
  reviewLogs: {
    id: "review-logs",
    title: "Review application / auth logs",
    detail:
      "Correlate request IDs across web, WAF, and identity provider logs.",
    category: "investigation",
  },
  updateSignatures: {
    id: "update-signatures",
    title: "Update detection signatures",
    detail:
      "Add the indicator to SIEM rules and ensure IDS/IPS sigs are current.",
    category: "hardening",
  },
  wafRules: {
    id: "waf-rules",
    title: "Tune WAF rules",
    detail: "Deploy virtual patch at the WAF and validate with replay traffic.",
    category: "hardening",
  },
  rotateCreds: {
    id: "rotate-creds",
    title: "Force credential rotation",
    detail:
      "Invalidate active sessions and require password reset on impacted accounts.",
    category: "containment",
  },
  rateLimit: {
    id: "rate-limit",
    title: "Enable rate limiting",
    detail:
      "Apply a temporary lockout policy for the source IP and authentication surface.",
    category: "containment",
  },
  edrScan: {
    id: "edr-scan",
    title: "Run full EDR scan on endpoint",
    detail:
      "Trigger deep scan, collect memory image, and preserve disk artefacts.",
    category: "investigation",
  },
  ddosMitigation: {
    id: "ddos-mitigation",
    title: "Engage DDoS mitigation",
    detail: "Activate upstream scrubbing and enable rate-based challenges.",
    category: "containment",
  },
  otxPivot: {
    id: "otx-pivot",
    title: "Pivot on OTX intel",
    detail:
      "Check related pulses for additional IOCs and extend blocklists accordingly.",
    category: "investigation",
  },
  userNotify: {
    id: "notify-users",
    title: "Notify affected users",
    detail: "Brief impacted teams on the indicator and the interim mitigation.",
    category: "communication",
  },
  documentNotes: {
    id: "document-notes",
    title: "Document findings in case notes",
    detail:
      "Record the indicator, timeline, and actions taken for post-incident review.",
    category: "documentation",
  },
  recordTelemetry: {
    id: "record-telemetry",
    title: "Record to telemetry",
    detail: "Keep for baseline analytics. No active response needed.",
    category: "monitoring",
  },
  validateSource: {
    id: "validate-source",
    title: "Validate source authenticity",
    detail:
      "Confirm the request comes from an expected service (SPF/DKIM, mutual TLS).",
    category: "investigation",
  },
};

const PRIORITY_BY_RISK = {
  Critical: "critical",
  High: "high",
  Medium: "medium",
  Low: "low",
  Informational: "info",
};

export function generateRecommendedFixes(result) {
  const verdict = result?.prediction?.verdict;
  const riskLevel = result?.analysis?.risk_level || "Informational";
  const attack = (result?.attack?.type || "").toLowerCase();
  const tiOtx = result?.threat_intel?.otx;
  const otxAvailable = Boolean(tiOtx?.available) && tiOtx?.source === "live";
  const otxReputation = (
    tiOtx?.reputation ||
    result?.enrichment?.otx_reputation ||
    ""
  ).toLowerCase();

  const basePriority = PRIORITY_BY_RISK[riskLevel] || "info";
  const fixes = [];

  if (verdict !== "MALICIOUS") {
    fixes.push(withPriority(FIX_CATALOG.recordTelemetry, "info"));
    if (riskLevel === "Low" || riskLevel === "Medium") {
      fixes.push(withPriority(FIX_CATALOG.monitorTraffic, "low"));
      fixes.push(withPriority(FIX_CATALOG.validateSource, "low"));
    }
    fixes.push(withPriority(FIX_CATALOG.documentNotes, "info"));
    return dedupe(fixes);
  }

  if (riskLevel === "Critical" || riskLevel === "High") {
    fixes.push(withPriority(FIX_CATALOG.isolateHost, "critical"));
    fixes.push(withPriority(FIX_CATALOG.blockIp, "critical"));
    fixes.push(withPriority(FIX_CATALOG.escalateIR, "critical"));
  } else {
    fixes.push(withPriority(FIX_CATALOG.investigateHost, basePriority));
    fixes.push(withPriority(FIX_CATALOG.monitorTraffic, basePriority));
  }

  if (/sql|xss|command|injection/.test(attack)) {
    fixes.push(withPriority(FIX_CATALOG.wafRules, "high"));
    fixes.push(withPriority(FIX_CATALOG.reviewLogs, "high"));
  }
  if (/phish|url|credential/.test(attack)) {
    fixes.push(withPriority(FIX_CATALOG.blockDomain, "high"));
    fixes.push(withPriority(FIX_CATALOG.rotateCreds, "high"));
    fixes.push(withPriority(FIX_CATALOG.userNotify, "medium"));
  }
  if (/malware|beacon|c2|ransom/.test(attack)) {
    fixes.push(withPriority(FIX_CATALOG.edrScan, "critical"));
    fixes.push(withPriority(FIX_CATALOG.isolateHost, "critical"));
  }
  if (/brute|stuff|credential/.test(attack)) {
    fixes.push(withPriority(FIX_CATALOG.rateLimit, "high"));
    fixes.push(withPriority(FIX_CATALOG.rotateCreds, "high"));
  }
  if (/ddos|flood/.test(attack)) {
    fixes.push(withPriority(FIX_CATALOG.ddosMitigation, "high"));
  }
  if (/scan|reconnaissance|enum/.test(attack)) {
    fixes.push(withPriority(FIX_CATALOG.reviewLogs, "medium"));
    fixes.push(withPriority(FIX_CATALOG.monitorTraffic, "medium"));
  }
  if (/privilege|escalat/.test(attack)) {
    fixes.push(withPriority(FIX_CATALOG.investigateHost, "high"));
    fixes.push(withPriority(FIX_CATALOG.rotateCreds, "high"));
  }

  if (otxAvailable && /(malicious|botnet|phish|c2|known)/.test(otxReputation)) {
    fixes.push(withPriority(FIX_CATALOG.otxPivot, "high"));
  }

  fixes.push(withPriority(FIX_CATALOG.updateSignatures, "medium"));
  fixes.push(withPriority(FIX_CATALOG.documentNotes, "low"));

  return dedupe(fixes);
}

export const PRIORITY_ORDER = ["critical", "high", "medium", "low", "info"];

export const PRIORITY_STYLES = {
  critical: {
    label: "Critical",
    badge: "border-rose-500/40 bg-rose-500/15 text-rose-300",
    dot: "bg-rose-400",
    accent: "before:bg-rose-500/70",
  },
  high: {
    label: "High",
    badge: "border-orange-500/40 bg-orange-500/15 text-orange-300",
    dot: "bg-orange-400",
    accent: "before:bg-orange-500/70",
  },
  medium: {
    label: "Medium",
    badge: "border-amber-500/40 bg-amber-500/15 text-amber-300",
    dot: "bg-amber-400",
    accent: "before:bg-amber-500/70",
  },
  low: {
    label: "Low",
    badge: "border-sky-500/40 bg-sky-500/15 text-sky-300",
    dot: "bg-sky-400",
    accent: "before:bg-sky-500/70",
  },
  info: {
    label: "Info",
    badge:
      "border-slate-500/40 bg-slate-500/15 text-slate-700 dark:text-slate-300",
    dot: "bg-slate-400",
    accent: "before:bg-slate-500/70",
  },
};

function withPriority(fix, priority) {
  return { ...fix, priority };
}

function dedupe(list) {
  const seen = new Map();
  for (const f of list) {
    const existing = seen.get(f.id);
    if (!existing || weight(f.priority) < weight(existing.priority)) {
      seen.set(f.id, f);
    }
  }
  const out = [...seen.values()];
  out.sort((a, b) => weight(a.priority) - weight(b.priority));
  return out;
}

function weight(p) {
  return PRIORITY_ORDER.indexOf(p);
}
