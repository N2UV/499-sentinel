import {
  AlertTriangle,
  CheckCircle2,
  ClipboardList,
  EyeOff,
  Flame,
  Siren,
} from "lucide-react";

export const CASE_STATUS = {
  NEW: "New",
  INVESTIGATING: "Investigating",
  ESCALATED: "Escalated",
  RESOLVED: "Resolved",
  CLOSED: "Closed",
  FALSE_POSITIVE: "False Positive",
};

export const CASE_STATUS_ORDER = [
  CASE_STATUS.NEW,
  CASE_STATUS.INVESTIGATING,
  CASE_STATUS.ESCALATED,
  CASE_STATUS.RESOLVED,
  CASE_STATUS.CLOSED,
  CASE_STATUS.FALSE_POSITIVE,
];

export const STATUS_STYLES = {
  [CASE_STATUS.NEW]: {
    badge:
      "border-cyan-600/30 bg-accent-cyan/10 text-cyan-800 dark:border-accent-cyan/40 dark:text-accent-cyan",
    dot: "bg-accent-cyan",
    icon: ClipboardList,
  },
  [CASE_STATUS.INVESTIGATING]: {
    badge:
      "border-amber-600/30 bg-amber-500/10 text-amber-900 dark:border-amber-500/40 dark:text-amber-300",
    dot: "bg-amber-400",
    icon: AlertTriangle,
  },
  [CASE_STATUS.ESCALATED]: {
    badge:
      "border-rose-600/30 bg-rose-500/10 text-rose-800 dark:border-rose-500/40 dark:text-rose-300",
    dot: "bg-rose-400",
    icon: Siren,
  },
  [CASE_STATUS.RESOLVED]: {
    badge:
      "border-emerald-600/30 bg-emerald-500/10 text-emerald-800 dark:border-emerald-500/40 dark:text-emerald-300",
    dot: "bg-emerald-400",
    icon: CheckCircle2,
  },
  [CASE_STATUS.CLOSED]: {
    badge:
      "border-slate-500/40 bg-slate-500/10 text-slate-700 dark:text-slate-300",
    dot: "bg-slate-400",
    icon: CheckCircle2,
  },
  [CASE_STATUS.FALSE_POSITIVE]: {
    badge:
      "border-violet-600/30 bg-violet-500/10 text-violet-800 dark:border-violet-500/40 dark:text-violet-300",
    dot: "bg-violet-400",
    icon: EyeOff,
  },
};

export const SEVERITY_STYLES = {
  Critical:
    "border-rose-600/30 bg-rose-500/10 text-rose-800 dark:border-rose-500/40 dark:text-rose-300",
  High: "border-orange-600/30 bg-orange-500/10 text-orange-900 dark:border-orange-500/40 dark:text-orange-300",
  Medium:
    "border-amber-600/30 bg-amber-500/10 text-amber-900 dark:border-amber-500/40 dark:text-amber-300",
  Low: "border-emerald-600/30 bg-emerald-500/10 text-emerald-800 dark:border-emerald-500/40 dark:text-emerald-300",
  Informational:
    "border-slate-500/40 bg-slate-500/10 text-slate-700 dark:text-slate-300",
};

export const ALLOWED_TRANSITIONS = {
  [CASE_STATUS.NEW]: [
    CASE_STATUS.INVESTIGATING,
    CASE_STATUS.ESCALATED,
    CASE_STATUS.FALSE_POSITIVE,
    CASE_STATUS.CLOSED,
  ],
  [CASE_STATUS.INVESTIGATING]: [
    CASE_STATUS.ESCALATED,
    CASE_STATUS.RESOLVED,
    CASE_STATUS.FALSE_POSITIVE,
    CASE_STATUS.CLOSED,
  ],
  [CASE_STATUS.ESCALATED]: [
    CASE_STATUS.INVESTIGATING,
    CASE_STATUS.RESOLVED,
    CASE_STATUS.CLOSED,
  ],
  [CASE_STATUS.RESOLVED]: [CASE_STATUS.CLOSED, CASE_STATUS.INVESTIGATING],
  [CASE_STATUS.CLOSED]: [CASE_STATUS.INVESTIGATING],
  [CASE_STATUS.FALSE_POSITIVE]: [CASE_STATUS.INVESTIGATING, CASE_STATUS.CLOSED],
};

const _DEFAULT_TRANSITIONS_FROM_UNKNOWN = [
  CASE_STATUS.NEW,
  CASE_STATUS.INVESTIGATING,
  CASE_STATUS.ESCALATED,
  CASE_STATUS.RESOLVED,
  CASE_STATUS.CLOSED,
  CASE_STATUS.FALSE_POSITIVE,
];

export function getAllowedTransitions(currentStatus, role) {
  if (role === "admin") {
    return CASE_STATUS_ORDER.filter((s) => s !== currentStatus);
  }
  return (
    ALLOWED_TRANSITIONS[currentStatus] ||
    _DEFAULT_TRANSITIONS_FROM_UNKNOWN.filter((s) => s !== currentStatus)
  );
}

export function getNormalizedAttackTypeFromThreat(t) {
  if (!t || typeof t !== "object") return "suspicious_activity";
  const intake = t.full_result?.intake;
  const mode = intake?.analysis_mode;
  if (mode && mode !== "ml_flow") {
    const ia = intake?.attack_type_resolved;
    const s0 = String(ia ?? "")
      .trim()
      .toLowerCase();
    if (s0 && s0 !== "n/a" && s0 !== "unknown") return s0;
  }
  const candidates = [
    t.attack_type,
    t.full_result?.attack?.type,
    t.full_result?.analysis?.attack_type,
    t.attack?.type,
    t.analysis?.attack_type,
  ];
  for (const c of candidates) {
    const s = String(c ?? "")
      .trim()
      .toLowerCase();
    if (s && s !== "n/a" && s !== "unknown") return s;
  }
  const v = (t.verdict || "").toUpperCase();
  if (v === "BENIGN") return "none";
  return "suspicious_activity";
}

function pickTitleSource(attack, features, indicator) {
  const f = features && typeof features === "object" ? features : {};
  const ind = (indicator || "").trim();
  if (attack === "sql_injection" || attack === "web_attack") {
    return f.host || f.url || f.indicator || ind || "unknown host";
  }
  if (
    attack === "phishing" ||
    attack === "suspicious_domain" ||
    attack === "suspicious_url"
  ) {
    return f.url || f.host || f.indicator || ind || "unknown indicator";
  }
  if (attack === "suspicious_ip" || attack === "malicious_indicator") {
    return f.indicator || ind || "unknown indicator";
  }
  if (attack === "benign_dns" || attack === "none") {
    return f.query || f.host || f.indicator || ind || "unknown";
  }
  return (
    ind ||
    f.src_ip ||
    f.dst_ip ||
    f.url ||
    f.query ||
    f.host ||
    f.indicator ||
    "unknown source"
  );
}

export function buildDisplayCaseTitle(caseItem) {
  const raw = caseItem?.raw;
  const threat = raw && typeof raw === "object" ? raw : caseItem;
  if (!threat || typeof threat !== "object") return "Case";
  const attack = getNormalizedAttackTypeFromThreat(threat);
  const f = caseItem?.request?.features || threat?.raw_input || {};
  const indicator = String(
    caseItem?.indicator ?? threat?.indicator ?? "",
  ).trim();
  const src = pickTitleSource(attack, f, indicator);

  switch (attack) {
    case "sql_injection":
      return `SQL Injection Attempt against ${src}`;
    case "web_attack":
      return `Web Attack against ${src}`;
    case "phishing":
      return `Phishing Domain: ${src}`;
    case "suspicious_domain":
      return `Suspicious Domain: ${src}`;
    case "suspicious_url":
      return `Suspicious URL: ${src}`;
    case "suspicious_ip":
      return `Suspicious IP Indicator: ${src}`;
    case "malicious_indicator":
      return `Malicious Indicator: ${src}`;
    case "benign_dns":
      return `Benign DNS Lookup: ${src}`;
    case "backdoor":
      return `Backdoor Activity from ${src}`;
    case "exploits":
      return `Exploit Activity from ${src}`;
    case "reconnaissance":
      return `Reconnaissance Activity from ${src}`;
    case "generic":
      return `Generic Network Threat from ${src}`;
    case "none":
      return `Benign Activity: ${src}`;
    case "dos":
    case "ddos":
      return `DDoS Activity from ${src}`;
    default:
      if (attack === "suspicious_activity" || attack === "unclassified") {
        return src && src !== "unknown source"
          ? `Suspicious activity · ${src}`
          : "Suspicious activity";
      }
      const label = attack.replace(/_/g, " ");
      return src ? `${label}: ${src}` : label;
  }
}

export function buildCaseFromAnalysis({ result, request, actor }) {
  const verdict = result?.prediction?.verdict || "BENIGN";
  const attack = result?.attack?.type || "N/A";
  const risk = result?.analysis?.risk_level || "Informational";
  const score = result?.analysis?.risk_score ?? 0;
  const title = buildTitle({ verdict, attack, request });

  return {
    id: `case_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
    title,
    severity: risk,
    risk_score: score,
    verdict,
    status: CASE_STATUS.NEW,
    assigned_to: null,
    created_by: actor
      ? { id: actor.id, name: actor.name, role: actor.role }
      : null,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
    source_model: result?.routing?.selected_model || "unknown",
    routing_confidence: result?.routing?.confidence ?? 0,
    attack_type: attack,
    request,
    result,
    notes: [],
    history: [
      {
        id: `evt_${Date.now()}`,
        at: new Date().toISOString(),
        actor: actor
          ? { id: actor.id, name: actor.name, role: actor.role }
          : null,
        type: "CREATED",
        message: "Case created from analysis",
      },
    ],
  };
}

function buildTitle({ verdict, attack, request }) {
  const f = request?.features || {};
  const subject =
    f.src_ip ||
    f.url ||
    f.domain ||
    f.host ||
    f.dst_ip ||
    f.query ||
    f.hash ||
    f.sender ||
    null;
  const attackLabel = verdict === "MALICIOUS" ? attack : "Benign telemetry";
  if (subject) return `${attackLabel} · ${truncate(String(subject), 40)}`;
  return attackLabel;
}

function truncate(s, n) {
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}
