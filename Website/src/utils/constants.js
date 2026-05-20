export const RISK_LEVELS = [
  "Informational",
  "Low",
  "Medium",
  "High",
  "Critical",
];

export const RISK_LEVEL_STYLES = {
  Informational: {
    label: "Informational",
    badge:
      "bg-slate-500/15 text-slate-700 dark:text-slate-300 border-slate-500/30",
    text: "text-slate-700 dark:text-slate-300",
    ring: "ring-slate-500/40",
    fill: "bg-slate-400",
  },
  Low: {
    label: "Low",
    badge:
      "bg-emerald-500/15 text-emerald-800 border-emerald-600/25 dark:text-emerald-300 dark:border-emerald-500/30",
    text: "text-emerald-800 dark:text-emerald-300",
    ring: "ring-emerald-500/40",
    fill: "bg-emerald-400",
  },
  Medium: {
    label: "Medium",
    badge:
      "bg-amber-500/15 text-amber-900 border-amber-600/25 dark:text-amber-300 dark:border-amber-500/30",
    text: "text-amber-900 dark:text-amber-300",
    ring: "ring-amber-500/40",
    fill: "bg-amber-400",
  },
  High: {
    label: "High",
    badge:
      "bg-orange-500/15 text-orange-900 border-orange-600/25 dark:text-orange-300 dark:border-orange-500/30",
    text: "text-orange-900 dark:text-orange-300",
    ring: "ring-orange-500/40",
    fill: "bg-orange-400",
  },
  Critical: {
    label: "Critical",
    badge:
      "bg-rose-500/15 text-rose-800 border-rose-600/30 dark:text-rose-300 dark:border-rose-500/40",
    text: "text-rose-800 dark:text-rose-300",
    ring: "ring-rose-500/50",
    fill: "bg-rose-500",
  },
};

export const ACTION_STYLES = {
  "NO ACTION":
    "bg-slate-500/15 text-slate-700 dark:text-slate-300 border-slate-500/30",
  MONITOR:
    "bg-sky-500/15 text-sky-800 border-sky-600/25 dark:text-sky-300 dark:border-sky-500/30",
  INVESTIGATE:
    "bg-amber-500/15 text-amber-900 border-amber-600/25 dark:text-amber-300 dark:border-amber-500/30",
  BLOCK:
    "bg-rose-500/15 text-rose-800 border-rose-600/30 dark:text-rose-300 dark:border-rose-500/40",
};

export const VERDICT_STYLES = {
  MALICIOUS: {
    badge:
      "bg-rose-500/15 text-rose-800 border-rose-600/30 dark:text-rose-300 dark:border-rose-500/40",
    dot: "bg-rose-400",
    text: "text-rose-800 dark:text-rose-300",
  },
  BENIGN: {
    badge:
      "bg-emerald-500/15 text-emerald-800 border-emerald-600/25 dark:text-emerald-300 dark:border-emerald-500/30",
    dot: "bg-emerald-400",
    text: "text-emerald-800 dark:text-emerald-300",
  },
};

export const CONFIDENCE_STYLES = {
  LOW: "bg-slate-500/15 text-slate-700 dark:text-slate-300 border-slate-500/30",
  MEDIUM:
    "bg-amber-500/15 text-amber-900 border-amber-600/25 dark:text-amber-300 dark:border-amber-500/30",
  HIGH: "bg-emerald-500/15 text-emerald-800 border-emerald-600/25 dark:text-emerald-300 dark:border-emerald-500/30",
};

export const STORAGE_KEYS = {
  reports: "ati.reports.v1",
};

export const SAMPLE_PAYLOADS = [
  {
    id: "port-scan",
    name: "Port Scan / Recon",
    description:
      "Internal host probing SSH on another internal segment — typical recon or lateral movement staging.",
    expectedOutcome:
      "Often surfaces as malicious or elevated risk with recon / scanning-style labels when flow features align with the trained specialist.",
    mlNote:
      "Outputs depend on how closely fields match UNSW-NB15-style flow statistics the models expect.",
    value: {
      source: "manual_demo",
      input_type: "network_flow",
      features: {
        src_ip: "10.0.12.44",
        dst_ip: "10.0.20.10",
        dst_port: 22,
        protocol: "TCP",
        flow_duration: 12000,
        packets: 90,
        bytes_out: 1800,
        indicator: "8.8.8.8",
      },
    },
  },
  {
    id: "sqli",
    name: "Web SQL Injection Attempt",
    description:
      "Automated tooling (sqlmap) hitting a product page with a classic tautology payload and a 500 response.",
    expectedOutcome:
      "May classify as web attack / injection-related behavior if the web specialist and features support it.",
    mlNote:
      "If the router prioritizes flow-only models, labels may stay broad — compare with the full network-flow scenario.",
    value: {
      source: "manual_demo",
      input_type: "web_request",
      features: {
        method: "GET",
        host: "shop.example.com",
        url: "/products?id=1 OR 1=1",
        user_agent: "sqlmap/1.7.2",
        status_code: 500,
        bytes_out: 1422,
        indicator: "shop.example.com",
      },
    },
  },
  {
    id: "ioc-ip",
    name: "Suspicious IP Indicator",
    description:
      "IOC-style record: external IP seen on outbound traffic with repetition count and analyst context.",
    expectedOutcome:
      "Verdict and risk combine ML scoring with OTX (when configured) for the indicator.",
    mlNote:
      "Without OTX or with sparse features, justification may lean on model probability only.",
    value: {
      source: "manual_demo",
      input_type: "suspicious_ip",
      features: {
        indicator: "8.8.8.8",
        indicator_type: "ip",
        context: "External IP observed in suspicious outbound connection",
        observed_count: 7,
      },
    },
  },
  {
    id: "phishing-url",
    name: "Phishing URL",
    description:
      "User-reported lookalike host over HTTP — weak transport and typo-squat style FQDN.",
    expectedOutcome:
      "May elevate risk for malicious / phishing-like classification when URL and domain features are rich enough.",
    mlNote:
      "Domain-based demos rely on indicator and URL fields; router choice may still favor flow models if payload is thin.",
    value: {
      source: "manual_demo",
      input_type: "suspicious_url",
      features: {
        indicator: "secure-login-update.example-bank.com",
        indicator_type: "domain",
        url: "http://secure-login-update.example-bank.com/login",
        has_https: false,
        context: "User reported suspicious login page",
      },
    },
  },
  {
    id: "dns-benign",
    name: "Benign DNS Lookup",
    description:
      "Routine internal resolver query for a CDN hostname — useful baseline for “expected benign” behavior.",
    expectedOutcome:
      "Often benign or low risk when features match normal lookup patterns.",
    mlNote:
      "Benign vs malicious separation is model-dependent; use alongside offensive scenarios for contrast.",
    value: {
      source: "manual_demo",
      input_type: "dns_query",
      features: {
        query: "cdn.assets.example.com",
        qtype: "A",
        src_ip: "10.0.12.44",
        indicator: "cdn.assets.example.com",
        context: "Normal asset lookup",
      },
    },
  },
];
