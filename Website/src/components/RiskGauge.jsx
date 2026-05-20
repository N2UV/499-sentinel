import clsx from "clsx";
import { RISK_LEVEL_STYLES } from "../utils/constants.js";

export default function RiskGauge({
  score = 0,
  level = "Informational",
  size = 220,
}) {
  const clamped = Math.max(0, Math.min(100, Number(score) || 0));
  const stroke = 14;
  const radius = (size - stroke) / 2;
  const circumference = Math.PI * radius;
  const offset = circumference * (1 - clamped / 100);
  const style = RISK_LEVEL_STYLES[level] || RISK_LEVEL_STYLES.Informational;

  const gradientId = "riskGradient";
  const color = colorForLevel(level);

  return (
    <div className="relative flex flex-col items-center">
      <svg
        width={size}
        height={size / 2 + stroke}
        viewBox={`0 0 ${size} ${size / 2 + stroke}`}
      >
        <defs>
          <linearGradient id={gradientId} x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="#10b981" />
            <stop offset="40%" stopColor="#f59e0b" />
            <stop offset="75%" stopColor="#f97316" />
            <stop offset="100%" stopColor="#f43f5e" />
          </linearGradient>
        </defs>

        <path
          d={describeArc(size / 2, size / 2, radius, -90, 90)}
          stroke="rgba(148,163,184,0.12)"
          strokeWidth={stroke}
          strokeLinecap="round"
          fill="none"
        />

        <path
          d={describeArc(size / 2, size / 2, radius, -90, 90)}
          stroke={`url(#${gradientId})`}
          strokeWidth={stroke}
          strokeLinecap="round"
          fill="none"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          style={{ transition: "stroke-dashoffset 600ms ease-out" }}
        />
      </svg>
      <div className="pointer-events-none absolute inset-x-0 bottom-2 flex flex-col items-center">
        <div
          className={clsx(
            "font-mono text-4xl font-bold tabular-nums tracking-tight",
            style.text,
          )}
          style={{ color }}
        >
          {Math.round(clamped)}
        </div>
        <div className="text-[10px] font-semibold uppercase tracking-[0.2em] text-slate-600 dark:text-slate-500">
          Risk Score
        </div>
      </div>
    </div>
  );
}

function colorForLevel(level) {
  switch (level) {
    case "Critical":
      return "#fb7185";
    case "High":
      return "#fb923c";
    case "Medium":
      return "#fbbf24";
    case "Low":
      return "#34d399";
    default:
      return "#cbd5e1";
  }
}

function polarToCartesian(cx, cy, r, deg) {
  const rad = ((deg - 90) * Math.PI) / 180;
  return { x: cx + r * Math.cos(rad), y: cy + r * Math.sin(rad) };
}

function describeArc(cx, cy, r, startAngle, endAngle) {
  const start = polarToCartesian(cx, cy, r, startAngle);
  const end = polarToCartesian(cx, cy, r, endAngle);
  const largeArc = Math.abs(endAngle - startAngle) <= 180 ? "0" : "1";

  return ["M", start.x, start.y, "A", r, r, 0, largeArc, 1, end.x, end.y].join(
    " ",
  );
}
