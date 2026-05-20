import clsx from "clsx";
import { ShieldAlert, ShieldCheck } from "lucide-react";
import { VERDICT_STYLES } from "../utils/constants.js";

export default function VerdictBadge({ verdict, size = "md" }) {
  const style = VERDICT_STYLES[verdict] || VERDICT_STYLES.BENIGN;
  const Icon = verdict === "MALICIOUS" ? ShieldAlert : ShieldCheck;
  const sizing =
    size === "lg"
      ? "px-4 py-2 text-sm"
      : size === "sm"
        ? "px-2 py-0.5 text-[10px]"
        : "px-3 py-1 text-xs";

  return (
    <span
      className={clsx(
        "inline-flex items-center gap-2 rounded-full border font-semibold uppercase tracking-wider",
        style.badge,
        sizing,
      )}
    >
      <Icon
        className={size === "lg" ? "h-4 w-4" : "h-3.5 w-3.5"}
        strokeWidth={2.4}
      />
      {verdict}
    </span>
  );
}
