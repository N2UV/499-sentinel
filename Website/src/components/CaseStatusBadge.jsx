import clsx from "clsx";
import Badge from "./Badge.jsx";
import { STATUS_STYLES } from "../utils/cases.js";

export default function CaseStatusBadge({ status, className }) {
  const style = STATUS_STYLES[status];
  if (!style) {
    return (
      <Badge className="border-slate-500/40 bg-slate-500/10 text-slate-700 dark:text-slate-300">
        {status}
      </Badge>
    );
  }
  const Icon = style.icon;
  return (
    <Badge className={clsx(style.badge, className)} icon={Icon}>
      {status}
    </Badge>
  );
}
