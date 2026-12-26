import React from "react";
import { getRiskBadgeClass, getRiskTone } from "../utils/riskUtils.js";

export default function DashboardCard({ title, value, riskLevel, icon: Icon }) {
  const tone = getRiskTone(riskLevel ?? title);

  const toneStyles =
    tone === "high"
      ? {
          accent: "border-l-danger",
          icon: "bg-danger/10 border-danger/25 text-danger",
        }
      : tone === "low"
        ? {
            accent: "border-l-success",
            icon: "bg-success/10 border-success/25 text-success",
          }
        : {
            accent: "border-l-primary",
            icon: "bg-primary/10 border-primary/25 text-primary",
          };

  return (
    <div
      className={[
        "relative overflow-hidden rounded-md p-5 border-l-2",
        "bg-surface border border-divider shadow-tactical",
        "transition-colors duration-200 hover:border-primary/40",
        toneStyles.accent
      ].join(" ")}
    >
      <div className="relative flex items-start justify-between gap-4">
        <div className="min-w-0">
          <div className="text-xs tracking-wide uppercase text-text-secondary font-semibold font-mono">
            {title}
          </div>
          <div className="mt-2 text-3xl sm:text-4xl font-extrabold text-text-primary font-mono leading-none">
            {value}
          </div>
          {riskLevel ? (
            <div className="mt-3">
              <span className={getRiskBadgeClass(riskLevel)}>{riskLevel} Risk</span>
            </div>
          ) : null}
        </div>

        <div
          className={[
            "h-11 w-11 rounded-md border flex items-center justify-center shrink-0",
            toneStyles.icon
          ].join(" ")}
          aria-hidden="true"
        >
          {Icon ? <Icon className="text-lg" /> : <span className="text-sm font-mono font-bold">AI</span>}
        </div>
      </div>
    </div>
  );
}

