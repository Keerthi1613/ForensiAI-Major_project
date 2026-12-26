import React from "react";

const OPTIONS = [
  { id: "detected", label: "New Detections" },
  { id: "historical", label: "Historical" },
  { id: "all", label: "All Records" },
];

export default function ScopeFilter({ value = "detected", onChange, counts = null, className = "" }) {
  return (
    <div
      role="group"
      aria-label="Record origin scope"
      className={`inline-flex items-center p-1 rounded-DEFAULT bg-elevated border border-divider gap-0.5 flex-wrap ${className}`}
    >
      {OPTIONS.map((opt) => {
        const active = value === opt.id;
        const count =
          counts && typeof counts[opt.id] === "number" ? counts[opt.id].toLocaleString() : null;
        return (
          <button
            key={opt.id}
            type="button"
            onClick={() => onChange?.(opt.id)}
            className={`px-2.5 py-1 rounded-sm font-mono text-[0.65rem] font-bold uppercase tracking-wider transition-all whitespace-nowrap ${
              active
                ? "bg-surface text-primary border border-divider shadow-sm"
                : "text-text-secondary hover:text-text-primary border border-transparent"
            }`}
          >
            {opt.label}
            {count !== null && (
              <span className={`ml-1.5 ${active ? "text-primary/80" : "text-text-muted"}`}>
                ({count})
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}
