import React from "react";
import { FiActivity, FiAlertCircle, FiClock, FiDatabase } from "react-icons/fi";
import { formatTimestamp } from "../utils/formatUtils.js";

const StatusBadge = ({ status }) => {
  const s = (status || "").toLowerCase();
  const isDanger = s === "critical" || s === "high";
  const isWarning = s === "medium";

  if (isDanger) return <span className="badge-danger">HIGH</span>;
  if (isWarning) return <span className="badge-warning">MEDIUM</span>;
  return <span className="badge-success">LOW</span>;
};

export default function Timeline({ events, emptyMessage = "No threat events recorded in this scope." }) {
  if (!events || events.length === 0) {
    return (
      <div className="soc-card p-10 text-center space-y-2">
        <FiClock size={24} className="mx-auto text-text-muted" />
        <div className="text-text-primary font-mono text-xs font-bold uppercase tracking-wider">
          Timeline Clear
        </div>
        <p className="text-text-secondary font-mono text-[0.7rem]">
          {emptyMessage}
        </p>
      </div>
    );
  }

  return (
    <div className="relative">
      {/* Vertical Line */}
      <div className="absolute left-[7px] top-0 bottom-0 w-px bg-divider" />

      <div className="space-y-5">
        {events.map((ev) => {
          const rawRisk = ev.riskLevel || ev.status || "Low";
          const s = rawRisk.toLowerCase();
          const isDanger = s === "critical" || s === "high";
          const isWarning = s === "medium";
          const isHistorical = ev.recordOrigin === "historical";

          return (
            <div key={ev.id} className="relative pl-8 group">
              {/* Timeline Dot */}
              <div className="absolute left-0 top-1.5 z-10">
                <div
                  className={`h-[14px] w-[14px] rounded-sm border-2 border-background shadow-tactical ${
                    isDanger ? "bg-danger" : isWarning ? "bg-warning" : "bg-primary"
                  }`}
                />
              </div>

              <div className="soc-card p-4 hover:border-primary/40 transition-colors">
                <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4">
                  <div className="flex items-start gap-3">
                    <div className="mt-0.5 text-text-muted shrink-0">
                      {isDanger ? (
                        <FiAlertCircle size={16} className="text-danger" />
                      ) : isWarning ? (
                        <FiAlertCircle size={16} className="text-warning" />
                      ) : (
                        <FiActivity size={16} className="text-primary" />
                      )}
                    </div>
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <h3 className="text-sm font-bold text-text-primary tracking-tight">
                          {ev.action || ev.title}
                        </h3>
                        <StatusBadge status={rawRisk} />
                        <span className={isHistorical ? "badge-neutral" : "badge-info"}>
                          {isHistorical ? "Historical" : "New Detection"}
                        </span>
                      </div>
                      <p className="text-[0.75rem] text-text-secondary mt-1 leading-relaxed max-w-2xl">
                        {ev.category || ev.description}
                        {ev.sourceIp && ev.destinationIp && ev.sourceIp !== "0.0.0.0"
                          ? ` // ${ev.sourceIp} → ${ev.destinationIp}`
                          : ""}
                      </p>
                      {ev.sourceId && (
                        <div className="mt-2 inline-flex items-center gap-1.5 text-[0.62rem] font-mono text-text-muted">
                          <FiDatabase size={11} />
                          <span>Source: {ev.sourceId}</span>
                        </div>
                      )}
                    </div>
                  </div>
                  <div className="flex flex-col items-start sm:items-end gap-1 text-[0.65rem] font-mono text-text-muted shrink-0 uppercase tracking-tight">
                    <div className="flex items-center gap-1.5">
                      <FiClock size={11} />
                      <span>
                        Event:{" "}
                        {formatTimestamp(ev.timestamp, {
                          dateStyle: "short",
                          timeStyle: "short",
                          fallback: "Unknown",
                        })}
                      </span>
                    </div>
                    {ev.detectedAt && (
                      <div className="text-[0.6rem] text-primary">
                        Detected:{" "}
                        {formatTimestamp(ev.detectedAt, {
                          dateStyle: "short",
                          timeStyle: "short",
                          fallback: "N/A",
                        })}
                      </div>
                    )}
                  </div>
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
