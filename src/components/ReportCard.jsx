import React from "react";
import { getRiskBadgeClass } from "../utils/riskUtils.js";

export default function ReportCard({ report, onGenerate, onDownload, generating, downloading }) {
  const risk = report?.summary?.risk || report?.risk || "Medium";
  const timeframe = report?.summary?.timeframe || "Last 24 hours";
  const highlights = report?.summary?.highlights || [];

  return (
    <div className="bg-surface border border-divider rounded-md shadow-tactical p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="text-lg font-bold text-text-primary">Investigation Report</div>
          <div className="text-sm text-text-secondary mt-1">Executive summary and recommended actions</div>
          <div className="mt-3 flex items-center gap-2 flex-wrap">
            <span className={getRiskBadgeClass(risk)}>{risk} Risk</span>
            <span className="text-xs text-text-secondary rounded-full border border-divider bg-elevated px-2.5 py-1">
              {timeframe}
            </span>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onGenerate}
            disabled={generating}
            className={[
              "rounded-DEFAULT px-4 py-2 text-sm font-semibold transition border",
              generating
                ? "bg-elevated text-text-muted border-divider cursor-not-allowed"
                : "bg-primary text-white border-primary hover:bg-primary-hover"
            ].join(" ")}
          >
            {generating ? "Generating…" : "Generate Report"}
          </button>
          <button
            type="button"
            onClick={onDownload}
            disabled={!report || downloading}
            className={[
              "rounded-DEFAULT px-4 py-2 text-sm font-semibold transition border",
              !report || downloading
                ? "bg-elevated text-text-muted border-divider cursor-not-allowed"
                : "bg-secondary text-text-primary border-divider hover:bg-elevated hover:border-primary/50"
            ].join(" ")}
          >
            {downloading ? "Preparing…" : "Download PDF"}
          </button>
        </div>
      </div>

      <div className="mt-5 grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-md border border-divider bg-elevated/50 p-4">
          <div className="text-sm font-semibold text-text-primary">Summary Preview</div>
          <div className="mt-2 text-sm text-text-secondary whitespace-pre-wrap">
            {report?.summaryText || "Generate a report to see a preview here."}
          </div>
        </div>
        <div className="rounded-md border border-divider bg-elevated/50 p-4">
          <div className="text-sm font-semibold text-text-primary">Key Highlights</div>
          <div className="mt-3 space-y-2">
            {highlights.length ? (
              highlights.map((h, i) => (
                <div
                  key={`${h}_${i}`}
                  className="rounded-DEFAULT border border-divider bg-surface px-3 py-2 text-sm text-text-primary"
                >
                  {h}
                </div>
              ))
            ) : (
              <div className="text-sm text-text-muted">No highlights yet.</div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

