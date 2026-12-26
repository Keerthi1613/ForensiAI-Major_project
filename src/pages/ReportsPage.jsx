import React, { useState } from "react";
import jsPDF from "jspdf";
import autoTable from "jspdf-autotable";
import { getReport } from "../services/api.js";
import { generateGlobalIntelligencePdf } from "../utils/investigationReportPdf.js";
import ScopeFilter from "../components/ScopeFilter.jsx";
import { FiFileText, FiDownload, FiZap, FiShield, FiAlertCircle, FiActivity, FiTarget } from "react-icons/fi";

export default function ReportsPage() {
  const [scope, setScope] = useState("detected");
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [error, setError] = useState(null);

  const fetchReport = async (targetScope = scope) => {
    setLoading(true);
    setError(null);
    try {
      const data = await getReport(targetScope);
      setReport(data);
    } catch (err) {
      setError("SOC Link failure: Unable to compile report");
    } finally {
      setLoading(false);
    }
  };

  const handleScopeChange = (nextScope) => {
    setScope(nextScope);
    if (report) {
      fetchReport(nextScope);
    }
  };

  const downloadPdf = async () => {
    if (!report) return;
    setDownloading(true);
    try {
      await generateGlobalIntelligencePdf({
        jsPDF,
        autoTable,
        report,
        returnBuffer: false,
      });
    } catch (err) {
      console.error("Global intelligence report generation failed:", err);
      alert("Report generation failure.");
    } finally {
      setDownloading(false);
    }
  };

  return (
    <div className="max-w-5xl mx-auto space-y-6 animate-fade-in pb-12">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-4 border-b border-divider">
        <div>
          <h1 className="text-xl">Intelligence Reports</h1>
          <p className="text-[0.7rem] text-text-secondary mt-1 font-mono uppercase tracking-widest">
            Compile and Export Data-Driven Forensic Summaries
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <ScopeFilter value={scope} onChange={handleScopeChange} />
          <button
            onClick={() => fetchReport(scope)}
            disabled={loading}
            className="btn-primary flex items-center gap-2"
          >
            <FiZap className={loading ? "animate-spin" : ""} size={14} />
            {loading ? "Compiling..." : "Generate Report"}
          </button>
        </div>
      </div>

      {error && (
        <div className="bg-danger/10 border border-danger/20 p-4 rounded-sm text-danger text-[0.7rem] font-mono uppercase tracking-wider flex items-center gap-2">
          <FiAlertCircle /> {error}
        </div>
      )}

      {report ? (
        <div className="space-y-6">
          <div className="soc-card p-3 bg-elevated/50 flex flex-wrap items-center justify-between gap-3 text-[0.7rem] font-mono">
            <div className="flex items-center gap-2">
              <span className={report.scope === "detected" ? "badge-info" : "badge-neutral"}>
                Scope: {report.scope === "detected" ? "New Detections" : report.scope === "historical" ? "Historical Records" : "All Records"}
              </span>
              <span className="text-text-secondary">
                New Threats: <strong className="text-text-primary">{Number(report.newDetectionsCount || 0).toLocaleString()}</strong>
              </span>
              <span className="text-text-muted">|</span>
              <span className="text-text-secondary">
                Historical: <strong className="text-text-primary">{Number(report.historicalRecordsCount || 0).toLocaleString()}</strong>
              </span>
            </div>
            <span className="text-text-muted">
              Processing Runs: {Number(report.ingestionRunsCount || 0).toLocaleString()}
            </span>
          </div>

          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            {[
              { label: "Total Signals", value: Number(report.incidents || 0).toLocaleString(), icon: FiActivity, color: "text-primary" },
              { label: "High Risk", value: Number(report.high || 0).toLocaleString(), icon: FiAlertCircle, color: "text-danger" },
              { label: "Mean Threat Score", value: report.avgThreatScore, icon: FiTarget, color: "text-warning" },
              { label: "System Status", value: report.riskScore, icon: FiShield, color: report.riskScore === "Critical" ? "text-danger" : "text-success" },
            ].map((card) => (
              <div key={card.label} className="soc-card p-4">
                <div className="label-mono mb-2">{card.label}</div>
                <div className="flex items-end justify-between">
                  <div className="text-xl font-bold text-text-primary font-mono">{card.value}</div>
                  <card.icon className={`${card.color} opacity-35`} size={20} />
                </div>
              </div>
            ))}
          </div>

          {Number(report.incidents || 0) === 0 ? (
            <div className="soc-card p-10 text-center space-y-2">
              <FiFileText size={28} className="mx-auto text-text-muted" />
              <div className="text-sm font-bold text-text-primary uppercase">No Records in Selected Scope</div>
              <p className="text-xs text-text-secondary max-w-lg mx-auto">
                No datasets or authorized traffic sources have produced records in the{" "}
                <span className="font-mono text-primary">{report.scope}</span> scope.
                Upload a dataset on the Data Ingestion page or switch scope to Historical.
              </p>
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {report.categoryBreakdown?.length > 0 && (
                <div className="soc-card p-4">
                  <div className="label-mono mb-4 flex items-center gap-2">
                    <FiTarget className="text-primary" size={12} /> Category Breakdown
                  </div>
                  <div className="space-y-3">
                    {report.categoryBreakdown.map((cat) => (
                      <div key={cat.name}>
                        <div className="flex justify-between font-mono text-[0.65rem] uppercase mb-1">
                          <span className="text-text-secondary">{cat.name}</span>
                          <span className="text-primary">{Number(cat.count).toLocaleString()}</span>
                        </div>
                        <div className="h-1 bg-divider rounded-full overflow-hidden">
                          <div
                            className="h-full bg-primary"
                            style={{ width: `${Math.min((cat.count / report.incidents) * 100, 100)}%` }}
                          />
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {report.topSourceIps?.length > 0 && (
                <div className="soc-card p-4">
                  <div className="label-mono mb-4 flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <FiShield className="text-primary" size={12} /> Valid Source IPs
                    </div>
                    {report.unassignedIpCount > 0 && (
                      <span className="text-[0.6rem] text-text-muted font-mono">
                        {Number(report.unassignedIpCount).toLocaleString()} unassigned ({report.unassignedIpPercentage}%)
                      </span>
                    )}
                  </div>
                  <div className="divide-y divide-divider">
                    {report.topSourceIps.map((ip) => (
                      <div key={ip.ip} className="py-2 flex items-center justify-between">
                        <span className="font-mono text-[0.7rem] text-text-primary">{ip.ip}</span>
                        <span className="font-mono text-[0.65rem] text-text-muted uppercase">
                          {Number(ip.count).toLocaleString()} events
                        </span>
                      </div>
                    ))}
                  </div>
                  {report.unassignedIpCount > 0 && (
                    <div className="mt-3 pt-2 border-t border-divider text-[0.62rem] text-text-secondary font-mono">
                      * {Number(report.unassignedIpCount).toLocaleString()} flows lack IP headers (recorded as 0.0.0.0 placeholder).
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          <button
            onClick={downloadPdf}
            disabled={downloading || Number(report.incidents || 0) === 0}
            className="w-full btn-outline flex items-center justify-center gap-2 py-3"
          >
            {downloading ? "Formatting..." : <><FiDownload /> Download Intelligence Report</>}
          </button>
        </div>
      ) : (
        <div className="soc-card p-12 flex flex-col items-start space-y-3">
          <div className="text-text-muted">
            <FiFileText size={32} />
          </div>
          <div>
            <h3 className="text-sm font-bold text-text-primary uppercase">No Active Report</h3>
            <p className="text-[0.7rem] text-text-secondary mt-1 font-mono uppercase tracking-widest">
              Select a scope and click &quot;Generate Report&quot; to compile verified data.
            </p>
          </div>
        </div>
      )}
    </div>
  );
}
