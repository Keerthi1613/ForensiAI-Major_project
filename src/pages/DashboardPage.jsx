import React, { useState, useEffect } from "react";
import { useNavigate, Link } from "react-router-dom";
import { 
  FiActivity, FiAlertCircle, FiShield, FiTrendingUp, FiTarget, 
  FiArrowRight, FiCpu, FiHardDrive, FiFileText, FiClock, 
  FiCheckCircle, FiLayers, FiDatabase, FiExternalLink, FiInfo
} from "react-icons/fi";
import { 
  AreaChart, Area, XAxis, YAxis, CartesianGrid, 
  Tooltip, ResponsiveContainer, BarChart, Bar, Cell 
} from "recharts";
import { getDashboard, getDatasets } from "../services/api.js";
import { formatTimestamp } from "../utils/formatUtils.js";
import { useTheme } from "../context/ThemeContext.jsx";
import ScopeFilter from "../components/ScopeFilter.jsx";

const MetricCard = ({ title, value, icon: Icon, colorClass, subtitle, badgeText }) => (
  <div className="soc-card p-4 flex flex-col justify-between hover:border-primary/40 transition-all">
    <div className="flex justify-between items-start">
      <div className="p-2 rounded bg-elevated text-primary">
        <Icon size={18} />
      </div>
      {badgeText && (
        <span className={`font-mono text-[0.65rem] font-semibold uppercase px-2 py-0.5 rounded border ${colorClass || 'bg-elevated text-text-secondary border-divider'}`}>
          {badgeText}
        </span>
      )}
    </div>
    <div className="mt-4">
      <div className="label-mono mb-1">{title}</div>
      <div className="text-2xl font-bold text-text-primary tracking-tight font-mono">
        {typeof value === 'number' ? value.toLocaleString() : value || "0"}
      </div>
      {subtitle && (
        <div className="text-xs mt-1 text-text-secondary">
          {subtitle}
        </div>
      )}
    </div>
  </div>
);

export default function DashboardPage() {
  const navigate = useNavigate();
  const { isDark } = useTheme();
  const chartColors = {
    grid: isDark ? "#333333" : "#E5E5E5",
    axis: isDark ? "#444444" : "#D4D4D4",
    tick: isDark ? "#A5A5A5" : "#666666",
    tooltipBg: isDark ? "#202020" : "#FFFFFF",
    tooltipBorder: isDark ? "#333333" : "#E5E5E5",
    tooltipLabel: isDark ? "#F5F5F5" : "#191919",
    primary: isDark ? "#D66A24" : "#C65E20",
    primaryHover: isDark ? "#F08A42" : "#E4772C",
    danger: isDark ? "#EF4444" : "#DC2626",
    warning: isDark ? "#F59E0B" : "#CA8A04",
  };
  const [scope, setScope] = useState("detected");
  const [stats, setStats] = useState(null);
  const [datasetsCount, setDatasetsCount] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    fetchData(scope);
    const interval = setInterval(() => fetchData(scope), 15000);
    return () => clearInterval(interval);
  }, [scope]);

  const fetchData = async (targetScope = scope) => {
    try {
      const [dashData, datasetsList] = await Promise.all([
        getDashboard(targetScope),
        getDatasets().catch(() => [])
      ]);
      setStats(dashData);
      setDatasetsCount(Array.isArray(datasetsList) ? datasetsList.length : 0);
      setError(null);
    } catch (err) {
      console.error("Dashboard fetch error:", err);
      setError("Synchronizing telemetry with local node...");
    } finally {
      setLoading(false);
    }
  };

  const dashboardData = stats || {
    scope,
    totalLogs: 0,
    suspiciousEvents: 0,
    activeIncidents: 0,
    lowCount: 0,
    mediumCount: 0,
    highCount: 0,
    lowPercentage: 0,
    mediumPercentage: 0,
    highPercentage: 0,
    newFlowCount: 0,
    newDetectionsCount: 0,
    historicalRecordsCount: 0,
    historicalThreatsCount: 0,
    escalatedIncidentsCount: 0,
    totalRuns: 0,
    latestRun: null,
    riskLevel: "None",
    lineChartData: [],
    barChartData: [],
    recentAlerts: []
  };

  const isEmpty = dashboardData.totalLogs === 0;

  return (
    <div className="space-y-8 animate-fade-in pb-12">
      {/* Live Telemetry Header */}
      <div className="soc-card p-6 border-l-4 border-l-primary bg-surface">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1.5 max-w-2xl">
            <div className="flex items-center gap-2">
              <span className="badge badge-success">Telemetry Stream</span>
              <span className="text-xs font-mono text-text-secondary">Node Engine Active</span>
            </div>
            <h1 className="text-2xl font-bold text-text-primary tracking-tight">
              Live Security Telemetry Dashboard
            </h1>
            <p className="text-xs text-text-secondary leading-relaxed">
              Real-time visualization of model inferences, flow risk posture, and temporal density.
            </p>
          </div>

          <div className="flex flex-col sm:flex-row lg:flex-col gap-3 shrink-0">
            <div className="p-3 bg-elevated rounded border border-divider text-xs">
              <div className="text-text-secondary font-mono uppercase text-[0.65rem] tracking-wider">Database Status</div>
              <div className="text-text-primary font-semibold mt-0.5 flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-success" />
                SQLite Active ({dashboardData.totalLogs.toLocaleString()} flows)
              </div>
            </div>
            <div className="flex flex-wrap gap-2">
              <button 
                onClick={() => navigate('/ingest')}
                className="btn-primary flex items-center gap-2 text-xs py-2 px-3 justify-center"
              >
                <FiHardDrive size={14} /> Ingest Data
              </button>
              <button 
                onClick={() => navigate('/incidents')}
                className="btn-outline flex items-center gap-2 text-xs py-2 px-3 justify-center"
              >
                <FiAlertCircle size={14} /> Threat Events
              </button>
              <button 
                onClick={() => navigate('/investigation')}
                className="btn-outline flex items-center gap-2 text-xs py-2 px-3 justify-center"
              >
                <FiCpu size={14} /> Incident Investigation
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* Real Database Statistics Grid */}
      <div className="space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-bold text-text-primary">
              {scope === "detected"
                ? "New Pipeline Detections"
                : scope === "historical"
                ? "Historical Telemetry Archive"
                : "Combined Telemetry Overview"}
            </h2>
            <p className="text-xs text-text-secondary">
              {scope === "detected"
                ? "Showing only events processed from newly uploaded datasets or authorized traffic sources."
                : scope === "historical"
                ? "Preserved prior records — clearly separated from new detection activity."
                : "Aggregate view across both historical records and newly processed detections."}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <ScopeFilter
              value={scope}
              onChange={setScope}
              counts={{
                detected: Number(dashboardData.newFlowCount || 0),
                historical: Number(dashboardData.historicalRecordsCount || 0),
                all: Number(dashboardData.newFlowCount || 0) + Number(dashboardData.historicalRecordsCount || 0),
              }}
            />
            <span className="text-xs font-mono text-text-secondary">
              {error ? error : "Live Sync"}
            </span>
          </div>
        </div>

        {/* Separated Provenance Status Strip */}
        <div className="soc-card p-3 bg-elevated/50 flex flex-wrap items-center justify-between gap-3 text-[0.7rem] font-mono">
          <div className="flex flex-wrap items-center gap-4">
            <span>
              New Threat Detections:{" "}
              <strong className={Number(dashboardData.newDetectionsCount || 0) > 0 ? "text-danger" : "text-success"}>
                {Number(dashboardData.newDetectionsCount || 0).toLocaleString()}
              </strong>
            </span>
            <span className="text-text-muted">|</span>
            <span>
              Escalated Incidents:{" "}
              <strong className="text-primary">
                {Number(dashboardData.escalatedIncidentsCount || 0).toLocaleString()}
              </strong>
            </span>
            <span className="text-text-muted">|</span>
            <span>
              Historical Records:{" "}
              <strong className="text-text-primary">
                {Number(dashboardData.historicalRecordsCount || 0).toLocaleString()}
              </strong>
            </span>
            <span className="text-text-muted">|</span>
            <span>
              Processing Runs:{" "}
              <strong className="text-text-primary">
                {Number(dashboardData.totalRuns || 0).toLocaleString()}
              </strong>
            </span>
          </div>
          {Number(dashboardData.newDetectionsCount || 0) === 0 && (
            <span className="badge-neutral">Zero New Detections</span>
          )}
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <MetricCard 
            title="Total Evaluated Flows" 
            value={dashboardData.totalLogs} 
            icon={FiActivity} 
            subtitle="Benchmark & forensic flows in SQLite"
            badgeText="Buffer Records"
          />
          <MetricCard 
            title="Model-Classified Low Risk" 
            value={dashboardData.lowCount} 
            icon={FiShield} 
            colorClass="bg-success/10 text-success border-success/20"
            subtitle={`${dashboardData.lowPercentage}% model-scored as normal/benign`}
            badgeText="Predicted Low"
          />
          <MetricCard 
            title="Model-Flagged Elevated Risk" 
            value={dashboardData.suspiciousEvents} 
            icon={FiAlertCircle} 
            colorClass="bg-danger/10 text-danger border-danger/20"
            subtitle={`${(dashboardData.mediumPercentage + dashboardData.highPercentage).toFixed(1)}% model-scored Medium / High`}
            badgeText="Predicted Risk"
          />
          <MetricCard 
            title="Model-Classified High Risk" 
            value={dashboardData.highCount || dashboardData.activeIncidents} 
            icon={FiTarget} 
            colorClass={dashboardData.riskLevel === 'High' ? 'bg-danger/10 text-danger border-danger/20' : 'bg-warning/10 text-warning border-warning/20'}
            subtitle={`Automated triage posture: ${dashboardData.riskLevel} Risk`}
            badgeText="Predicted High"
          />
        </div>
      </div>

      {/* Detailed Analytics Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Temporal Traffic Map */}
        <div className="lg:col-span-2 soc-card p-5 flex flex-col justify-between">
          <div>
            <div className="flex justify-between items-center mb-2">
              <div className="flex items-center gap-2">
                <FiTrendingUp className="text-primary" size={16} />
                <h3 className="text-sm font-bold text-text-primary">Traffic Sequence Distribution</h3>
              </div>
              <span className="text-xs font-mono text-text-secondary">24-Hour Telemetry Volume</span>
            </div>
            <p className="text-xs text-text-secondary mb-4">
              Hourly flow density across all recorded incidents stored in the forensic repository.
            </p>
          </div>

          <div className="h-64 w-full">
            {!isEmpty && dashboardData.lineChartData.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={dashboardData.lineChartData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke={chartColors.grid} vertical={false} />
                  <XAxis 
                    dataKey="name" 
                    axisLine={{ stroke: chartColors.axis }}
                    tickLine={false} 
                    tick={{ fill: chartColors.tick, fontSize: 11, fontFamily: 'IBM Plex Mono' }} 
                    dy={5}
                  />
                  <YAxis 
                    axisLine={{ stroke: chartColors.axis }}
                    tickLine={false} 
                    tick={{ fill: chartColors.tick, fontSize: 11, fontFamily: 'IBM Plex Mono' }} 
                  />
                  <Tooltip 
                    contentStyle={{ backgroundColor: chartColors.tooltipBg, border: `1px solid ${chartColors.tooltipBorder}`, borderRadius: '6px', boxShadow: '0 4px 12px rgba(0,0,0,0.15)' }}
                    itemStyle={{ color: chartColors.primary, fontSize: '12px', fontFamily: 'IBM Plex Mono' }}
                    labelStyle={{ color: chartColors.tooltipLabel, fontWeight: 'bold', fontSize: '11px', marginBottom: '2px' }}
                  />
                  <Area 
                    type="monotone" 
                    dataKey="value" 
                    name="Flow Count"
                    stroke={chartColors.primary} 
                    strokeWidth={2}
                    fillOpacity={0.16} 
                    fill={chartColors.primary} 
                  />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex flex-col items-center justify-center text-text-muted space-y-2 bg-elevated rounded">
                <FiClock size={24} className="text-text-muted" />
                <div className="font-mono text-xs uppercase tracking-wider">No Telemetry Recorded</div>
              </div>
            )}
          </div>
        </div>

        {/* Vector Intelligence Breakdown */}
        <div className="soc-card p-5 flex flex-col justify-between">
          <div>
            <div className="flex justify-between items-center mb-2">
              <div className="flex items-center gap-2">
                <FiLayers className="text-primary" size={16} />
                <h3 className="text-sm font-bold text-text-primary">Threat Vector & Category Distribution</h3>
              </div>
              <span className="text-[0.65rem] font-mono text-text-muted uppercase px-1.5 py-0.5 rounded bg-elevated border border-divider">
                Telemetry Buffer
              </span>
            </div>
            <p className="text-xs text-text-secondary mb-4 leading-relaxed">
              Categorical distribution across ingested flow telemetry. For ML-analyzed flows, categories reflect multiclass model inferences; for raw benchmark imports, categories reflect stored dataset labels.
            </p>
          </div>

          <div className="h-64 w-full">
            {!isEmpty && dashboardData.barChartData.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={dashboardData.barChartData} layout="vertical" margin={{ top: 0, right: 20, left: 20, bottom: 0 }}>
                  <XAxis type="number" hide />
                  <YAxis 
                    dataKey="name" 
                    type="category" 
                    axisLine={false} 
                    tickLine={false} 
                    tick={{ fill: chartColors.tick, fontSize: 10, fontFamily: 'IBM Plex Mono' }}
                    width={90}
                  />
                  <Tooltip 
                    contentStyle={{ backgroundColor: chartColors.tooltipBg, border: `1px solid ${chartColors.tooltipBorder}`, borderRadius: '6px' }}
                    itemStyle={{ color: chartColors.primary, fontSize: '12px', fontFamily: 'IBM Plex Mono' }}
                    labelStyle={{ color: chartColors.tooltipLabel, fontWeight: 'bold', fontSize: '11px' }}
                  />
                  <Bar dataKey="value" name="Occurrences" radius={[0, 3, 3, 0]} barSize={14}>
                    {dashboardData.barChartData.map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={index === 0 ? chartColors.danger : index === 1 ? chartColors.warning : chartColors.primary} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex flex-col items-center justify-center text-text-muted space-y-2 bg-elevated rounded">
                <FiAlertCircle size={24} className="text-text-muted" />
                <div className="font-mono text-xs uppercase tracking-wider">No Threat Vectors Found</div>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Recent Incidents Table */}
      <div className="soc-card overflow-hidden">
        <div className="px-6 py-4 border-b border-divider flex justify-between items-center bg-elevated">
          <div>
            <h3 className="text-sm font-bold text-text-primary">Recent Model-Evaluated Flow Records</h3>
            <p className="text-xs text-text-secondary">Chronological log of priority-flagged flow records (Medium & High risk)</p>
          </div>
          <button 
            onClick={() => navigate('/incidents')} 
            className="btn-outline text-xs flex items-center gap-1.5 py-1.5 px-3"
          >
            <span>View All Incidents</span>
            <FiExternalLink size={12} />
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="soc-table">
            <thead>
              <tr>
                <th className="w-10">Risk</th>
                <th>Action</th>
                <th>Network Endpoints</th>
                <th>Threat Category</th>
                <th>Score</th>
                <th className="text-right">Observed Time</th>
              </tr>
            </thead>
            <tbody>
              {dashboardData.recentAlerts.length > 0 ? (
                dashboardData.recentAlerts.map((alert) => (
                  <tr 
                    key={alert.id} 
                    className="cursor-pointer hover:bg-elevated transition-colors"
                    onClick={() => navigate('/incidents')}
                  >
                    <td>
                      <span className={`badge ${
                        alert.riskLevel === 'High' ? 'badge-danger' : 
                        alert.riskLevel === 'Medium' ? 'badge-warning' : 'badge-success'
                      }`}>
                        {alert.riskLevel || 'Low'}
                      </span>
                    </td>
                    <td className="text-text-primary font-medium text-xs">
                      {alert.action || "Traffic Monitored"}
                    </td>
                    <td className="font-mono text-xs text-text-secondary">
                      {alert.sourceIp || "0.0.0.0"} → {alert.destinationIp || "0.0.0.0"}
                    </td>
                    <td className="text-xs font-semibold text-text-primary">
                      {alert.category || "General Traffic"}
                    </td>
                    <td className="font-mono text-xs text-text-secondary">
                      {typeof alert.threatScore === 'number' ? alert.threatScore.toFixed(1) : (alert.threatScore || "N/A")}
                    </td>
                    <td className="text-right font-mono text-xs text-text-secondary">
                      {formatTimestamp(alert.timestamp, { dateStyle: 'short', timeStyle: 'short', fallback: 'N/A' })}
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan="6" className="p-8 text-center text-xs font-mono text-text-secondary">
                    {scope === "detected"
                      ? "Zero new threat detections. Upload a dataset or ingest an authorized traffic source to trigger ML detection, or switch scope to Historical."
                      : "No threat alerts recorded in the selected scope."}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Benchmark & Demo Dataset Notice */}
      <div className="soc-card p-4 bg-elevated/70 border-l-4 border-l-amber-500 border border-divider flex flex-col md:flex-row items-start md:items-center justify-between gap-4 text-xs text-text-secondary">
        <div className="flex items-start gap-3">
          <FiInfo size={20} className="text-amber-600 shrink-0 mt-0.5" />
          <div>
            <span className="font-semibold text-text-primary">Benchmark & Demonstration Telemetry Disclosure: </span>
            All database telemetry and classifications shown originate from offline academic research datasets (such as CSE-CIC-IDS2018 and UNSW-NB15) or synthetic test captures. 
            Classifications, threat scores, and risk distributions reflect automated statistical model predictions for experimental demonstration and investigation workflows—not confirmed real-world security breaches or evidence of operational production accuracy.
          </div>
        </div>
        <div className="flex gap-2 shrink-0">
          <Link to="/investigation" className="btn-outline text-xs py-1.5 px-3">
            Incident Investigation
          </Link>
          <Link to="/reports" className="btn-outline text-xs py-1.5 px-3">
            Reports
          </Link>
          <Link to="/timeline" className="btn-outline text-xs py-1.5 px-3">
            Timeline
          </Link>
        </div>
      </div>
    </div>
  );
}
