import React, { useState, useEffect } from "react";
import {
  FiCpu,
  FiZap,
  FiShield,
  FiAlertTriangle,
  FiClock,
  FiActivity,
  FiFileText,
  FiDownload,
  FiRefreshCw,
  FiSearch,
  FiInfo,
  FiCheckCircle,
  FiArrowRight,
  FiFilter,
  FiLayers,
  FiSliders,
  FiSend,
  FiChevronDown,
  FiChevronUp
} from "react-icons/fi";
import jsPDF from "jspdf";
import autoTable from "jspdf-autotable";
import { generateComprehensiveInvestigationPdf } from "../utils/investigationReportPdf.js";
import { getIncidents, getIncidentExplanation, chatWithAI } from "../services/api.js";
import { formatTimeOnly, formatTimestamp, parseTimestamp } from "../utils/formatUtils.js";
import { ForensiAIMark } from "../components/ForensiAILogo.jsx";
import ScopeFilter from "../components/ScopeFilter.jsx";

// MITRE ATT&CK Knowledge Mapping matching backend server/knowledge_base.js
const MITRE_KNOWLEDGE_MAP = [
  { keywords: ["port_scan", "port scan", "portscan"], id: "T1046", name: "Network Service Discovery", tactic: "Discovery" },
  { keywords: ["dos_simulation", "dos", "denial of service", "ddos", "hoic", "loic"], id: "T1498", name: "Network Denial of Service", tactic: "Impact" },
  { keywords: ["brute_force", "brute force", "bruteforce"], id: "T1110", name: "Brute Force", tactic: "Credential Access" },
  { keywords: ["web_attack_simulation", "web attack", "web_attack", "sqli", "xss", "sql injection"], id: "T1190", name: "Exploit Public-Facing Application", tactic: "Initial Access" },
  { keywords: ["phish", "phishing"], id: "T1566", name: "Phishing", tactic: "Initial Access" },
  { keywords: ["ransomware", "ransom"], id: "T1486", name: "Data Encrypted for Impact", tactic: "Impact" },
  { keywords: ["malware", "virus", "trojan"], id: "T1204", name: "User Execution", tactic: "Execution" }
];

const GENERAL_KNOWLEDGE_BASE = {
  phishing: {
    technique: "Phishing",
    description: "Suspicious communication designed to trick users into revealing information or opening malicious content.",
    mitigation: [
      "Verify the sender and source of the communication.",
      "Avoid opening suspicious links or attachments.",
      "Enable multi-factor authentication.",
      "Report suspected phishing activity to the security team."
    ]
  },
  malware: {
    technique: "Malware Activity",
    description: "Malicious software detected or suspected on a network endpoint.",
    mitigation: [
      "Isolate the affected system from the local subnet.",
      "Execute an approved forensic scanning routine.",
      "Preserve volatile memory dump and host logs.",
      "Remove artifacts after forensic validation."
    ]
  },
  ransomware: {
    technique: "Ransomware / Extortion",
    description: "Malicious activity involving unauthorized encryption or staging for extortion.",
    mitigation: [
      "Immediately isolate affected nodes from internal networks.",
      "Preserve forensic evidence and memory state before shutdown.",
      "Identify patient-zero initial ingress point.",
      "Restore affected volumes from verified offline backups."
    ]
  },
  credential: {
    technique: "Credential Attack",
    description: "Activity involving suspected theft, brute force, or misuse of credentials.",
    mitigation: [
      "Force immediate password rotation for affected user accounts.",
      "Enforce hardware-backed multi-factor authentication.",
      "Review authentication telemetry for anomalous session tokens.",
      "Audit active directory / IAM privileges for unauthorized escalation."
    ]
  },
  dos: {
    technique: "Denial of Service (DoS / DDoS)",
    description: "High-volume packet flood targeting network perimeter or application availability.",
    mitigation: [
      "Deploy border router rate-limiting on incoming flood traffic.",
      "Engage upstream cloud scrubbing and CDN anti-DDoS protections.",
      "Implement ephemeral SYN-cookies and connection drop filters.",
      "Blackhole confirmed volumetric amplification source IPs at edge."
    ]
  },
  network: {
    technique: "Network Intrusion & Scanning",
    description: "Suspicious activity indicating unauthorized port scanning, probe sweeps, or lateral pivoting.",
    mitigation: [
      "Review edge firewall ACLs and drop unsolicited reconnaissance traffic.",
      "Verify host-level listening services on targeted ports.",
      "Block confirmed malicious scanning source IPs at perimeter.",
      "Escalate target node to enhanced logging and audit capture."
    ]
  },
  default: {
    technique: "General Security Telemetry Baseline",
    description: "Security telemetry event requiring standard baseline verification and correlation.",
    mitigation: [
      "Preserve raw flow capture and security logs.",
      "Correlate source and destination IP telemetry with threat intelligence feeds.",
      "Monitor affected endpoints for anomalous secondary activity.",
      "Follow standard SOC Tier-1 triage protocols."
    ]
  }
};

function resolveMitreIntelligence(category = "", riskLevel = "") {
  const normRisk = String(riskLevel || "").toLowerCase();
  const text = String(category || "").toLowerCase();

  if (normRisk === "low" || normRisk === "benign" || text.includes("benign") || text.includes("normal")) {
    return null;
  }

  for (const entry of MITRE_KNOWLEDGE_MAP) {
    if (entry.keywords.some(kw => text.includes(kw))) {
      return { id: entry.id, name: entry.name, tactic: entry.tactic };
    }
  }

  return null;
}

function resolveMitigationKnowledge(category = "") {
  const text = String(category || "").toLowerCase();
  if (text.includes("phish")) return GENERAL_KNOWLEDGE_BASE.phishing;
  if (text.includes("ransom")) return GENERAL_KNOWLEDGE_BASE.ransomware;
  if (text.includes("malware") || text.includes("virus") || text.includes("trojan")) return GENERAL_KNOWLEDGE_BASE.malware;
  if (text.includes("brute") || text.includes("credential") || text.includes("password") || text.includes("login")) return GENERAL_KNOWLEDGE_BASE.credential;
  if (text.includes("dos") || text.includes("ddos") || text.includes("flood") || text.includes("hoic") || text.includes("loic")) return GENERAL_KNOWLEDGE_BASE.dos;
  if (text.includes("scan") || text.includes("probe") || text.includes("recon") || text.includes("network") || text.includes("intrusion")) return GENERAL_KNOWLEDGE_BASE.network;
  return GENERAL_KNOWLEDGE_BASE.default;
}

function parseIncidentRawData(rawStr) {
  if (!rawStr) return {};
  try {
    return typeof rawStr === "string" ? JSON.parse(rawStr) : rawStr;
  } catch (e) {
    return {};
  }
}

export default function AIInvestigationPage() {
  const [incidents, setIncidents] = useState([]);
  const [scope, setScope] = useState("all");
  const [loading, setLoading] = useState(true);
  const [selectedIncident, setSelectedIncident] = useState(null);
  const [explanation, setExplanation] = useState(null);
  const [loadingExplanation, setLoadingExplanation] = useState(false);

  // Filters & Controls
  const [timelineFilter, setTimelineFilter] = useState("all"); // 'all', 'high', 'medium', 'low'
  const [searchTerm, setSearchTerm] = useState("");
  const [sortOrder, setSortOrder] = useState("desc"); // 'desc' (newest first) or 'asc'

  // LLM AI Copilot State
  const [copilotLoading, setCopilotLoading] = useState(false);
  const [copilotResponse, setCopilotResponse] = useState(null);
  const [copilotPrompt, setCopilotPrompt] = useState("");
  const [generatingReport, setGeneratingReport] = useState(false);

  useEffect(() => {
    fetchData(scope);
  }, [scope]);

  const fetchData = async (targetScope = scope) => {
    setLoading(true);
    try {
      const data = await getIncidents({ limit: 1000, scope: targetScope, includeBenign: false });
      const list = Array.isArray(data) ? data : [];
      setIncidents(list);

      // Auto-select the first high-risk incident or first available incident for deep dive
      if (list.length > 0) {
        const primaryTarget = list.find(e => String(e.riskLevel).toLowerCase() === "high") || list[0];
        handleSelectIncident(primaryTarget);
      } else {
        setSelectedIncident(null);
        setExplanation(null);
      }
    } catch (err) {
      console.error("Failed to fetch incident telemetry:", err);
      setIncidents([]);
      setSelectedIncident(null);
      setExplanation(null);
    } finally {
      setLoading(false);
    }
  };

  const handleSelectIncident = async (incident) => {
    if (!incident) return;
    setSelectedIncident(incident);
    setLoadingExplanation(true);
    setExplanation(null);

    try {
      const expData = await getIncidentExplanation(incident.id);
      setExplanation(expData);
    } catch (err) {
      console.warn("Live SHAP explanation endpoint returned warning, extracting cached metadata:", err);
      // Graceful local fallback extraction from raw_data
      const raw = parseIncidentRawData(incident.raw_data);
      const mitre = resolveMitreIntelligence(incident.category, incident.riskLevel);
      setExplanation({
        incidentId: incident.id,
        sourceIp: incident.sourceIp,
        destinationIp: incident.destinationIp,
        destinationPort: incident.destinationPort || raw["Dst Port"] || raw.destinationPort,
        protocol: incident.protocol || raw["Protocol"] || raw.protocol,
        mitre,
        status: "fallback",
        model: raw.mlModel || "Combined XGBoost + Isolation Forest",
        predicted_class: raw.mlPredictedClass !== undefined ? raw.mlPredictedClass : (incident.riskLevel === 'High' ? 1 : 0),
        prediction_label: raw.mlPrediction || (incident.riskLevel === 'High' ? 'ATTACK' : 'BENIGN'),
        attack_probability: raw.mlAttackProbability !== undefined ? raw.mlAttackProbability : (incident.threatScore ? incident.threatScore / 100 : 0.0),
        anomaly: raw.mlAnomaly !== undefined ? raw.mlAnomaly : (incident.riskLevel === 'High'),
        anomaly_label: raw.mlAnomalyLabel || (incident.riskLevel === 'High' ? 'YES' : 'NO'),
        anomaly_score: raw.mlAnomalyScore !== undefined ? raw.mlAnomalyScore : null,
        risk_level: incident.riskLevel || "Low",
        attack_type: raw.mlAttackType || incident.category || "Unknown Attack",
        top_features: []
      });
    } finally {
      setLoadingExplanation(false);
    }
  };

  // LLM Query Execution
  const handleAskCopilot = async (customPrompt) => {
    const promptToSend = (customPrompt || copilotPrompt || "").trim();
    if (!promptToSend || copilotLoading) return;

    const raw = selectedIncident ? parseIncidentRawData(selectedIncident.raw_data) : {};
    const knowledge = selectedIncident ? resolveMitigationKnowledge(selectedIncident.category) : null;
    const incidentContext = selectedIncident ? {
      id: selectedIncident.id,
      sourceIp: selectedIncident.sourceIp,
      destinationIp: selectedIncident.destinationIp,
      destinationPort: selectedIncident.destinationPort || explanation?.destinationPort || raw["Dst Port"],
      protocol: selectedIncident.protocol || explanation?.protocol || raw["Protocol"],
      category: selectedIncident.category,
      riskLevel: selectedIncident.riskLevel,
      threatScore: selectedIncident.threatScore,
      groundTruthLabel: explanation?.groundTruthLabel || raw.ground_truth_label || raw.Label || null,
      groundTruthScenario: explanation?.groundTruthScenario || raw.scenario || null,
      groundTruthMitre: explanation?.groundTruthMitre || raw.ground_truth_mitre_id || null,
      prediction_label: explanation?.prediction_label || raw.mlPrediction || (selectedIncident.riskLevel === "High" ? "ATTACK" : "BENIGN"),
      attack_probability: explanation?.attack_probability !== undefined ? explanation.attack_probability : (raw.mlAttackProbability !== undefined ? raw.mlAttackProbability : (selectedIncident.threatScore ? selectedIncident.threatScore / 100 : 0)),
      anomaly: explanation?.anomaly !== undefined ? explanation.anomaly : (raw.mlAnomaly !== undefined ? raw.mlAnomaly : (selectedIncident.riskLevel === "High")),
      anomaly_label: explanation?.anomaly_label || raw.mlAnomalyLabel || (selectedIncident.riskLevel === "High" ? "YES" : "NO"),
      anomaly_score: explanation?.anomaly_score !== undefined ? explanation.anomaly_score : (raw.mlAnomalyScore !== undefined ? raw.mlAnomalyScore : null),
      top_features: explanation?.top_features || [],
      mitre: explanation?.mitre || resolveMitreIntelligence(selectedIncident.category, selectedIncident.riskLevel),
      remediation: knowledge?.mitigation || []
    } : null;

    setCopilotLoading(true);
    try {
      const result = await chatWithAI(promptToSend, incidentContext);
      setCopilotResponse({
        prompt: promptToSend,
        text: result.response,
        source: result.source || "rule_engine",
        model: result.model || "llama3.2:1b"
      });
    } catch (err) {
      setCopilotResponse({
        prompt: promptToSend,
        text: "SOC telemetry link interrupted. Please verify Ollama service availability.",
        source: "rule_engine",
        model: "offline"
      });
    } finally {
      setCopilotLoading(false);
      setCopilotPrompt("");
    }
  };

  // --- Dynamic Telemetry Calculations (No Mocking) ---
  const totalEvents = incidents.length;
  const highRiskEvents = incidents.filter(e => String(e.riskLevel).toLowerCase() === "high");
  const medRiskEvents = incidents.filter(e => String(e.riskLevel).toLowerCase() === "medium");
  const lowRiskEvents = incidents.filter(e => String(e.riskLevel).toLowerCase() === "low");

  const highRiskCount = highRiskEvents.length;
  const medRiskCount = medRiskEvents.length;
  const lowRiskCount = lowRiskEvents.length;

  const highPct = totalEvents > 0 ? ((highRiskCount / totalEvents) * 100).toFixed(1) : "0.0";
  const medPct = totalEvents > 0 ? ((medRiskCount / totalEvents) * 100).toFixed(1) : "0.0";
  const lowPct = totalEvents > 0 ? ((lowRiskCount / totalEvents) * 100).toFixed(1) : "0.0";

  const avgThreatScore = totalEvents > 0
    ? (incidents.reduce((acc, curr) => acc + (parseFloat(curr.threatScore) || 0), 0) / totalEvents).toFixed(1)
    : "0.0";

  // Category distributions
  const categoryCounts = {};
  incidents.forEach(e => {
    const cat = e.category || "Unclassified";
    categoryCounts[cat] = (categoryCounts[cat] || 0) + 1;
  });
  const sortedCategories = Object.entries(categoryCounts).sort((a, b) => b[1] - a[1]);

  // Primary Attack Category (prioritize non-benign if present)
  const attackCategories = sortedCategories.filter(([cat]) => {
    const c = cat.toLowerCase();
    return c !== "general traffic" && c !== "normal traffic" && c !== "benign";
  });
  const primaryAttackCategory = attackCategories[0]?.[0] || sortedCategories[0]?.[0] || "Normal Traffic";

  // Top Source IP (exclude 0.0.0.0 if specific IPs exist)
  const sourceIpCounts = {};
  incidents.forEach(e => {
    const ip = e.sourceIp;
    if (ip) sourceIpCounts[ip] = (sourceIpCounts[ip] || 0) + 1;
  });
  const sortedIps = Object.entries(sourceIpCounts).sort((a, b) => b[1] - a[1]);
  const nonZeroIps = sortedIps.filter(([ip]) => ip !== "0.0.0.0");
  const leadSourceIp = nonZeroIps[0]?.[0] || sortedIps[0]?.[0] || "0.0.0.0";

  // Posture Determination
  let postureStatus = "STABLE";
  let postureVerdict = "Telemetry baseline is within operational security boundaries.";
  if (highRiskCount > 10 || parseFloat(highPct) >= 20) {
    postureStatus = "CRITICAL";
    postureVerdict = "Active multi-vector attack sequence detected. Immediate containment required.";
  } else if (highRiskCount > 0 || medRiskCount > 10) {
    postureStatus = "HIGH";
    postureVerdict = "Correlated high-severity anomalies detected in current forensic buffer.";
  } else if (medRiskCount > 0) {
    postureStatus = "ELEVATED";
    postureVerdict = "Suspicious traffic anomalies observed; continuous monitoring escalated.";
  }

  // Primary MITRE Intelligence & Mitigation for buffer
  const primaryMitre = resolveMitreIntelligence(primaryAttackCategory, postureStatus);
  const primaryKnowledge = resolveMitigationKnowledge(primaryAttackCategory);

  // Dynamic Executive Summary Text
  const executiveSummaryText = totalEvents === 0
    ? "No forensic signals currently indexed in the active buffer. Ingest network packet logs or CSV datasets to initiate forensic correlation."
    : `SOC correlation engine analyzed ${totalEvents} telemetry signals. Correlation identified ${highRiskCount} high-severity anomalies (${highPct}%) and ${medRiskCount} medium-severity events (${medPct}%). The predominant threat pattern is '${primaryAttackCategory}', with top suspicious traffic originating from ${leadSourceIp}. Evaluated attack vectors include ${sortedCategories.slice(0, 3).map(([c, n]) => `${c} (${n})`).join(", ")}.`;

  // Dynamic Response Playbook (Human-in-the-loop)
  const dynamicPlaybook = [
    {
      id: "ACT-01",
      category: "Perimeter Containment",
      title: `Block Malicious Ingress from ${leadSourceIp}`,
      detail: `Deploy an explicit drop rule on external gateway firewalls for source IP ${leadSourceIp}.`,
      scope: "Network Perimeter"
    },
    {
      id: "ACT-02",
      category: "Endpoint Isolation",
      title: `Isolate Targeted Nodes from Subnet`,
      detail: selectedIncident?.destinationIp && selectedIncident.destinationIp !== "0.0.0.0"
        ? `Quarantine host ${selectedIncident.destinationIp} from broadcast domain to prevent lateral pivoting.`
        : "Quarantine affected host endpoints from the internal broadcast domain.",
      scope: "Host Infrastructure"
    },
    {
      id: "ACT-03",
      category: "Port & Protocol Hardening",
      title: `Restrict Ingress on Target Port ${selectedIncident?.destinationPort || "Services"}`,
      detail: selectedIncident?.destinationPort
        ? `Review ACL rules for port ${selectedIncident.destinationPort} (${selectedIncident.protocol || "TCP/UDP"}) and verify active daemon configurations.`
        : "Review exposed network service ports and enforce strict ingress filtering.",
      scope: "Access Control"
    },
    {
      id: "ACT-04",
      category: "Credential Governance",
      title: "Enforce Credential Revocation & Audit",
      detail: "Invalidate active session tokens for associated user accounts and verify multi-factor authentication enrollment.",
      scope: "Identity & IAM"
    },
    {
      id: "ACT-05",
      category: "Forensic Evidence",
      title: "Preserve Host Memory Dumps & Packet Captures",
      detail: "Extract volatile RAM dumps from impacted endpoints and retain raw PCAP streams for chain-of-custody verification.",
      scope: "Forensic Integrity"
    }
  ];

  // Append MITRE-specific mitigations if available
  if (primaryKnowledge?.mitigation?.length > 0) {
    primaryKnowledge.mitigation.slice(0, 2).forEach((mit, idx) => {
      dynamicPlaybook.push({
        id: `MIT-0${idx + 1}`,
        category: "MITRE ATT&CK Mitigation",
        title: mit,
        detail: `Tactical recommendation aligned with ${primaryMitre ? `${primaryMitre.id} (${primaryMitre.name})` : primaryKnowledge.technique}.`,
        scope: "Tactical Defense"
      });
    });
  }

  // --- Attack Timeline Events (Sorted & Filtered) ---
  const filteredEvents = incidents
    .filter(ev => {
      if (timelineFilter === "high") return String(ev.riskLevel).toLowerCase() === "high";
      if (timelineFilter === "medium") return String(ev.riskLevel).toLowerCase() === "medium";
      if (timelineFilter === "low") return String(ev.riskLevel).toLowerCase() === "low";
      return true;
    })
    .filter(ev => {
      if (!searchTerm.trim()) return true;
      const term = searchTerm.toLowerCase();
      return (
        String(ev.action || "").toLowerCase().includes(term) ||
        String(ev.category || "").toLowerCase().includes(term) ||
        String(ev.sourceIp || "").toLowerCase().includes(term) ||
        String(ev.destinationIp || "").toLowerCase().includes(term)
      );
    })
    .sort((a, b) => {
      const dateA = parseTimestamp(a.timestamp);
      const dateB = parseTimestamp(b.timestamp);
      const timeA = dateA ? dateA.getTime() : 0;
      const timeB = dateB ? dateB.getTime() : 0;
      return sortOrder === "desc" ? timeB - timeA : timeA - timeB;
    });

  // Selected Incident Metadata Details
  const selectedRaw = selectedIncident ? parseIncidentRawData(selectedIncident.raw_data) : {};
  const selectedSourceLabel = selectedRaw.Label || selectedRaw.label || selectedRaw.category || null;
  const selectedPredictedClass = explanation?.prediction_label || selectedRaw.mlPrediction || (selectedIncident?.riskLevel === "High" ? "ATTACK" : "BENIGN");
  const selectedAttackProb = explanation?.attack_probability !== undefined
    ? (explanation.attack_probability * 100).toFixed(1)
    : selectedRaw.mlAttackProbability !== undefined
      ? (selectedRaw.mlAttackProbability * 100).toFixed(1)
      : selectedIncident?.threatScore !== undefined
        ? parseFloat(selectedIncident.threatScore).toFixed(1)
        : null;

  const selectedAnomalyFlag = explanation?.anomaly !== undefined
    ? explanation.anomaly
    : selectedRaw.mlAnomaly !== undefined
      ? selectedRaw.mlAnomaly
      : (selectedIncident?.riskLevel === "High");

  const selectedAnomalyScore = explanation?.anomaly_score !== undefined && explanation.anomaly_score !== null
    ? Number(explanation.anomaly_score).toFixed(4)
    : selectedRaw.mlAnomalyScore !== undefined && selectedRaw.mlAnomalyScore !== null
      ? Number(selectedRaw.mlAnomalyScore).toFixed(4)
      : null;

  const selectedMitre = explanation?.mitre || (selectedIncident ? resolveMitreIntelligence(selectedIncident.category, selectedIncident.riskLevel) : null);

  // --- Comprehensive PDF Report Generation ---
  const handleGenerateReport = async () => {
    setGeneratingReport(true);
    try {
      const targetInc = selectedIncident || (events.length > 0 ? events[0] : null);
      if (!targetInc) {
        console.warn("No incidents available to generate report.");
        return;
      }

      await generateComprehensiveInvestigationPdf({
        jsPDF,
        autoTable,
        incident: targetInc,
        explanation: {
          ...explanation,
          mitre: selectedMitre
        },
        bufferSummary: {
          totalEvents,
          highRiskCount,
          medRiskCount,
          lowRiskCount,
          primaryAttackCategory,
          leadSourceIp,
          avgThreatScore,
          postureStatus
        },
        timelineEvents: events,
        returnBuffer: false
      });
    } catch (err) {
      console.error("Comprehensive PDF generation failed:", err);
    } finally {
      setGeneratingReport(false);
    }
  };

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center h-[65vh] gap-4">
        <div className="relative flex items-center justify-center">
          <div className="h-16 w-16 rounded-full border-2 border-divider border-t-primary animate-spin" />
          <div className="absolute">
            <ForensiAIMark size={30} />
          </div>
        </div>
        <span className="text-xs font-bold text-primary tracking-[0.2em] uppercase font-mono text-center">
          Correlating Incident Investigation Telemetry &amp; Threat Buffer...
        </span>
      </div>
    );
  }

  return (
    <div className="max-w-7xl mx-auto space-y-8 animate-fade-in pb-24">
      {/* Page Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-divider pb-6">
        <div>
          <div className="flex items-center gap-3">
            <h1 className="text-2xl font-bold text-text-primary tracking-tight">Incident Investigation</h1>
            <span className="badge bg-primary/10 text-primary border-primary/20">SOC Intelligence v2.0</span>
          </div>
          <p className="text-xs text-text-secondary mt-1 font-mono">
            Investigate cybersecurity incidents through machine learning analysis, anomaly detection, explainable AI, MITRE ATT&CK mapping, chronological event reconstruction, and AI-assisted investigation.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <ScopeFilter value={scope} onChange={setScope} />
          <div className={`px-3 py-1.5 rounded-sm border text-[11px] font-mono font-bold uppercase tracking-wider ${
            postureStatus === 'CRITICAL' ? 'bg-danger/10 border-danger/30 text-danger' :
            postureStatus === 'HIGH' ? 'bg-warning/10 border-warning/30 text-warning' :
            postureStatus === 'ELEVATED' ? 'bg-warning/10 border-warning/30 text-warning' :
            'bg-success/10 border-success/30 text-success'
          }`}>
            Posture: {postureStatus}
          </div>

          <button
            onClick={() => fetchData(scope)}
            className="btn-outline flex items-center gap-2 text-xs"
            title="Refresh Forensic Telemetry"
          >
            <FiRefreshCw size={13} />
            Refresh
          </button>

          <button
            onClick={handleGenerateReport}
            disabled={generatingReport}
            className="btn-primary flex items-center gap-2 text-xs"
          >
            {generatingReport ? <FiRefreshCw className="animate-spin" size={13} /> : <FiDownload size={13} />}
            Generate Investigation Report
          </button>
        </div>
      </div>

      {/* Top Metric Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="soc-card p-4">
          <div className="flex justify-between items-start">
            <span className="label-mono">Indexed Telemetry</span>
            <FiActivity className="text-primary" size={16} />
          </div>
          <div className="text-2xl font-bold font-mono text-text-primary mt-2">{totalEvents.toLocaleString()}</div>
          <p className="text-[11px] text-text-secondary mt-1 font-mono">Active security flow signals</p>
        </div>

        <div className="soc-card p-4">
          <div className="flex justify-between items-start">
            <span className="label-mono">High-Severity Anomalies</span>
            <FiAlertTriangle className="text-danger" size={16} />
          </div>
          <div className="text-2xl font-bold font-mono text-danger mt-2">
            {highRiskCount.toLocaleString()} <span className="text-xs font-normal text-text-muted">({highPct}%)</span>
          </div>
          <p className="text-[11px] text-text-secondary mt-1 font-mono">Requiring immediate containment</p>
        </div>

        <div className="soc-card p-4">
          <div className="flex justify-between items-start">
            <span className="label-mono">Primary Attack Vector</span>
            <FiShield className="text-warning" size={16} />
          </div>
          <div className="text-base font-bold font-mono text-text-primary mt-2 truncate" title={primaryAttackCategory}>
            {primaryAttackCategory}
          </div>
          <p className="text-[11px] text-text-secondary mt-1 font-mono">Predominant telemetry pattern</p>
        </div>

        <div className="soc-card p-4">
          <div className="flex justify-between items-start">
            <span className="label-mono">Lead Threat Actor IP</span>
            <FiCpu className="text-primary" size={16} />
          </div>
          <div className="text-base font-bold font-mono text-text-primary mt-2 truncate" title={leadSourceIp}>
            {leadSourceIp}
          </div>
          <p className="text-[11px] text-text-secondary mt-1 font-mono">Top volumetric origin endpoint</p>
        </div>
      </div>

      {/* Main 2-Column Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left Column (2 Cols) */}
        <div className="lg:col-span-2 space-y-6">
          {/* Executive Synthesis Card */}
          <div className="soc-card p-6 relative overflow-hidden bg-surface">
            <div className="absolute top-0 right-0 p-8 opacity-5 text-text-primary pointer-events-none">
              <FiShield size={120} />
            </div>
            <div className="flex items-center gap-2 text-xs font-mono font-bold text-primary uppercase tracking-wider mb-3">
              <FiActivity /> Executive Synthesis & Forensic Correlation
            </div>
            <h2 className="text-lg font-bold text-text-primary mb-2 leading-tight">{postureVerdict}</h2>
            <p className="text-text-secondary leading-relaxed text-xs font-sans mb-5">{executiveSummaryText}</p>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="bg-elevated p-3 rounded-sm border border-divider">
                <div className="label-mono mb-1">Average Threat Score</div>
                <div className="text-sm font-mono font-bold text-text-primary">{avgThreatScore} <span className="text-text-muted text-[10px]">/ 100</span></div>
              </div>
              <div className="bg-elevated p-3 rounded-sm border border-divider">
                <div className="label-mono mb-1">Investigation Scope</div>
                <div className="text-sm font-mono font-bold text-text-primary">{sortedCategories.length} Categories</div>
              </div>
              <div className="bg-elevated p-3 rounded-sm border border-divider">
                <div className="label-mono mb-1">Investigation Status</div>
                <div className="text-sm font-mono font-bold text-primary">
                  {highRiskCount > 0 ? "Containment Active" : "Surveillance Baseline"}
                </div>
              </div>
            </div>
          </div>

          {/* Machine Learning & Explainability Panel (Deep Dive) */}
          <div className="soc-card p-6 bg-surface border-t-2 border-t-primary">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-4 pb-3 border-b border-divider">
              <div>
                <div className="flex items-center gap-2 text-xs font-mono font-bold text-primary uppercase tracking-wider">
                  <FiSliders /> ML Ensemble Decision & Feature Explainability
                </div>
                <p className="text-[11px] text-text-secondary mt-0.5 font-mono">
                  Supervised XGBoost classification, Isolation Forest outlier metrics, and SHAP attribution
                </p>
              </div>

              {selectedIncident && (
                <div className="text-right">
                  <span className="badge bg-elevated text-text-primary border-divider font-mono">
                    Incident #{selectedIncident.id}
                  </span>
                </div>
              )}
            </div>

            {loadingExplanation ? (
              <div className="py-12 text-center space-y-3">
                <div className="h-6 w-6 border-2 border-divider border-t-primary rounded-full animate-spin mx-auto" />
                <p className="text-xs text-text-muted font-mono uppercase tracking-wider">Calculating ML Inferences & SHAP Weights...</p>
              </div>
            ) : selectedIncident ? (
              <div className="space-y-6">
                {/* 4 Score Badges with Clear Distinctions */}
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                  {/* Ground Truth Label */}
                  <div className="bg-elevated p-3 rounded-sm border border-divider">
                    <div className="flex items-center justify-between mb-1">
                      <span className="label-mono">Ground-Truth Label</span>
                      <span className="text-[10px] text-text-muted font-mono" title="Dataset annotation tag">Baseline</span>
                    </div>
                    <div className="text-xs font-mono font-bold text-text-primary truncate" title={selectedSourceLabel || selectedIncident.category}>
                      {selectedSourceLabel || selectedIncident.category || "Unclassified"}
                    </div>
                    <div className="text-[10px] text-text-secondary mt-1">Pre-labeled reference</div>
                  </div>

                  {/* XGBoost Prediction */}
                  <div className="bg-elevated p-3 rounded-sm border border-divider">
                    <div className="flex items-center justify-between mb-1">
                      <span className="label-mono">XGBoost Prediction</span>
                      <span className={`badge ${selectedPredictedClass === 'ATTACK' ? 'badge-danger' : 'badge-success'}`}>
                        {selectedPredictedClass}
                      </span>
                    </div>
                    <div className="text-xs font-mono font-bold text-text-primary">
                      {selectedAttackProb ? `${selectedAttackProb}% Conf.` : "Evaluated"}
                    </div>
                    <div className="text-[10px] text-text-secondary mt-1">Supervised 43-feature tree</div>
                  </div>

                  {/* Isolation Forest Anomaly */}
                  <div className="bg-elevated p-3 rounded-sm border border-divider">
                    <div className="flex items-center justify-between mb-1">
                      <span className="label-mono">Isolation Forest</span>
                      <span className={`badge ${selectedAnomalyFlag ? 'badge-warning' : 'badge-success'}`}>
                        {selectedAnomalyFlag ? "OUTLIER" : "NORMAL"}
                      </span>
                    </div>
                    <div className="text-xs font-mono font-bold text-text-primary">
                      {selectedAnomalyScore !== null ? `Score: ${selectedAnomalyScore}` : "Tree Partitioning"}
                    </div>
                    <div className="text-[10px] text-text-secondary mt-1">&lt;0 indicates anomaly</div>
                  </div>

                  {/* Threat Score */}
                  <div className="bg-elevated p-3 rounded-sm border border-divider">
                    <div className="flex items-center justify-between mb-1">
                      <span className="label-mono">Threat Score</span>
                      <span className="badge bg-primary/10 text-primary border-primary/20">Metric</span>
                    </div>
                    <div className="text-xs font-mono font-bold text-text-primary">
                      {selectedIncident.threatScore || 0} / 100
                    </div>
                    <div className="text-[10px] text-text-secondary mt-1">Composite risk rating</div>
                  </div>
                </div>

                {/* Architecture Disclosure Notice */}
                <div className="p-3 bg-elevated/70 border border-divider rounded-sm text-[11px] text-text-secondary flex items-start gap-2.5">
                  <FiInfo className="text-primary mt-0.5 shrink-0" size={14} />
                  <div>
                    <span className="font-bold text-text-primary">Model Architecture Disclosure: </span>
                    Primary inference is powered by an ensemble of <span className="font-semibold text-text-primary">Supervised XGBoost (Gradient Boosted Decision Trees)</span> and <span className="font-semibold text-text-primary">Unsupervised Isolation Forest</span>.
                    This module does <span className="font-semibold text-danger">not</span> utilize an Artificial Neural Network (ANN) or Deep Learning architecture for packet classification.
                  </div>
                </div>

                {/* SHAP Feature Contribution Section */}
                <div className="space-y-3">
                  <div className="flex items-center justify-between">
                    <span className="label-mono text-text-primary">SHAP Top Feature Contributions (Impact on Classification)</span>
                    <span className="text-[10px] text-text-muted font-mono">TreeExplainer Attribution</span>
                  </div>

                  {explanation?.top_features && explanation.top_features.length > 0 ? (
                    <div className="space-y-2">
                      {explanation.top_features.map((feat, idx) => {
                        const isTowardAttack = feat.shap_value > 0 || feat.direction?.includes("toward ATTACK");
                        const absVal = Math.abs(feat.shap_value || 0);
                        const pctWidth = Math.min(Math.max(absVal * 100, 15), 100);

                        return (
                          <div key={idx} className="bg-elevated p-2.5 rounded-sm border border-divider text-xs">
                            <div className="flex justify-between items-center mb-1">
                              <span className="font-mono font-bold text-text-primary">{feat.feature}</span>
                              <div className="flex items-center gap-2">
                                <span className="font-mono text-text-secondary">Value: {Number(feat.value).toLocaleString()}</span>
                                <span className={`badge ${isTowardAttack ? 'badge-danger' : 'badge-success'}`}>
                                  {isTowardAttack ? "+ ATTACK" : "- BENIGN"} ({Number(feat.shap_value).toFixed(3)})
                                </span>
                              </div>
                            </div>
                            <div className="h-1.5 bg-surface rounded-full overflow-hidden border border-divider">
                              <div
                                className={`h-full ${isTowardAttack ? 'bg-danger' : 'bg-success'}`}
                                style={{ width: `${pctWidth}%` }}
                              />
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  ) : (
                    <div className="p-4 bg-elevated/40 border border-divider rounded-sm text-xs text-text-muted font-mono flex items-center gap-3">
                      <FiInfo className="text-text-muted shrink-0" size={16} />
                      <div>
                        SHAP real-time calculation is offline in this environment (Python runtime required). Telemetry features extracted directly from incident logs.
                      </div>
                    </div>
                  )}
                </div>

                {/* Network Packet Flow Coordinates */}
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-2 border-t border-divider text-[11px] font-mono">
                  <div>
                    <span className="text-text-muted">Source IP:</span>{" "}
                    <span className="text-text-primary font-semibold">{selectedIncident.sourceIp || "0.0.0.0"}</span>
                  </div>
                  <div>
                    <span className="text-text-muted">Destination IP:</span>{" "}
                    <span className="text-text-primary font-semibold">{selectedIncident.destinationIp || "0.0.0.0"}</span>
                  </div>
                  <div>
                    <span className="text-text-muted">Dest Port:</span>{" "}
                    <span className="text-text-primary font-semibold">{selectedIncident.destinationPort || selectedRaw["Dst Port"] || "N/A"}</span>
                  </div>
                  <div>
                    <span className="text-text-muted">Protocol:</span>{" "}
                    <span className="text-text-primary font-semibold">{selectedIncident.protocol || selectedRaw["Protocol"] || "TCP/UDP"}</span>
                  </div>
                </div>
              </div>
            ) : (
              <div className="py-8 text-center text-xs text-text-muted font-mono">
                Select an event from the timeline below to inspect machine learning predictions and SHAP explainability.
              </div>
            )}
          </div>

          {/* Attack Timeline Reconstruction */}
          <div className="soc-card p-6 bg-surface">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-5 pb-3 border-b border-divider">
              <div>
                <div className="flex items-center gap-2 text-xs font-mono font-bold text-text-primary uppercase tracking-wider">
                  <FiClock className="text-primary" /> Attack Timeline Reconstruction
                </div>
                <p className="text-[11px] text-text-secondary mt-0.5 font-mono">
                  Chronologically correlated security events ({filteredEvents.length} displayed)
                </p>
              </div>

              {/* Filters */}
              <div className="flex flex-wrap items-center gap-2">
                <div className="relative">
                  <input
                    type="text"
                    placeholder="Filter IP or category..."
                    value={searchTerm}
                    onChange={(e) => setSearchTerm(e.target.value)}
                    className="px-2.5 py-1 text-xs bg-elevated border border-divider rounded-sm font-mono text-text-primary placeholder:text-text-muted w-36 sm:w-44 focus:outline-none focus:border-primary"
                  />
                  <FiSearch className="absolute right-2 top-2 text-text-muted" size={11} />
                </div>

                <select
                  value={timelineFilter}
                  onChange={(e) => setTimelineFilter(e.target.value)}
                  className="px-2 py-1 text-xs bg-elevated border border-divider rounded-sm font-mono text-text-secondary focus:outline-none focus:border-primary"
                >
                  <option value="all">All Severities</option>
                  <option value="high">High Severity</option>
                  <option value="medium">Medium Severity</option>
                  <option value="low">Low Severity</option>
                </select>

                <button
                  onClick={() => setSortOrder(prev => prev === "desc" ? "asc" : "desc")}
                  className="px-2 py-1 text-xs bg-elevated border border-divider rounded-sm font-mono text-text-secondary hover:text-text-primary"
                  title="Toggle chronological sorting"
                >
                  {sortOrder === "desc" ? "Newest" : "Oldest"}
                </button>
              </div>
            </div>

            {/* Timeline Stream */}
            {filteredEvents.length === 0 ? (
              <div className="py-12 text-center text-xs text-text-muted font-mono uppercase tracking-widest">
                No security events matching current filter criteria.
              </div>
            ) : (
              <div className="space-y-4 max-h-[460px] overflow-y-auto pr-1">
                {filteredEvents.slice(0, 30).map((ev) => {
                  const isSelected = selectedIncident?.id === ev.id;
                  const isHigh = String(ev.riskLevel).toLowerCase() === "high";
                  const isMed = String(ev.riskLevel).toLowerCase() === "medium";

                  return (
                    <div
                      key={ev.id}
                      onClick={() => handleSelectIncident(ev)}
                      className={`p-3.5 rounded-sm border cursor-pointer transition-all ${
                        isSelected
                          ? "bg-primary/5 border-primary shadow-xs"
                          : "bg-elevated/60 border-divider hover:border-text-secondary/50 hover:bg-elevated"
                      }`}
                    >
                      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                        <div className="flex items-center gap-2.5">
                          <span className={`h-2.5 w-2.5 rounded-full shrink-0 ${
                            isHigh ? "bg-danger animate-pulse" : isMed ? "bg-warning" : "bg-success"
                          }`} />
                          <div>
                            <div className="flex items-center gap-2">
                              <h4 className="text-xs font-bold font-mono text-text-primary">
                                {ev.action || "Security Telemetry Signal"}
                              </h4>
                              <span className={`badge ${isHigh ? 'badge-danger' : isMed ? 'badge-warning' : 'badge-success'}`}>
                                {String(ev.riskLevel || 'Low').toUpperCase()}
                              </span>
                            </div>
                            <p className="text-[11px] text-text-secondary mt-0.5 font-mono">
                              Category: <span className="text-text-primary font-semibold">{ev.category || "Unclassified"}</span> | Threat Score: {ev.threatScore || 0}
                            </p>
                          </div>
                        </div>

                        <div className="text-left sm:text-right font-mono text-[11px] shrink-0">
                          <div className="text-primary font-semibold">
                            {formatTimestamp(ev.timestamp)}
                          </div>
                          <div className="text-text-muted text-[10px] mt-0.5">
                            {ev.sourceIp || "0.0.0.0"} &rarr; {ev.destinationIp || "0.0.0.0"}
                          </div>
                        </div>
                      </div>

                      {isSelected && (
                        <div className="mt-2.5 pt-2 border-t border-divider/60 text-[11px] font-mono text-primary flex items-center justify-between">
                          <span>&bull; Currently Inspected in ML Deep Dive</span>
                          <span className="text-text-secondary">Click another row to switch</span>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>

        {/* Right Column (1 Col) */}
        <div className="space-y-6">
          {/* Threat Intelligence / MITRE ATT&CK Mapping */}
          <div className="soc-card p-6 bg-surface border-t-2 border-t-warning">
            <div className="flex items-center gap-2 text-xs font-mono font-bold text-warning uppercase tracking-wider mb-4">
              <FiShield /> Threat Intelligence & MITRE ATT&CK
            </div>

            {selectedMitre ? (
              <div className="space-y-4">
                <div className="bg-elevated p-3 rounded-sm border border-divider">
                  <div className="flex justify-between items-start">
                    <span className="label-mono">MITRE Technique ID</span>
                    <span className="badge bg-warning/10 text-warning border-warning/30 font-mono">
                      {selectedMitre.id}
                    </span>
                  </div>
                  <h3 className="text-sm font-bold text-text-primary mt-1 font-mono">{selectedMitre.name}</h3>
                  <div className="text-[10px] font-mono text-text-muted mt-0.5">Tactic: {selectedMitre.tactic || "Adversary Strategy"}</div>
                </div>

                <div className="text-xs text-text-secondary leading-relaxed">
                  <span className="font-semibold text-text-primary">Technique Description: </span>
                  {primaryKnowledge.description}
                </div>

                <div className="pt-2 border-t border-divider">
                  <div className="label-mono mb-2">Tactical Defense Objectives</div>
                  <ul className="space-y-1.5 text-xs text-text-secondary font-mono">
                    {primaryKnowledge.mitigation.slice(0, 3).map((step, i) => (
                      <li key={i} className="flex items-start gap-2">
                        <span className="text-warning font-bold">&bull;</span>
                        <span>{step}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            ) : (
              <div className="p-4 bg-elevated rounded-sm border border-divider text-xs text-text-secondary space-y-2">
                <div className="font-bold text-text-primary font-mono">Standard Telemetry Baseline</div>
                <p className="text-[11px] leading-relaxed">
                  No direct MITRE ATT&CK technique mapping detected for current category (<span className="font-mono text-text-primary">{selectedIncident?.category || primaryAttackCategory}</span>).
                  Classified under standard network baseline operations.
                </p>
                <div className="text-[10px] text-text-muted font-mono">
                  Unsupported or non-malicious categories are intentionally not assigned artificial MITRE IDs.
                </div>
              </div>
            )}
          </div>

          {/* AI Forensic Copilot (Llama 3.2 1B via Ollama) */}
          <div className="soc-card p-6 bg-surface border-t-2 border-t-primary">
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-2 text-xs font-mono font-bold text-primary uppercase tracking-wider">
                <FiZap /> AI Copilot Investigation
              </div>
              <span className="badge bg-primary/10 text-primary border-primary/20 text-[9px]">
                Llama 3.2 1B
              </span>
            </div>

            <p className="text-xs text-text-secondary leading-relaxed mb-4">
              Query the on-premise generative AI analyst for telemetry synthesis and blast radius analysis.
            </p>

            {/* Quick Action Chips */}
            <div className="space-y-2 mb-4">
              <span className="label-mono">Quick Inquiries</span>
              <div className="flex flex-col gap-1.5">
                <button
                  type="button"
                  disabled={copilotLoading}
                  onClick={() => handleAskCopilot("Synthesize the blast radius and potential adversary objectives for this incident buffer")}
                  className="text-left px-2.5 py-1.5 bg-elevated hover:bg-divider/50 border border-divider rounded-sm text-[11px] font-mono text-text-secondary hover:text-text-primary transition-colors disabled:opacity-50"
                >
                  &rarr; Synthesize blast radius & objectives
                </button>
                <button
                  type="button"
                  disabled={copilotLoading}
                  onClick={() => handleAskCopilot("Explain the primary anomalous signals and probable attack vector")}
                  className="text-left px-2.5 py-1.5 bg-elevated hover:bg-divider/50 border border-divider rounded-sm text-[11px] font-mono text-text-secondary hover:text-text-primary transition-colors disabled:opacity-50"
                >
                  &rarr; Analyze high-risk anomalies
                </button>
                <button
                  type="button"
                  disabled={copilotLoading}
                  onClick={() => handleAskCopilot("Provide specific technical mitigation steps for the primary threat pattern")}
                  className="text-left px-2.5 py-1.5 bg-elevated hover:bg-divider/50 border border-divider rounded-sm text-[11px] font-mono text-text-secondary hover:text-text-primary transition-colors disabled:opacity-50"
                >
                  &rarr; Generate technical remediation steps
                </button>
              </div>
            </div>

            {/* Prompt Input Form */}
            <form
              onSubmit={(e) => {
                e.preventDefault();
                handleAskCopilot();
              }}
              className="flex gap-2 mb-4"
            >
              <textarea
                rows={2}
                placeholder="Ask analyst a technical question... (Enter to send, Shift+Enter for newline)"
                value={copilotPrompt}
                onChange={(e) => setCopilotPrompt(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.shiftKey) {
                    e.preventDefault();
                    if (copilotPrompt.trim() && !copilotLoading) {
                      handleAskCopilot();
                    }
                  }
                }}
                disabled={copilotLoading}
                className="flex-1 px-3 py-1.5 text-xs bg-elevated border border-divider rounded-sm font-mono text-text-primary placeholder:text-text-muted focus:outline-none focus:border-primary disabled:opacity-50 resize-none"
              />
              <button
                type="submit"
                disabled={copilotLoading || !copilotPrompt.trim()}
                className="px-3 py-1.5 bg-primary text-white rounded-sm text-xs font-mono font-bold hover:bg-primary-hover transition-colors disabled:opacity-50 flex items-center justify-center self-end h-[34px]"
              >
                {copilotLoading ? <FiRefreshCw className="animate-spin" size={13} /> : <FiSend size={13} />}
              </button>
            </form>

            {/* Copilot Response Box */}
            {copilotResponse && (
              <div className="bg-elevated p-3.5 rounded-sm border border-divider text-xs space-y-2">
                <div className="flex items-center justify-between border-b border-divider/60 pb-1.5">
                  <span className="text-[10px] font-mono text-text-muted">Analyst Response</span>
                  <span className={`badge ${copilotResponse.source === 'ollama' ? 'badge-success' : 'badge-neutral'}`}>
                    {copilotResponse.source === 'ollama' ? `Ollama (${copilotResponse.model})` : 'SOC Rule-Engine Fallback'}
                  </span>
                </div>
                <p className="text-text-secondary leading-relaxed font-sans whitespace-pre-line">
                  {copilotResponse.text}
                </p>
                <div className="pt-1.5 text-[9px] font-mono text-text-muted">
                  Note: AI reasoning synthesized from actual telemetry. Attack detection executed via XGBoost models.
                </div>
              </div>
            )}
          </div>

          {/* Response Playbook (Human-in-the-Loop) */}
          <div className="soc-card p-6 bg-surface border-l-4 border-l-warning">
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center gap-2 text-xs font-bold text-warning uppercase tracking-wider">
                <FiAlertTriangle /> Response Playbook
              </div>
              <span className="badge bg-warning/10 text-warning border-warning/30 text-[9px]">
                Advisory Only
              </span>
            </div>

            <p className="text-[11px] text-text-secondary mb-3">
              Suggested remediation actions derived from detected attack patterns and MITRE frameworks.
              <span className="font-semibold text-text-primary"> Requires human analyst validation before enforcement.</span>
            </p>

            <div className="space-y-2.5 max-h-[380px] overflow-y-auto pr-1">
              {dynamicPlaybook.map((step) => (
                <div key={step.id} className="p-3 bg-elevated/80 rounded-sm border border-divider text-xs space-y-1">
                  <div className="flex justify-between items-center">
                    <span className="text-warning font-mono font-bold">{step.id}</span>
                    <span className="text-[10px] font-mono text-text-muted">{step.scope}</span>
                  </div>
                  <h4 className="font-bold text-text-primary text-xs font-mono">{step.title}</h4>
                  <p className="text-[11px] text-text-secondary leading-normal">{step.detail}</p>
                </div>
              ))}
            </div>

            <div className="mt-4 pt-3 border-t border-divider text-[10px] font-mono text-text-muted flex items-center gap-2">
              <FiCheckCircle className="text-success" size={13} />
              <span>Automated active blocking disabled for safety compliance.</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
