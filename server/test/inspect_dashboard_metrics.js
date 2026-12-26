import sqlite3 from "sqlite3";
import path from "path";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const projectRoot = path.resolve(__dirname, "..", "..");
const dbPath = path.join(projectRoot, "scratch", "isolated_synthetic_test.db");

const db = new sqlite3.Database(dbPath);

db.all("SELECT * FROM incidents ORDER BY CASE WHEN riskLevel = 'High' THEN 1 WHEN riskLevel = 'Medium' THEN 2 ELSE 3 END, id DESC", [], (err, incidents) => {
  if (err) {
    console.error("DB error:", err);
    process.exit(1);
  }

  console.log("=======================================================");
  console.log("DASHBOARD COMPONENT METRICS FROM ISOLATED TEST DB");
  console.log("=======================================================");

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
  const groundTruthScenarioCounts = {};
  const mlPredictionCounts = {};

  incidents.forEach(e => {
    const cat = e.category || "Unclassified";
    categoryCounts[cat] = (categoryCounts[cat] || 0) + 1;

    try {
      const raw = JSON.parse(e.raw_data);
      const sc = raw.scenario || raw.ground_truth_label || "Unknown";
      groundTruthScenarioCounts[sc] = (groundTruthScenarioCounts[sc] || 0) + 1;
      const pred = raw.mlPrediction || "Unknown";
      mlPredictionCounts[pred] = (mlPredictionCounts[pred] || 0) + 1;
    } catch(err) {}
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

  // Executive Summary Text
  const executiveSummaryText = totalEvents === 0
    ? "No forensic signals currently indexed in the active buffer. Ingest network packet logs or CSV datasets to initiate forensic correlation."
    : `SOC correlation engine analyzed ${totalEvents} telemetry signals. Correlation identified ${highRiskCount} high-severity anomalies (${highPct}%) and ${medRiskCount} medium-severity events (${medPct}%). The predominant threat pattern is '${primaryAttackCategory}', with top suspicious traffic originating from ${leadSourceIp}. Evaluated attack vectors include ${sortedCategories.slice(0, 3).map(([c, n]) => `${c} (${n})`).join(", ")}.`;

  console.log("\n1. INDEXED TELEMETRY:");
  console.log(`   Total Ingested Records : ${totalEvents}`);
  console.log(`   Low Risk (Normal)      : ${lowRiskCount} (${lowPct}%)`);
  console.log(`   Medium Risk            : ${medRiskCount} (${medPct}%)`);
  console.log(`   High Risk (Anomalies)  : ${highRiskCount} (${highPct}%)`);

  console.log("\n2. HIGH-SEVERITY ANOMALIES:");
  console.log(`   High Risk Count        : ${highRiskCount}`);
  console.log(`   High Risk Percentage   : ${highPct}%`);
  console.log(`   Posture Status         : ${postureStatus}`);
  console.log(`   Posture Verdict        : ${postureVerdict}`);

  console.log("\n3. PRIMARY ATTACK VECTOR:");
  console.log(`   Primary Attack Vector  : ${primaryAttackCategory}`);
  console.log(`   Active Categories      :`, sortedCategories);
  console.log(`   Ground Truth Scenarios :`, groundTruthScenarioCounts);
  console.log(`   ML Predictions         :`, mlPredictionCounts);

  console.log("\n4. LEAD THREAT ACTOR IP:");
  console.log(`   Lead Source IP         : ${leadSourceIp} (${sourceIpCounts[leadSourceIp]} events)`);
  console.log(`   All Top Source IPs     :`, sortedIps.slice(0, 5));

  console.log("\n5. EXECUTIVE SYNTHESIS:");
  console.log(`   "${executiveSummaryText}"`);

  console.log("\n6. AVERAGE THREAT SCORE:");
  console.log(`   Average Threat Score   : ${avgThreatScore} / 100`);

  console.log("\n7. INVESTIGATION SCOPE:");
  console.log(`   Total Records Scope    : ${totalEvents}`);
  console.log(`   Category Count         : ${sortedCategories.length} distinct categories`);
  console.log(`   Unique Source IPs      : ${sortedIps.length}`);

  db.close();
});

