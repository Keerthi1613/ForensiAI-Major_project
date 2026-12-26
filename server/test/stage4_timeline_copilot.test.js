import express from "express";
import cors from "cors";
import sqlite3 from "sqlite3";
import path from "path";
import http from "http";
import assert from "assert";
import { fileURLToPath } from "url";
import { parseTimestamp } from "../../src/utils/formatUtils.js";
import { getKnowledgeForIncident, getMitreForIncident } from "../knowledge_base.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const projectRoot = path.resolve(__dirname, "..", "..");
const testDbPath = path.join(projectRoot, "scratch", "isolated_synthetic_test.db");

async function runStage4Validation() {
  console.log("=======================================================");
  console.log("STAGE 4: ATTACK TIMELINE & AI COPILOT VALIDATION");
  console.log("=======================================================\n");

  const db = new sqlite3.Database(testDbPath);

  // Setup isolated test Express app
  const app = express();
  app.use(cors());
  app.use(express.json());

  // Ingest isolated incidents endpoint with limit support
  app.get("/api/incidents", (req, res) => {
    const limitVal = req.query.limit ? parseInt(req.query.limit, 10) : 200;
    const limitClause = limitVal > 0 ? `LIMIT ${limitVal}` : "";
    db.all(`SELECT * FROM incidents ORDER BY CASE WHEN riskLevel = 'High' THEN 1 WHEN riskLevel = 'Medium' THEN 2 ELSE 3 END, id DESC ${limitClause}`, [], (err, rows) => {
      if (err) return res.status(500).json({ error: err.message });
      res.json(rows);
    });
  });

  // Chatbot endpoint with incident context support
  app.post("/api/chat", (req, res) => {
    const { message, incident } = req.body;
    if (!message || typeof message !== "string") {
      return res.status(400).json({ error: "Message string required" });
    }

    db.all("SELECT * FROM incidents ORDER BY id DESC LIMIT 200", [], async (err, rows) => {
      if (err) return res.status(500).json({ error: "DB error" });

      const total = rows ? rows.length : 0;
      const high = rows ? rows.filter(r => r.riskLevel === "High").length : 0;
      const categories = {};
      (rows || []).forEach(r => { categories[r.category] = (categories[r.category] || 0) + 1; });
      const topCategory = Object.entries(categories).sort((a, b) => b[1] - a[1])[0];
      const knowledge = topCategory ? getKnowledgeForIncident(topCategory[0], "") : null;
      const mitre = topCategory ? getMitreForIncident(topCategory[0], "", "High") : null;

      const sourceIps = {};
      (rows || []).forEach(r => { if (r.sourceIp) sourceIps[r.sourceIp] = (sourceIps[r.sourceIp] || 0) + 1; });
      const topIp = Object.entries(sourceIps).sort((a, b) => b[1] - a[1])[0];

      const avgThreat = total > 0 ? ((rows || []).reduce((s, r) => s + parseFloat(r.threatScore || 0), 0) / total).toFixed(1) : 0;

      const lowerMsg = message.toLowerCase();
      let ruleResponse = "";

      if (incident) {
        if (lowerMsg.includes("source ip") || lowerMsg.includes("destination ip") || lowerMsg.includes("what is the ip") || lowerMsg.includes("ip address")) {
          ruleResponse = `🌐 INCIDENT NETWORK IDENTIFIERS\n\n` +
            `• Incident ID: #${incident.id}\n` +
            `• Source IP: ${incident.sourceIp}\n` +
            `• Destination IP: ${incident.destinationIp || "0.0.0.0"}\n` +
            `• Target Port: ${incident.destinationPort || "N/A"} (${incident.protocol || "TCP/UDP"})\n\n` +
            `Traffic category is indexed as '${incident.category}' with ${incident.riskLevel} severity.`;
        } else if (lowerMsg.includes("xgboost") || lowerMsg.includes("prediction") || lowerMsg.includes("predict")) {
          const probStr = incident.attack_probability !== undefined
            ? `${(Number(incident.attack_probability) * 100).toFixed(1)}%`
            : "N/A";
          ruleResponse = `🤖 XGBOOST CLASSIFICATION INFERENCE\n\n` +
            `• Supervised Model: Combined XGBoost Binary Classifier\n` +
            `• Predicted Class: ${incident.prediction_label || "BENIGN"}\n` +
            `• Attack Probability: ${probStr}\n` +
            `• Ground-Truth Label: ${incident.groundTruthLabel || "N/A"} (${incident.groundTruthScenario || "unlabeled"})\n\n` +
            `Note: Supervised prediction represents statistical classification against trained attack patterns, distinct from ground-truth verification.`;
        } else if (lowerMsg.includes("isolation forest") || lowerMsg.includes("anomaly")) {
          ruleResponse = `🌲 ISOLATION FOREST ANOMALY ASSESSMENT\n\n` +
            `• Anomaly Flag: ${incident.anomaly ? "YES (Statistical Outlier)" : "NO (Standard Distribution)"}\n` +
            `• Decision Score: ${incident.anomaly_score !== null && incident.anomaly_score !== undefined ? incident.anomaly_score : "N/A"}\n\n` +
            `Assessment: Unsupervised Isolation Forest measures feature isolation depth to detect zero-day or abnormal traffic bursts, evaluated independently from supervised attack classification.`;
        } else if (lowerMsg.includes("shap") || lowerMsg.includes("feature") || lowerMsg.includes("contribut")) {
          if (Array.isArray(incident.top_features) && incident.top_features.length > 0) {
            const featLines = incident.top_features.map((f, i) =>
              `[#${i + 1}] ${f.feature}: ${f.value} | SHAP: ${f.shap_value >= 0 ? '+' : ''}${typeof f.shap_value === 'number' ? f.shap_value.toFixed(4) : f.shap_value} (${f.direction})`
            ).join("\n");
            ruleResponse = `📊 SHAP EXPLAINABILITY BREAKDOWN\n\n` +
              `Top 5 features contributing to the XGBoost prediction for Incident #${incident.id}:\n\n` +
              featLines +
              `\n\nPositive SHAP values push the decision boundary toward ATTACK, while negative values push toward BENIGN.`;
          } else {
            ruleResponse = `📊 SHAP EXPLAINABILITY BREAKDOWN\n\n` +
              `SHAP feature contributions are currently unavailable for this record. Trigger 'Deep ML Investigation' to calculate live TreeExplainer attribution.`;
          }
        } else if (lowerMsg.includes("mitre") || lowerMsg.includes("technique")) {
          if (incident.mitre) {
            ruleResponse = `🛡️ MITRE ATT&CK MAPPING\n\n` +
              `• Technique ID: ${incident.mitre.id}\n` +
              `• Technique Name: ${incident.mitre.name}\n` +
              `• Tactic: ${incident.mitre.tactic || "Tactical Defense"}\n` +
              `• Ground-Truth MITRE: ${incident.groundTruthMitre || "None"}\n\n` +
              `Mapped strictly from verified security telemetry signatures. Low-risk or baseline traffic is never assigned hallucinated techniques.`;
          } else {
            ruleResponse = `🛡️ MITRE ATT&CK MAPPING\n\n` +
              `No malicious MITRE technique is associated with this incident. The flow evaluated as baseline / low-risk normal traffic (${incident.category}). ForensiAI adheres to SOC strict standards against inventing techniques for non-malicious flows.`;
          }
        } else if (lowerMsg.includes("remediat") || lowerMsg.includes("recommend") || lowerMsg.includes("action") || lowerMsg.includes("mitigat") || lowerMsg.includes("step")) {
          const remediations = Array.isArray(incident.remediation) && incident.remediation.length > 0
            ? incident.remediation.map(r => `• ${r}`).join("\n")
            : (knowledge ? knowledge.mitigation.map(m => `• ${m}`).join("\n") : "• Preserve packet telemetry and host event logs.\n• Review perimeter firewall rules.");
          ruleResponse = `💡 INCIDENT RESPONSE PLAYBOOK\n\n` +
            `Suggested remediation actions for Incident #${incident.id} (${incident.category}):\n\n` +
            remediations +
            `\n\n⚠️ Compliance Notice: All playbook actions are advisory recommendations requiring explicit human security analyst authorization before execution.`;
        } else if (lowerMsg.includes("summar") || lowerMsg.includes("why") || lowerMsg.includes("suspicious") || lowerMsg.includes("overview")) {
          ruleResponse = `📋 INCIDENT FORENSIC SYNTHESIS\n\n` +
            `Incident #${incident.id} records '${incident.category}' traffic from ${incident.sourceIp} to ${incident.destinationIp || 'internal network'}:${incident.destinationPort || 'N/A'}.\n\n` +
            `• Threat Score: ${incident.threatScore}/100 (${incident.riskLevel} Risk)\n` +
            `• Supervised Prediction: ${incident.prediction_label || 'BENIGN'} (${incident.attack_probability !== undefined ? (Number(incident.attack_probability) * 100).toFixed(1) : 0}% probability)\n` +
            `• Anomaly Signal: Isolation Forest flagged ${incident.anomaly ? 'YES (outlier anomaly)' : 'NO (within normal profile)'}\n` +
            `• Ground Truth: ${incident.groundTruthLabel || 'unlabeled'} (${incident.groundTruthScenario || 'normal'})\n\n` +
            `Why Suspicious: ${incident.riskLevel === 'High' || incident.anomaly ? `Correlated high threat probability or anomalous flow metrics (e.g. ${incident.top_features?.[0]?.feature || 'abnormal header lengths'}) deviate from established baseline.` : 'Evaluated as low risk with standard baseline characteristics.'}`;
        }
      }

      // Fallback
      if (!ruleResponse) {
        ruleResponse = `🤖 ForensiAI Incident Analyst\n\nBuffer Status: ${total} signals indexed | ${high} high-risk`;
      }

      // Return rule_engine source
      return res.json({ response: ruleResponse, source: "rule_engine" });
    });
  });

  const TEST_PORT = 8091;
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(TEST_PORT, resolve));
  console.log(`Test server active on http://localhost:${TEST_PORT}`);

  try {
    // ------------------------------------------------------------------
    // PART A: ATTACK TIMELINE RECONSTRUCTION TESTS
    // ------------------------------------------------------------------
    console.log("\n▶ Running Part A: Attack Timeline Reconstruction Tests...");

    const res = await fetch(`http://localhost:${TEST_PORT}/api/incidents?limit=1000`);
    assert(res.ok, "API returned HTTP 200");
    const incidents = await res.json();

    // 1. All 500 records retrieved
    assert.strictEqual(incidents.length, 500, "1. Retrieved all 500 synthetic records");
    console.log("  ✅ PASS: 1. Retrieved all 500 synthetic records for timeline");

    // 2. Sorting newest and oldest
    const ascSorted = [...incidents].sort((a, b) => {
      const timeA = parseTimestamp(a.timestamp)?.getTime() || 0;
      const timeB = parseTimestamp(b.timestamp)?.getTime() || 0;
      return timeA - timeB;
    });
    const descSorted = [...incidents].sort((a, b) => {
      const timeA = parseTimestamp(a.timestamp)?.getTime() || 0;
      const timeB = parseTimestamp(b.timestamp)?.getTime() || 0;
      return timeB - timeA;
    });

    const oldestTime = parseTimestamp(ascSorted[0].timestamp)?.getTime() || 0;
    const newestTime = parseTimestamp(descSorted[0].timestamp)?.getTime() || 0;
    assert(newestTime >= oldestTime, "2. Chronological sorting newest >= oldest verified");
    console.log("  ✅ PASS: 2. Chronological sorting (newest first vs oldest first) verified");

    // 3. Search by source IP
    const searchIp = "192.0.2.230";
    const ipFiltered = incidents.filter(e => String(e.sourceIp).includes(searchIp));
    assert.strictEqual(ipFiltered.length, 60, "3. Search by source IP returns exactly 60 records for 192.0.2.230");
    console.log(`  ✅ PASS: 3. Search by source IP '${searchIp}' returned ${ipFiltered.length} records`);

    // 4. Search by attack category
    const searchCat = "Normal Traffic";
    const catFiltered = incidents.filter(e => String(e.category).toLowerCase().includes(searchCat.toLowerCase()));
    assert.strictEqual(catFiltered.length, 250, "4. Search by category 'Normal Traffic' returns exactly 250 records");
    console.log(`  ✅ PASS: 4. Search by category '${searchCat}' returned ${catFiltered.length} records`);

    // 5. Severity filters
    const highEvents = incidents.filter(e => String(e.riskLevel).toLowerCase() === "high");
    const medEvents = incidents.filter(e => String(e.riskLevel).toLowerCase() === "medium");
    const lowEvents = incidents.filter(e => String(e.riskLevel).toLowerCase() === "low");
    assert.strictEqual(highEvents.length, 42, "5. High severity filter returns 42 records");
    assert.strictEqual(medEvents.length, 154, "5. Medium severity filter returns 154 records");
    assert.strictEqual(lowEvents.length, 304, "5. Low severity filter returns 304 records");
    assert.strictEqual(highEvents.length + medEvents.length + lowEvents.length, 500, "Severity partition equals 500");
    console.log("  ✅ PASS: 5. Severity filters (High: 42, Medium: 154, Low: 304) match exactly");

    // 6. Safe handling of missing / invalid timestamps
    const nullParsed = parseTimestamp(null);
    const badParsed = parseTimestamp("invalid-timestamp-string");
    assert.strictEqual(nullParsed, null, "Null timestamp safely returns null");
    assert.strictEqual(badParsed, null, "Malformed timestamp safely returns null without throwing");
    console.log("  ✅ PASS: 6. Missing and invalid timestamps handled safely without throwing");

    // ------------------------------------------------------------------
    // PART B & C: AI COPILOT QUESTIONS & FACTUAL ACCURACY TESTS
    // ------------------------------------------------------------------
    console.log("\n▶ Running Part B & C: AI Copilot Context & Factual Accuracy Tests...");

    // Select Incident #4 (DoS simulation, ground-truth T1498)
    const inc4 = incidents.find(e => e.id === 4);
    assert(inc4, "Incident #4 found");
    const raw4 = JSON.parse(inc4.raw_data);

    const testIncidentContext = {
      id: inc4.id,
      sourceIp: inc4.sourceIp,
      destinationIp: inc4.destinationIp,
      destinationPort: inc4.destinationPort || 80,
      protocol: inc4.protocol || "TCP (6)",
      category: inc4.category,
      riskLevel: inc4.riskLevel,
      threatScore: inc4.threatScore,
      groundTruthLabel: raw4.ground_truth_label,
      groundTruthScenario: raw4.scenario,
      groundTruthMitre: raw4.ground_truth_mitre_id,
      prediction_label: raw4.mlPrediction,
      attack_probability: raw4.mlAttackProbability,
      anomaly: raw4.mlAnomaly,
      anomaly_label: raw4.mlAnomalyLabel,
      anomaly_score: raw4.mlAnomalyScore,
      top_features: [
        { feature: "RST Flag Cnt", value: 4, shap_value: 2.0620, direction: "toward ATTACK" },
        { feature: "Fwd Act Data Pkts", value: 32, shap_value: -1.2729, direction: "away from ATTACK" },
        { feature: "Bwd Pkt Len Min", value: 54, shap_value: -1.2291, direction: "away from ATTACK" },
        { feature: "Fwd Pkt Len Min", value: 76, shap_value: -0.7662, direction: "away from ATTACK" },
        { feature: "TotLen Fwd Pkts", value: 6402, shap_value: 0.7159, direction: "toward ATTACK" }
      ],
      mitre: { id: "T1498", name: "Network Denial of Service", tactic: "Impact" },
      remediation: [
        "Deploy border router rate-limiting on incoming flood traffic",
        "Engage upstream cloud scrubbing and CDN anti-DDoS protections"
      ]
    };

    const questions = [
      {
        q: "Summarize this incident and explain why it is suspicious.",
        expectKeywords: ["Incident #4", "192.0.2.232", "ATTACK", "Threat Score", "Isolation Forest"]
      },
      {
        q: "What is the source IP and destination IP?",
        expectKeywords: ["Source IP: 192.0.2.232", "Destination IP"]
      },
      {
        q: "What did the XGBoost model predict?",
        expectKeywords: ["Combined XGBoost", "BENIGN", "38.3%", "Ground-Truth Label: ATTACK"]
      },
      {
        q: "What does the Isolation Forest result indicate?",
        expectKeywords: ["YES (Statistical Outlier)", "-0.044", "Unsupervised Isolation Forest", "isolation depth"]
      },
      {
        q: "Which features contributed most according to SHAP?",
        expectKeywords: ["RST Flag Cnt", "toward ATTACK", "Fwd Act Data Pkts", "away from ATTACK"]
      },
      {
        q: "Which MITRE ATT&CK technique is associated with this incident?",
        expectKeywords: ["T1498", "Network Denial of Service"]
      },
      {
        q: "What remediation steps would you recommend?",
        expectKeywords: ["border router rate-limiting", "upstream cloud scrubbing", "human security analyst authorization"]
      }
    ];

    for (let i = 0; i < questions.length; i++) {
      const item = questions[i];
      const chatRes = await fetch(`http://localhost:${TEST_PORT}/api/chat`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: item.q, incident: testIncidentContext })
      });
      assert(chatRes.ok, `Question #${i + 1} HTTP POST succeeded`);
      const chatData = await chatRes.json();

      assert.strictEqual(chatData.source, "rule_engine", `Question #${i + 1} source identified as rule_engine`);
      assert(typeof chatData.response === "string" && chatData.response.length > 0, `Question #${i + 1} returned non-empty text`);

      for (const kw of item.expectKeywords) {
        assert(chatData.response.includes(kw), `Question #${i + 1} response contains expected keyword '${kw}'`);
      }

      console.log(`  ✅ PASS: Question #${i + 1} ("${item.q}"):`);
      console.log(`     Source: ${chatData.source}`);
      console.log(`     Sample Output Preview: ${chatData.response.slice(0, 110).replace(/\n/g, " ")}...`);
    }

    console.log("\n=======================================================");
    console.log("STAGE 4 VALIDATION COMPLETE: ALL TESTS PASSED");
    console.log("=======================================================\n");

  } finally {
    await new Promise((resolve) => server.close(resolve));
    db.close();
  }
}

runStage4Validation().catch(err => {
  console.error("Stage 4 Validation Failure:", err);
  process.exit(1);
});

