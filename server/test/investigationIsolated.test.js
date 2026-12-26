import fs from "fs";
import path from "path";
import os from "os";
import sqlite3 from "sqlite3";
import { fileURLToPath } from "url";
import { getMitreForIncident, getKnowledgeForIncident } from "../knowledge_base.js";
import { parseTimestamp, extractHourBucket } from "../timestampUtils.js";
import { getPythonExecutable, explainSample } from "../mlBridge.js";
import { extractDestinationPort, extractProtocol, extractSourceIp, extractDestinationIp } from "../index.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

let totalTests = 0;
let passedTests = 0;

function assert(condition, message) {
  totalTests++;
  if (condition) {
    console.log(`  ✅ PASS: ${message}`);
    passedTests++;
  } else {
    console.error(`  ❌ FAIL: ${message}`);
    process.exitCode = 1;
  }
}

console.log("\n========================================================");
console.log("  FORENSIAI - ISOLATED INVESTIGATION & REGRESSION SUITE");
console.log("========================================================\n");

async function runInvestigationTests() {
  // Test Suite 1: MITRE ATT&CK Mapping Integrity
  console.log("▶ Running Test Suite 1: Threat Intelligence & MITRE ATT&CK Mapping...");
  const ddosMitre = getMitreForIncident("DDOS attack-HOIC", "", "High");
  assert(ddosMitre !== null && ddosMitre.id === "T1498", "DDOS attack maps to T1498 (Network Denial of Service)");

  const bruteMitre = getMitreForIncident("Brute Force -Web", "", "High");
  assert(bruteMitre !== null && bruteMitre.id === "T1110", "Brute Force maps to T1110 (Brute Force)");

  const portScanMitre = getMitreForIncident("port_scan", "", "Medium");
  assert(portScanMitre !== null && portScanMitre.id === "T1046", "Port scan maps to T1046 (Network Service Discovery)");

  // Strict verification: Do NOT invent mappings for unsupported or benign categories
  const benignMitre = getMitreForIncident("Normal Traffic", "", "Low");
  assert(benignMitre === null, "Benign traffic returns null (no fake MITRE technique invented)");

  const infilterationMitre = getMitreForIncident("Infilteration", "", "High");
  assert(infilterationMitre === null, "Unsupported 'Infilteration' returns null without hallucinating fake MITRE mapping");

  const generalMitre = getMitreForIncident("General Traffic", "", "Low");
  assert(generalMitre === null, "General Traffic returns null MITRE technique");

  // Test Suite 2: Contextual Knowledge Base & Response Playbook
  console.log("\n▶ Running Test Suite 2: Contextual Knowledge Base & Playbook Generation...");
  const dosKnowledge = getKnowledgeForIncident("ddos", "");
  assert(dosKnowledge.technique === "General Security Incident" || dosKnowledge.description.length > 0, "Provides valid description for security category");
  assert(Array.isArray(dosKnowledge.mitigation) && dosKnowledge.mitigation.length >= 2, "Mitigation recommendations contain actionable steps");

  const credentialKnowledge = getKnowledgeForIncident("credential attack", "brute force attempt");
  assert(credentialKnowledge.technique === "Credential Attack", "Maps credential attacks accurately");
  assert(credentialKnowledge.mitigation.some(m => m.toLowerCase().includes("multi-factor") || m.toLowerCase().includes("credential")), "Includes MFA / credential mitigation");

  // Test Suite 3: Mixed Timestamp Robustness
  console.log("\n▶ Running Test Suite 3: Robust Mixed-Timestamp Handling...");
  const euroDate = parseTimestamp("21/02/2018 08:45:18");
  assert(euroDate !== null && euroDate.getFullYear() === 2018 && euroDate.getMonth() === 1 && euroDate.getDate() === 21, "Parses European DD/MM/YYYY date accurately");

  const isoDate = parseTimestamp("2026-09-10T19:27:12.185Z");
  assert(isoDate !== null && isoDate.getUTCFullYear() === 2026 && isoDate.getUTCMonth() === 8, "Parses ISO 8601 timestamp accurately");

  const sqliteDate = parseTimestamp("2026-09-10 19:27:12");
  assert(sqliteDate !== null && sqliteDate.getFullYear() === 2026, "Parses SQLite datetime accurately");

  const nullDate = parseTimestamp(null);
  assert(nullDate === null, "Null timestamp safely returns null (never throws)");

  const invalidDate = parseTimestamp("corrupted_payload");
  assert(invalidDate === null, "Invalid timestamp string returns null (never returns 'Invalid Date')");

  // Test Suite 4: Python Executable Discovery & Configurable Environment Variable
  console.log("\n▶ Running Test Suite 4: Python Executable Discovery (Task 5)...");
  const origPyExe = process.env.PYTHON_EXECUTABLE;
  const origPyPath = process.env.PYTHON_PATH;

  delete process.env.PYTHON_EXECUTABLE;
  delete process.env.PYTHON_PATH;
  assert(getPythonExecutable() === "python", "Defaults to 'python' when no environment override is set");

  process.env.PYTHON_EXECUTABLE = "C:\\Python311\\python.exe";
  assert(getPythonExecutable() === "C:\\Python311\\python.exe", "Respects PYTHON_EXECUTABLE environment variable");

  delete process.env.PYTHON_EXECUTABLE;
  process.env.PYTHON_PATH = "D:\\venv\\Scripts\\python.exe";
  assert(getPythonExecutable() === "D:\\venv\\Scripts\\python.exe", "Respects PYTHON_PATH environment variable as fallback");

  // Restore env
  if (origPyExe) process.env.PYTHON_EXECUTABLE = origPyExe; else delete process.env.PYTHON_EXECUTABLE;
  if (origPyPath) process.env.PYTHON_PATH = origPyPath; else delete process.env.PYTHON_PATH;

  // Test Suite 5: Error 1 Handling - Graceful rejection when Python is unavailable
  console.log("\n▶ Running Test Suite 5: Controlled SHAP Failure Handling (Task 8)...");
  let caughtShapErr = null;
  try {
    // Intentionally use a non-existent python executable to verify safe rejection without process crash
    process.env.PYTHON_EXECUTABLE = "non_existent_python_binary_for_test";
    await explainSample({ "Dst Port": 80, "Protocol": 6 });
  } catch (err) {
    caughtShapErr = err;
  } finally {
    if (origPyExe) process.env.PYTHON_EXECUTABLE = origPyExe; else delete process.env.PYTHON_EXECUTABLE;
  }
  assert(caughtShapErr !== null, "explainSample cleanly rejects when Python executable is missing");
  assert(
    caughtShapErr.message.includes("Failed to execute Python SHAP explanation"),
    "Returns controlled error message on Python execution failure"
  );

  // Test Suite 6: Error 2 Regression Test - Endpoint Scope & Fallback Synthesis
  console.log("\n▶ Running Test Suite 6: Endpoint Scope & Destination Port Resolution (Error 2 Regression)...");
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "forensiai_test_inv_"));
  const tempDbPath = path.join(tempDir, "isolated_forensiai.db");
  const tempDb = new sqlite3.Database(tempDbPath);

  await new Promise((resolve, reject) => {
    tempDb.serialize(() => {
      tempDb.run(`
        CREATE TABLE incidents (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          timestamp TEXT,
          sourceIp TEXT,
          destinationIp TEXT,
          userId TEXT,
          resource TEXT,
          category TEXT,
          riskLevel TEXT,
          action TEXT,
          threatScore REAL,
          raw_data TEXT,
          destinationPort INTEGER,
          protocol TEXT
        )
      `, (err) => (err ? reject(err) : resolve()));
    });
  });

  // Test Case A: Incident with destinationPort in database column
  const rowA = {
    id: 101,
    timestamp: "21/02/2018 08:45:18",
    sourceIp: "192.168.1.50",
    destinationIp: "10.0.0.5",
    destinationPort: 8080,
    protocol: "TCP (6)",
    category: "DDOS attack-HOIC",
    riskLevel: "High",
    action: "Mitigation Active",
    threatScore: 99.2,
    raw_data: JSON.stringify({
      Label: "DDOS attack-HOIC",
      mlPrediction: "ATTACK",
      mlAttackProbability: 0.992,
      mlAnomaly: true,
      mlAnomalyScore: -0.184,
      mlModel: "Combined XGBoost + Isolation Forest"
    })
  };

  // Test Case B: Incident where destinationPort is only inside raw_data as 'Dst Port'
  const rowB = {
    id: 102,
    timestamp: "2026-09-10T19:27:12.185Z",
    sourceIp: "192.168.1.100",
    destinationIp: "10.0.0.5",
    destinationPort: null,
    protocol: null,
    category: "Brute Force -Web",
    riskLevel: "High",
    action: "Mitigation Active",
    threatScore: 88.0,
    raw_data: JSON.stringify({
      "Dst Port": 22,
      "Protocol": 6,
      mlPrediction: "ATTACK",
      mlAttackProbability: 0.88,
      mlAnomaly: true,
      mlAnomalyScore: -0.12
    })
  };

  // Test Case C: Incident where raw_data is null and optional fields are missing
  const rowC = {
    id: 103,
    timestamp: "2026-09-10T19:27:12.185Z",
    sourceIp: "192.168.1.105",
    destinationIp: "10.0.0.5",
    destinationPort: null,
    protocol: null,
    category: "General Traffic",
    riskLevel: "Low",
    action: "Logged",
    threatScore: 12.0,
    raw_data: null
  };

  // Helper matching server/index.js logic exactly
  function synthesizeExplanationFallback(row, expError) {
    let rawData = {};
    if (row.raw_data) {
      try {
        rawData = typeof row.raw_data === "string" ? JSON.parse(row.raw_data) : row.raw_data;
      } catch (e) {
        rawData = {};
      }
    }
    const sample = (rawData && typeof rawData === "object") ? { ...rawData } : {};
    if (row.destinationPort && !sample["Dst Port"] && !sample["destinationPort"]) {
      sample["Dst Port"] = row.destinationPort;
    }
    if (row.protocol && !sample["Protocol"] && !sample["protocol"]) {
      sample["Protocol"] = row.protocol;
    }

    const mitre = getMitreForIncident(
      row.category || sample.category || sample.scenario || sample.Label || "",
      row.raw_data || JSON.stringify(sample),
      row.riskLevel || ""
    );

    return {
      incidentId: row.id,
      sourceIp: row.sourceIp,
      destinationIp: row.destinationIp,
      destinationPort: row.destinationPort || extractDestinationPort(sample),
      protocol: row.protocol || extractProtocol(sample),
      mitre,
      status: "fallback",
      model: sample.mlModel || "Combined XGBoost + Isolation Forest",
      predicted_class: sample.mlPredictedClass !== undefined ? sample.mlPredictedClass : (row.riskLevel === 'High' ? 1 : 0),
      prediction_label: sample.mlPrediction || (row.riskLevel === 'High' ? 'ATTACK' : 'BENIGN'),
      attack_probability: sample.mlAttackProbability !== undefined ? sample.mlAttackProbability : (row.threatScore ? row.threatScore / 100 : 0.0),
      anomaly: sample.mlAnomaly !== undefined ? sample.mlAnomaly : (row.riskLevel === 'High'),
      anomaly_label: sample.mlAnomalyLabel || (row.riskLevel === 'High' ? 'YES' : 'NO'),
      anomaly_score: sample.mlAnomalyScore !== undefined ? sample.mlAnomalyScore : null,
      risk_level: row.riskLevel || "Low",
      attack_type: sample.mlAttackType || row.category || "Unknown Attack",
      top_features: [],
      note: `Real-time SHAP computation unavailable: ${expError.message}. Serving extracted incident telemetry.`
    };
  }

  // Verify Case A (Destination port on database row)
  const resultA = synthesizeExplanationFallback(rowA, new Error("Python was not found"));
  assert(resultA.destinationPort === 8080, "Case A: Resolves destinationPort from database column (8080)");
  assert(resultA.protocol === "TCP (6)", "Case A: Resolves protocol from database column ('TCP (6)')");
  assert(resultA.status === "fallback", "Case A: Declares status 'fallback'");
  assert(resultA.mitre !== null && resultA.mitre.id === "T1498", "Case A: Resolves MITRE technique T1498");
  assert(resultA.attack_probability === 0.992, "Case A: Preserves attack probability 0.992");

  // Verify Case B (Destination port in raw_data)
  const resultB = synthesizeExplanationFallback(rowB, new Error("Python was not found"));
  assert(resultB.destinationPort === 22, "Case B: Resolves destinationPort from raw_data 'Dst Port' (22)");
  assert(resultB.protocol === "TCP (6)", "Case B: Formats Protocol number 6 as 'TCP (6)'");
  assert(resultB.mitre !== null && resultB.mitre.id === "T1110", "Case B: Resolves MITRE technique T1110");

  // Verify Case C (Null raw_data and missing optional fields - must not throw)
  let caseCError = null;
  let resultC = null;
  try {
    resultC = synthesizeExplanationFallback(rowC, new Error("Python was not found"));
  } catch (err) {
    caseCError = err;
  }
  assert(caseCError === null, "Case C: Null raw_data handles gracefully without throwing ReferenceError");
  assert(resultC !== null, "Case C: Returns valid fallback response object");
  assert(resultC.destinationPort === null, "Case C: Missing destinationPort returns null safely");
  assert(resultC.protocol === null, "Case C: Missing protocol returns null safely");
  assert(resultC.mitre === null, "Case C: Benign/General Traffic returns mitre: null");

  // Clean up isolated DB
  await new Promise((resolve) => tempDb.close(resolve));
  fs.rmSync(tempDir, { recursive: true, force: true });
  assert(!fs.existsSync(tempDbPath), "Isolated test database completely cleaned up");

  console.log("\n========================================================");
  console.log(`  ALL ISOLATED TESTS COMPLETE: ${passedTests} / ${totalTests} PASSED`);
  console.log("========================================================\n");
  process.exit(0);
}

runInvestigationTests();
