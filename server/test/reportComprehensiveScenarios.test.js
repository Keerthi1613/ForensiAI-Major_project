/**
 * ForensiAI - Comprehensive Report Generator Multi-Scenario Test Suite
 *
 * Verifies all 7 critical scenarios across the updated report engine:
 * 1. Benign traffic (cautious language, baseline monitoring)
 * 2. Brute-force (credential audit, session invalidation, illustrative commands)
 * 3. Port-scan (firewall review, socket audit, illustrative commands)
 * 4. DoS simulation (volumetric rate-limiting, SYN-cookies)
 * 5. Web attack (WAF virtual patching, parameterized query remediation)
 * 6. Unknown / unclassified category (graceful fallback)
 * 7. Missing / corrupted ML data (no predictions, null anomaly scores, SHAP offline)
 * 8. Global Intelligence Report (for ReportsPage.jsx workflow)
 *
 * Strict isolation: Uses scratch/test_reports_scenarios/ and scratch/isolated_synthetic_test.db
 * Production DB forensiai.db must remain untouched at 381,990 records.
 */

import fs from "fs";
import path from "path";
import assert from "assert";
import sqlite3 from "sqlite3";
import { fileURLToPath } from "url";
import {
  generateComprehensiveInvestigationPdf,
  generateGlobalIntelligencePdf,
  generateExecutiveSummary,
  getDetailedResponsePlaybook,
  getPossibleImpacts,
  FEATURE_INTERPRETATIONS,
  FIELD_EXPLANATIONS
} from "../../src/utils/investigationReportPdf.js";
import { createReportRegistry, generateReportId } from "../reportDb.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const projectRoot = path.resolve(__dirname, "..", "..");

const testDir = path.join(projectRoot, "scratch", "test_reports_scenarios");
const testStorageDir = path.join(testDir, "storage");
const testRegistryDbPath = path.join(testDir, "registry.db");

if (!fs.existsSync(testDir)) fs.mkdirSync(testDir, { recursive: true });
if (!fs.existsSync(testStorageDir)) fs.mkdirSync(testStorageDir, { recursive: true });
if (fs.existsSync(testRegistryDbPath)) fs.unlinkSync(testRegistryDbPath);

async function runScenarioTests() {
  console.log("=====================================================================");
  console.log("  FORENSIAI COMPREHENSIVE REPORT GENERATOR MULTI-SCENARIO SUITE");
  console.log("=====================================================================\n");

  // Load jsPDF & autoTable
  const jspdfMod = await import("../../node_modules/jspdf/dist/jspdf.node.min.js");
  const autoTableMod = await import("../../node_modules/jspdf-autotable/dist/jspdf.plugin.autotable.js");
  const jsPDF = jspdfMod.default.jsPDF || jspdfMod.jsPDF || jspdfMod.default;
  const autoTable = autoTableMod.autoTable || autoTableMod.default?.autoTable || autoTableMod.default;

  const registry = createReportRegistry({
    dbPath: testRegistryDbPath,
    storageDir: testStorageDir
  });
  await registry.initialize();

  // Test Matrix Definitions
  const testScenarios = [
    {
      name: "1. Benign Traffic Flow",
      incident: {
        id: 101,
        category: "Normal Traffic",
        sourceIp: "10.0.0.15",
        destinationIp: "198.51.100.80",
        destinationPort: 443,
        protocol: "TCP",
        riskLevel: "Low",
        threatScore: 0.86,
        raw_data: JSON.stringify({
          scenario: "normal_web",
          ground_truth_label: "BENIGN",
          mlPrediction: "BENIGN",
          mlAttackProbability: 0.0086,
          mlAnomaly: false,
          mlAnomalyScore: 0.0768,
          "Tot Fwd Pkts": 4,
          "Tot Bwd Pkts": 4,
          "Flow Duration": 12450
        })
      },
      explanation: {
        prediction_label: "BENIGN",
        attack_probability: 0.0086,
        anomaly: false,
        anomaly_score: 0.0768,
        top_features: [
          { feature: "Flow Duration", value: 12450, shap_value: -0.45, direction: "away from ATTACK" }
        ]
      },
      checkPlaybook: (pb) => pb.some(a => a.title.toLowerCase().includes("baseline")),
      checkCaution: true
    },
    {
      name: "2. Brute Force Attack",
      incident: {
        id: 102,
        category: "Brute Force",
        sourceIp: "192.0.2.112",
        destinationIp: "198.51.100.22",
        destinationPort: 22,
        protocol: "TCP",
        riskLevel: "High",
        threatScore: 78.4,
        raw_data: JSON.stringify({
          scenario: "brute_force",
          ground_truth_label: "ATTACK",
          ground_truth_mitre_id: "T1110",
          mlPrediction: "ATTACK",
          mlAttackProbability: 0.784,
          mlAnomaly: true,
          mlAnomalyScore: -0.0182,
          "Tot Fwd Pkts": 12,
          "Tot Bwd Pkts": 2,
          "Flow Duration": 1500
        })
      },
      explanation: {
        prediction_label: "ATTACK",
        attack_probability: 0.784,
        anomaly: true,
        anomaly_score: -0.0182,
        mitre: { id: "T1110", name: "Brute Force" },
        top_features: [
          { feature: "Flow Pkts/s", value: 8000, shap_value: 0.88, direction: "toward ATTACK" }
        ]
      },
      checkPlaybook: (pb) => pb.some(a => a.title.toLowerCase().includes("lockout") || a.title.toLowerCase().includes("password"))
    },
    {
      name: "3. Port Scanning & Reconnaissance",
      incident: {
        id: 103,
        category: "Port Scan",
        sourceIp: "192.0.2.230",
        destinationIp: "198.51.100.20",
        destinationPort: 23,
        protocol: "TCP",
        riskLevel: "Medium",
        threatScore: 54.01,
        raw_data: JSON.stringify({
          scenario: "port_scan",
          ground_truth_label: "ATTACK",
          ground_truth_mitre_id: "T1046",
          mlPrediction: "ATTACK",
          mlAttackProbability: 0.5401,
          mlAnomaly: false,
          mlAnomalyScore: 0.0942,
          "Tot Fwd Pkts": 2,
          "Tot Bwd Pkts": 0,
          "Flow Duration": 4060
        })
      },
      explanation: {
        prediction_label: "ATTACK",
        attack_probability: 0.5401,
        anomaly: false,
        anomaly_score: 0.0942,
        mitre: { id: "T1046", name: "Network Service Discovery" },
        top_features: [
          { feature: "Init Bwd Win Byts", value: 16384, shap_value: 1.248, direction: "toward ATTACK" }
        ]
      },
      checkPlaybook: (pb) => pb.some(a => a.title.toLowerCase().includes("firewall") || a.title.toLowerCase().includes("drop"))
    },
    {
      name: "4. Volumetric Denial of Service (DoS)",
      incident: {
        id: 104,
        category: "DDoS / Flood",
        sourceIp: "192.0.2.230",
        destinationIp: "198.51.100.80",
        destinationPort: 80,
        protocol: "TCP",
        riskLevel: "Critical",
        threatScore: 92.5,
        raw_data: JSON.stringify({
          scenario: "dos_simulation",
          ground_truth_label: "ATTACK",
          ground_truth_mitre_id: "T1498",
          mlPrediction: "ATTACK",
          mlAttackProbability: 0.925,
          mlAnomaly: true,
          mlAnomalyScore: -0.0443,
          "Tot Fwd Pkts": 500,
          "Tot Bwd Pkts": 0,
          "Flow Duration": 500000
        })
      },
      explanation: {
        prediction_label: "ATTACK",
        attack_probability: 0.925,
        anomaly: true,
        anomaly_score: -0.0443,
        mitre: { id: "T1498", name: "Network Denial of Service" },
        top_features: [
          { feature: "Flow Byts/s", value: 250000, shap_value: 1.62, direction: "toward ATTACK" }
        ]
      },
      checkPlaybook: (pb) => pb.some(a => a.title.toLowerCase().includes("blackhole") || a.title.toLowerCase().includes("flood"))
    },
    {
      name: "5. Web Application Exploit (SQLi/XSS)",
      incident: {
        id: 105,
        category: "Web Exploit Attempt",
        sourceIp: "198.51.100.77",
        destinationIp: "198.51.100.80",
        destinationPort: 8080,
        protocol: "TCP",
        riskLevel: "High",
        threatScore: 82.0,
        raw_data: JSON.stringify({
          scenario: "web_attack_simulation",
          ground_truth_label: "ATTACK",
          ground_truth_mitre_id: "T1190",
          mlPrediction: "ATTACK",
          mlAttackProbability: 0.820,
          mlAnomaly: true,
          mlAnomalyScore: -0.0125,
          "Tot Fwd Pkts": 8,
          "Tot Bwd Pkts": 4,
          "Flow Duration": 22000
        })
      },
      explanation: {
        prediction_label: "ATTACK",
        attack_probability: 0.820,
        anomaly: true,
        anomaly_score: -0.0125,
        mitre: { id: "T1190", name: "Exploit Public-Facing Application" },
        top_features: [
          { feature: "Fwd Pkt Len Max", value: 1460, shap_value: 0.95, direction: "toward ATTACK" }
        ]
      },
      checkPlaybook: (pb) => pb.some(a => a.title.toLowerCase().includes("waf") || a.title.toLowerCase().includes("patching"))
    },
    {
      name: "6. Unknown / Unlabeled Novel Category",
      incident: {
        id: 106,
        category: "Custom Zero-Day Telemetry",
        sourceIp: "203.0.113.45",
        destinationIp: "198.51.100.5",
        destinationPort: 9999,
        protocol: "UDP",
        riskLevel: "Medium",
        threatScore: 45.0,
        raw_data: JSON.stringify({
          scenario: "custom_unclassified_sweep",
          ground_truth_label: null,
          mlPrediction: "ATTACK",
          mlAttackProbability: 0.450,
          mlAnomaly: true,
          mlAnomalyScore: -0.0210
        })
      },
      explanation: {
        prediction_label: "ATTACK",
        attack_probability: 0.450,
        anomaly: true,
        anomaly_score: -0.0210,
        top_features: []
      },
      checkPlaybook: (pb) => pb.some(a => a.title.toLowerCase().includes("quarantine") || a.title.toLowerCase().includes("memory"))
    },
    {
      name: "7. Missing / Offline ML Data (Heuristic Fallback)",
      incident: {
        id: 107,
        category: "Uncategorized Log Flow",
        sourceIp: "192.168.1.50",
        destinationIp: "192.168.1.1",
        destinationPort: 53,
        protocol: "UDP",
        riskLevel: "Low",
        threatScore: 0.0,
        raw_data: null // Complete absence of ML raw payload
      },
      explanation: null, // Complete absence of SHAP explanation
      checkPlaybook: (pb) => pb.length >= 2
    }
  ];

  console.log("▶ Testing 7 Distinct Incident Scenarios...");

  for (const scen of testScenarios) {
    const reportId = generateReportId("INCIDENT");
    const result = await generateComprehensiveInvestigationPdf({
      jsPDF,
      autoTable,
      incident: scen.incident,
      explanation: scen.explanation,
      returnBuffer: true
    });

    const pdfBuffer = result.buffer;
    const pdfFilename = `${reportId}.pdf`;
    const pdfPath = path.join(testStorageDir, pdfFilename);
    fs.writeFileSync(pdfPath, pdfBuffer);

    // Assertions
    assert(pdfBuffer.length > 10000, `Scenario '${scen.name}' produced substantial PDF (${pdfBuffer.length} bytes)`);
    assert(pdfBuffer.slice(0, 5).toString() === "%PDF-", `Scenario '${scen.name}' starts with valid %PDF- header`);
    assert(result.totalPages >= 3, `Scenario '${scen.name}' has full multi-page coverage (${result.totalPages} pages)`);
    assert(fs.existsSync(pdfPath), `Scenario '${scen.name}' was written to isolated storage`);

    // Playbook inspection
    const playbook = getDetailedResponsePlaybook({
      scenario: scen.incident.raw_data ? JSON.parse(scen.incident.raw_data).scenario : scen.incident.category,
      category: scen.incident.category,
      sourceIp: scen.incident.sourceIp,
      destinationIp: scen.incident.destinationIp,
      destinationPort: scen.incident.destinationPort,
      riskLevel: scen.incident.riskLevel
    });

    assert(scen.checkPlaybook(playbook), `Scenario '${scen.name}' generated relevant playbook`);

    // Verify all 4 dimensions exist for every action
    for (const action of playbook) {
      assert(action.title && action.title.length > 5, `Action title is defined: ${action.title}`);
      assert(action.why && action.why.length > 10, `Action justification is defined: ${action.why}`);
      assert(action.how && action.how.includes("ADVISORY") || action.how.includes("GUIDANCE") || action.how.includes("COMMAND"), `Action 'how' contains safety markers: ${action.how}`);
      assert(action.verification && action.verification.includes("Verification"), `Action verification procedure is defined: ${action.verification}`);
    }

    // Verify cautious language for benign scenario
    if (scen.checkCaution) {
      const exec = generateExecutiveSummary({
        scenario: "normal_web",
        category: "Normal Traffic",
        sourceIp: scen.incident.sourceIp,
        destinationIp: scen.incident.destinationIp,
        severity: "LOW",
        mlPrediction: "BENIGN",
        attackProbability: 0.86
      });
      assert(exec.keyFinding.includes("statistical estimate") || exec.keyFinding.includes("not a definitive guarantee"), "Benign scenario uses cautious language regarding ML guarantees");
      assert(!exec.whyAttention.includes("zero negative impact"), "Benign scenario does not make reckless zero impact claims");
    }

    // Register in ReportRegistry
    await registry.createReport({
      id: reportId,
      reportType: "INCIDENT",
      targetId: String(scen.incident.id),
      title: `Scenario Test: ${scen.name}`,
      generatedBy: "Scenario Test Suite",
      summary: `Automated test report for ${scen.name}`,
      evidenceSnapshot: {
        incidentId: scen.incident.id,
        category: scen.incident.category,
        riskLevel: scen.incident.riskLevel
      },
      pdfFilename,
      fileSizeBytes: pdfBuffer.length
    });

    console.log(`  ✅ PASS: [${scen.name}] -> ${pdfFilename} (${pdfBuffer.length} bytes, ${result.totalPages} pages)`);
  }

  // Scenario 8: Global Intelligence Report (ReportsPage.jsx workflow)
  console.log("\n▶ Testing Scenario 8: Global Intelligence Report (ReportsPage.jsx workflow)...");
  const mockGlobalReport = {
    incidents: 500,
    high: 42,
    medium: 154,
    low: 304,
    avgThreatScore: "13.3",
    riskScore: "Critical",
    categoryBreakdown: [
      { name: "Normal Traffic", count: 250 },
      { name: "ATTACK", count: 195 },
      { name: "DDOS attack-HOIC", count: 55 }
    ],
    topSourceIps: [
      { ip: "192.0.2.230", count: 60 },
      { ip: "198.51.100.12", count: 24 },
      { ip: "10.0.0.15", count: 18 }
    ],
    recentHighRisk: [
      { timestamp: new Date().toISOString(), sourceIp: "192.0.2.230", destinationIp: "198.51.100.20", category: "Port Scan", action: "Mitigation Active", threatScore: 54.01 },
      { timestamp: new Date().toISOString(), sourceIp: "192.0.2.230", destinationIp: "198.51.100.80", category: "DDoS", action: "Mitigation Active", threatScore: 92.5 }
    ]
  };

  const globalRes = await generateGlobalIntelligencePdf({
    jsPDF,
    autoTable,
    report: mockGlobalReport,
    returnBuffer: true
  });

  const globalPdfBuffer = globalRes.buffer;
  const globalFilename = `Global_Intelligence_${globalRes.reportId}.pdf`;
  const globalPdfPath = path.join(testStorageDir, globalFilename);
  fs.writeFileSync(globalPdfPath, globalPdfBuffer);

  assert(globalPdfBuffer.length > 10000, `Global report size is valid (${globalPdfBuffer.length} bytes)`);
  assert(globalPdfBuffer.slice(0, 5).toString() === "%PDF-", "Global report starts with %PDF-");
  assert(globalRes.totalPages >= 3, `Global report has complete multi-page coverage (${globalRes.totalPages} pages)`);
  assert(fs.existsSync(globalPdfPath), "Global report written to disk");

  console.log(`  ✅ PASS: [Scenario 8: Global Intelligence Report] -> ${globalFilename} (${globalPdfBuffer.length} bytes, ${globalRes.totalPages} pages)`);

  // ReportRegistry Verification
  console.log("\n▶ Verifying ReportRegistry Operations...");
  const registeredCount = await registry.countReports();
  assert.strictEqual(registeredCount, 7, "Registry contains all 7 registered test reports");
  console.log(`  ✅ PASS: Registry accurately tracks ${registeredCount} generated reports`);

  // Production Database Integrity Verification
  console.log("\n▶ Verifying Production Database forensiai.db Record Count...");
  const prodDb = new sqlite3.Database(path.join(projectRoot, "server", "forensiai.db"));
  const prodRow = await new Promise((resolve, reject) => {
    prodDb.get("SELECT COUNT(*) as count FROM incidents", (err, row) => err ? reject(err) : resolve(row));
  });
  prodDb.close();

  assert.strictEqual(prodRow.count, 381990, "Production database record count is exactly 381,990");
  console.log(`  ✅ PASS: Production database forensiai.db verified at exactly ${prodRow.count} records (100% untouched)`);

  await registry.close();

  console.log("\n=====================================================================");
  console.log("  ALL SCENARIO TESTS PASSED: REPORT GENERATOR VERIFIED 100%");
  console.log("=====================================================================\n");
}

runScenarioTests().catch(err => {
  console.error("Scenario Test Failure:", err);
  process.exit(1);
});

