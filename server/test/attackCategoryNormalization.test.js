import { extractSourceLabel, extractPredictedAttackType, analyzePacket } from "../ml.js";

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
console.log("  FORENSIAI - ATTACK CATEGORY & LABEL NORMALIZATION TESTS");
console.log("========================================================\n");

// ----------------------------------------------------
// Test 1: Mixed-Case CSV Headers
// ----------------------------------------------------
console.log("▶ Running Test 1: Mixed-Case CSV Header Extraction...");
{
  assert(extractSourceLabel({ Label: "DDOS attack-HOIC" }) === "DDOS attack-HOIC", "Extracts 'Label' (PascalCase)");
  assert(extractSourceLabel({ label: "Infilteration" }) === "Infilteration", "Extracts 'label' (lowercase)");
  assert(extractSourceLabel({ LABEL: "Brute Force -Web" }) === "Brute Force -Web", "Extracts 'LABEL' (UPPERCASE)");
  assert(extractSourceLabel({ category: "Port Scan" }) === "Port Scan", "Extracts 'category'");
  assert(extractSourceLabel({ Category: "Port Scan" }) === "Port Scan", "Extracts 'Category'");
  assert(extractSourceLabel({ threat_category: "SQL Injection" }) === "SQL Injection", "Extracts 'threat_category'");
  assert(extractSourceLabel({ Class: "Malware Activity" }) === "Malware Activity", "Extracts 'Class'");
  assert(extractSourceLabel({ target: "DrDoS_DNS" }) === "DrDoS_DNS", "Extracts 'target'");
  assert(extractSourceLabel({ " Threat_Category ": "Lateral Movement" }) === "Lateral Movement", "Extracts messy spaced header");
}

// ----------------------------------------------------
// Test 2: Missing & Empty Labels (Do not invent categories)
// ----------------------------------------------------
console.log("\n▶ Running Test 2: Missing and Empty Labels...");
{
  assert(extractSourceLabel({}) === null, "Empty object yields null sourceLabel");
  assert(extractSourceLabel(null) === null, "null yields null sourceLabel");
  assert(extractSourceLabel({ label: "" }) === null, "Empty string yields null sourceLabel");
  assert(extractSourceLabel({ label: "   " }) === null, "Whitespace yields null sourceLabel");

  // In fallback without ML, missing label must default cleanly to General Traffic, never invent an attack
  const fallbackPacket = { sourceIp: "192.168.1.50", destinationPort: 80 };
  const res = analyzePacket(fallbackPacket);
  assert(res.category === "General Traffic", "Missing label defaults to 'General Traffic'");
  assert(res.sourceLabel === null, "sourceLabel is strictly null");
  assert(res.riskLevel === "Low", "Unlabeled general flow defaults to Low risk");
}

// ----------------------------------------------------
// Test 3: Benign Labels
// ----------------------------------------------------
console.log("\n▶ Running Test 3: Benign Labels Handling...");
{
  // 3a. Fallback path with Benign label
  const benignFallback = { Label: "Benign" };
  const resFallback = analyzePacket(benignFallback);
  assert(resFallback.sourceLabel === "Benign", "Preserves sourceLabel 'Benign'");
  assert(resFallback.category === "Normal Traffic", "Benign label maps to 'Normal Traffic'");
  assert(resFallback.riskLevel === "Low", "Benign traffic has Low risk");

  // 3b. ML path with Benign prediction
  const benignMl = {
    Label: "Benign",
    mlAttackProbability: 0.05,
    mlPrediction: "BENIGN",
    mlAttackType: "BENIGN",
    mlAnomaly: false
  };
  const resMl = analyzePacket(benignMl);
  assert(resMl.sourceLabel === "Benign", "ML path preserves sourceLabel");
  assert(resMl.category === "Normal Traffic", "ML benign maps to 'Normal Traffic'");
  assert(resMl.riskLevel === "Low", "ML benign risk level is Low");

  // 3c. ML path where source says Benign, but ML detects anomaly / attack
  const anomalyMl = {
    Label: "Benign",
    mlAttackProbability: 0.85,
    mlPrediction: "ATTACK",
    mlAnomaly: true,
    mlRiskLevel: "High"
  };
  const resAnomaly = analyzePacket(anomalyMl);
  assert(resAnomaly.sourceLabel === "Benign", "Ground truth preserved as Benign");
  assert(resAnomaly.category === "Anomaly Traffic", "Unclassified attack on benign flow flagged as 'Anomaly Traffic'");
  assert(resAnomaly.riskLevel === "High", "Risk escalated to High");
}

// ----------------------------------------------------
// Test 4: Multiclass Model Predictions & Ground Truth Separation
// ----------------------------------------------------
console.log("\n▶ Running Test 4: Multiclass Predictions & Ground Truth Separation...");
{
  const packetWithBoth = {
    Label: "DrDoS_DNS",
    mlAttackProbability: 0.94,
    mlPrediction: "ATTACK",
    mlAttackType: "DDOS attack-HOIC",
    mlModel: "Combined XGBoost + Isolation Forest",
    mlAnomaly: true
  };

  const analysis = analyzePacket(packetWithBoth);

  assert(analysis.sourceLabel === "DrDoS_DNS", "Ground truth sourceLabel preserved untouched");
  assert(analysis.attackType === "DDOS attack-HOIC", "Model prediction recorded in attackType");
  assert(analysis.category === "DDOS attack-HOIC", "Active classification reflects multiclass model prediction");
  assert(analysis.riskLevel === "High", "High probability attack marked High risk");
}

// ----------------------------------------------------
// Test 5: Fallback Heuristic Pattern Matching with Mixed Case
// ----------------------------------------------------
console.log("\n▶ Running Test 5: Fallback Heuristic Matching...");
{
  // Uppercase LABEL containing "brute force"
  const bf = { LABEL: "FTP-BruteForce", destinationPort: 21 };
  const resBf = analyzePacket(bf);
  assert(resBf.sourceLabel === "FTP-BruteForce", "Mixed-case sourceLabel parsed");
  assert(resBf.category === "Brute Force Attack", "Matched Brute Force threat signature");
  assert(resBf.riskLevel === "High", "Brute Force classified as High risk");

  // Custom known attack label without existing regex signature
  const customAttack = { Label: "Infilteration_Dropbox" };
  const resCustom = analyzePacket(customAttack);
  assert(resCustom.sourceLabel === "Infilteration_Dropbox", "Preserves custom sourceLabel");
  assert(resCustom.category === "Infilteration_Dropbox", "Category retains source label rather than generic fallback");
}

console.log("\n========================================================");
console.log(`  ATTACK CATEGORY TESTS COMPLETE: ${passedTests} / ${totalTests} PASSED`);
console.log("========================================================\n");
