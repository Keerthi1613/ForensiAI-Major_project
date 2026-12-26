import { explainSample, predictSample } from "../mlBridge.js";
import path from "path";
import { fileURLToPath } from "url";
import { extractDestinationPort, extractProtocol } from "../index.js";
import { getMitreForIncident } from "../knowledge_base.js";


const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function runSHAPIntegrationTests() {
  console.log("\n=======================================================");
  console.log("🧪 ForensiAI SHAP Explainability & Network Metadata Suite");
  console.log("=======================================================\n");

  let passed = 0;
  let failed = 0;

  const assert = (condition, message) => {
    if (condition) {
      console.log(`  ✅ PASS: ${message}`);
      passed++;
    } else {
      console.error(`  ❌ FAIL: ${message}`);
      failed++;
    }
  };

  try {
    // Test 1: Python SHAP explanation execution
    console.log("▶ Running Test 1: Python SHAP explanation via mlBridge...");
    const sampleInput = {
      "Dst Port": 80,
      "Protocol": 6,
      "Flow Duration": 20553406,
      "Tot Fwd Pkts": 10,
      "Tot Bwd Pkts": 7,
      "Init Fwd Win Byts": 14600,
      "Init Bwd Win Byts": 222
    };

    const explanation = await explainSample(sampleInput);
    assert(explanation.status === "success", "SHAP explanation returned status 'success'");
    assert(Array.isArray(explanation.top_features), "top_features is an array");
    assert(explanation.top_features.length === 5, "Returns exactly 5 top SHAP feature contributions");

    const firstFeature = explanation.top_features[0];
    assert(typeof firstFeature.feature === "string", "Feature name is string");
    assert(typeof firstFeature.value === "number", "Feature value is numeric");
    assert(typeof firstFeature.shap_value === "number", "SHAP value is numeric");
    assert(typeof firstFeature.abs_shap_value === "number", "Absolute SHAP value is numeric");
    assert(["toward ATTACK", "away from ATTACK"].includes(firstFeature.direction), "Direction is 'toward ATTACK' or 'away from ATTACK'");

    // Test 2: Network metadata extraction (Destination Port & Protocol)
    console.log("\n▶ Running Test 2: Network Metadata Extraction (Dst Port & Protocol)...");
    const dstPortVal = extractDestinationPort(sampleInput);
    const protocolVal = extractProtocol(sampleInput);

    assert(dstPortVal === 80, "Destination Port correctly extracted as integer 80");
    assert(protocolVal === "TCP (6)", "Protocol number 6 correctly formatted as 'TCP (6)'");

    const udpSample = { "Destination Port": "443", "Protocol": 17 };
    assert(extractDestinationPort(udpSample) === 443, "Extracted Destination Port 443 from alternative key 'Destination Port'");
    assert(extractProtocol(udpSample) === "UDP (17)", "Protocol number 17 correctly formatted as 'UDP (17)'");

    // Test 3: Base Score Compatibility Fix
    console.log("\n▶ Running Test 3: Base Score Compatibility Fix Verification...");
    assert(explanation.model.includes("XGBoost"), "Explanation specifies XGBoost model");
    assert(explanation.predicted_class !== undefined, "Prediction metadata contains predicted_class");
    assert(explanation.prediction_label !== undefined, "Prediction metadata contains prediction_label");

    // Test 4: Multiclass Cascade & Attack Type Verification
    console.log("\n▶ Running Test 4: Multiclass Cascade & attack_type Output...");
    const benignInput = {
      "Dst Port": 22,
      "Protocol": 6,
      "Timestamp": "22/02/2018 08:26:03",
      "Flow Duration": 20553406,
      "Tot Fwd Pkts": 10,
      "Tot Bwd Pkts": 7,
      "TotLen Fwd Pkts": 1063,
      "TotLen Bwd Pkts": 1297,
      "Fwd Pkt Len Max": 744,
      "Fwd Pkt Len Min": 0,
      "Fwd Pkt Len Mean": 106.3,
      "Fwd Pkt Len Std": 239.357,
      "Bwd Pkt Len Max": 976,
      "Bwd Pkt Len Min": 0,
      "Bwd Pkt Len Mean": 185.28,
      "Bwd Pkt Len Std": 363.39,
      "Flow Byts/s": 114.82,
      "Flow Pkts/s": 0.827,
      "Flow IAT Mean": 1284587,
      "Flow IAT Std": 4865569,
      "Flow IAT Max": 19526080,
      "Flow IAT Min": 12,
      "Fwd IAT Tot": 20553406,
      "Fwd IAT Mean": 2283711,
      "Fwd IAT Std": 6467164,
      "Fwd IAT Max": 19526080,
      "Fwd IAT Min": 22,
      "Bwd IAT Tot": 782332,
      "Bwd IAT Mean": 130388,
      "Bwd IAT Std": 126280,
      "Bwd IAT Max": 245143,
      "Bwd IAT Min": 2639,
      "Fwd Header Len": 212,
      "Bwd Header Len": 152,
      "Fwd Pkts/s": 0.4865,
      "Bwd Pkts/s": 0.3405,
      "Pkt Len Min": 0,
      "Pkt Len Max": 976,
      "Pkt Len Mean": 131.11,
      "Pkt Len Std": 281.99,
      "Pkt Len Var": 79521.16,
      "FIN Flag Cnt": 0,
      "SYN Flag Cnt": 0,
      "RST Flag Cnt": 0,
      "PSH Flag Cnt": 1,
      "ACK Flag Cnt": 0,
      "URG Flag Cnt": 0,
      "ECE Flag Cnt": 0,
      "Pkt Size Avg": 138.82,
      "Fwd Seg Size Avg": 106.3,
      "Bwd Seg Size Avg": 185.28,
      "Subflow Fwd Pkts": 10,
      "Subflow Fwd Byts": 1063,
      "Subflow Bwd Pkts": 7,
      "Subflow Bwd Byts": 1297,
      "Init Fwd Win Byts": 14600,
      "Init Bwd Win Byts": 222,
      "Fwd Act Data Pkts": 4,
      "Fwd Seg Size Min": 20
    };
    const benignPred = await predictSample(benignInput);
    assert(benignPred.prediction_label === "BENIGN", "Sample predicted as BENIGN by binary model");
    assert(benignPred.attack_type === "BENIGN", "BENIGN flow receives attack_type == 'BENIGN'");

    const attackInput = {
      "Dst Port": 80,
      "Flow Duration": 20553406,
      "Tot Fwd Pkts": 10,
      "Tot Bwd Pkts": 7,
      "Init Fwd Win Byts": 14600,
      "Init Bwd Win Byts": 222
    };
    const attackPred = await predictSample(attackInput);
    assert(attackPred.prediction_label === "ATTACK", "Sample predicted as ATTACK by binary model");
    assert(typeof attackPred.attack_type === "string" && attackPred.attack_type !== "BENIGN", "ATTACK flow receives non-BENIGN attack_type");

    // Test 5: MITRE ATT&CK Mapping Verification
    console.log("\n▶ Running Test 5: MITRE ATT&CK Mapping Verification...");
    const benignMitre = getMitreForIncident("normal_web", "traffic", "Low");
    assert(benignMitre === null, "Benign incident returns null MITRE technique mapping");

    const portScanMitre = getMitreForIncident("port_scan", "scanning open ports", "High");
    assert(portScanMitre !== null && portScanMitre.id === "T1046" && portScanMitre.name === "Network Service Discovery", "Port scan returns MITRE T1046 (Network Service Discovery)");

    const dosMitre = getMitreForIncident("dos_simulation", "denial of service flood", "High");
    assert(dosMitre !== null && dosMitre.id === "T1498" && dosMitre.name === "Network Denial of Service", "DoS simulation returns MITRE T1498 (Network Denial of Service)");

    const bruteForceMitre = getMitreForIncident("brute_force", "failed login attempt", "High");
    assert(bruteForceMitre !== null && bruteForceMitre.id === "T1110" && bruteForceMitre.name === "Brute Force", "Brute force returns MITRE T1110 (Brute Force)");

    // Test 6: HTTP Explanation Endpoints MITRE Integration Verification
    console.log("\n▶ Running Test 6: HTTP Explanation Endpoints MITRE Verification (/api/explain & /api/incidents/:id/explain)...");
    
    // Test POST /api/explain with benign sample
    const benignApiRes = await fetch("http://localhost:8080/api/explain", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        category: "normal_web",
        riskLevel: "Low",
        "Dst Port": 80,
        "Protocol": 6
      })
    });
    assert(benignApiRes.ok, "POST /api/explain returns status 200 OK for benign sample");
    const benignApiData = await benignApiRes.json();
    assert(benignApiData.mitre === null, "POST /api/explain returns mitre == null for benign incident");

    // Test POST /api/explain with port_scan attack sample
    const attackApiRes = await fetch("http://localhost:8080/api/explain", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        category: "port_scan",
        riskLevel: "High",
        "Dst Port": 80,
        "Protocol": 6
      })
    });
    assert(attackApiRes.ok, "POST /api/explain returns status 200 OK for attack sample");
    const attackApiData = await attackApiRes.json();
    assert(
      attackApiData.mitre !== null &&
      attackApiData.mitre.id === "T1046" &&
      attackApiData.mitre.name === "Network Service Discovery",
      "POST /api/explain returns technique ID T1046 and name 'Network Service Discovery' for port_scan"
    );

    // Test GET /api/incidents/:id/explain after ingesting sample incident
    const ingestRes = await fetch("http://localhost:8080/api/ingest", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        data: [{
          category: "dos_simulation denial of service flood",
          label: "ddos",
          sourceIp: "192.168.1.50",
          destinationIp: "10.0.0.1",
          raw_data: JSON.stringify({ category: "dos_simulation", scenario: "dos_simulation" })
        }]
      })
    });
    assert(ingestRes.ok, "POST /api/ingest ingested sample test incident");

    const incidentsRes = await fetch("http://localhost:8080/api/incidents");
    const incidents = await incidentsRes.json();
    assert(Array.isArray(incidents) && incidents.length > 0, "GET /api/incidents returned incident list");
    const testIncident = incidents.find(i => i.category.toLowerCase().includes("dos") || i.category.toLowerCase().includes("flood")) || incidents[0];

    const incidentExplainRes = await fetch(`http://localhost:8080/api/incidents/${testIncident.id}/explain`);
    assert(incidentExplainRes.ok, `GET /api/incidents/${testIncident.id}/explain returns status 200 OK`);
    const incidentExplainData = await incidentExplainRes.json();
    assert(
      incidentExplainData.mitre !== null &&
      incidentExplainData.mitre.id === "T1498" &&
      incidentExplainData.mitre.name === "Network Denial of Service",
      `GET /api/incidents/${testIncident.id}/explain returns technique ID T1498 (Network Denial of Service) for dos_simulation`
    );

    // Test 7: Local Ollama Chat Integration Verification (POST /api/chat)
    console.log("\n▶ Running Test 7: Local Ollama Chat Integration Verification (POST /api/chat)...");
    const chatRes = await fetch("http://localhost:8080/api/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message: "Summarize current high-risk threats and mitigations" })
    });
    assert(chatRes.ok, "POST /api/chat returns status 200 OK");
    const chatData = await chatRes.json();
    assert(typeof chatData.response === "string" && chatData.response.length > 0, "POST /api/chat returns non-empty response string");
    assert(["ollama", "rule_engine"].includes(chatData.source), `POST /api/chat specifies valid source ('${chatData.source}')`);
    console.log(`  ℹ️ Chat Assistant Source Active: ${chatData.source}${chatData.model ? ` (Model: ${chatData.model})` : ""}`);






  } catch (err) {
    console.error("❌ Test suite encountered unhandled error:", err);
    failed++;
  }

  console.log("\n=======================================================");
  console.log(`📊 TOTAL SHAP INTEGRATION TESTS: ${passed + failed}`);
  console.log(`   PASSED: ${passed}`);
  console.log(`   FAILED: ${failed}`);
  console.log("=======================================================\n");

  if (failed > 0) {
    process.exit(1);
  }
}

runSHAPIntegrationTests();
