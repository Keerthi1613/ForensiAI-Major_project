import sqlite3 from "sqlite3";
import path from "path";
import { fileURLToPath } from "url";
import { explainSample } from "../mlBridge.js";
import { getKnowledgeForIncident, getMitreForIncident } from "../knowledge_base.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const projectRoot = path.resolve(__dirname, "..", "..");
const testDbPath = path.join(projectRoot, "scratch", "isolated_synthetic_test.db");

const db = new sqlite3.Database(testDbPath);

function query(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) => {
      if (err) reject(err);
      else resolve(rows);
    });
  });
}

async function runStage3() {
  console.log("=======================================================");
  console.log("STAGE 3: REAL ML INVESTIGATION & SHAP EXPLAINABILITY");
  console.log("=======================================================\n");

  const targetIds = [1, 13, 4, 12, 36];
  const rows = await query(`SELECT * FROM incidents WHERE id IN (${targetIds.join(",")}) ORDER BY id`);

  console.log(`Retrieved ${rows.length} representative incidents for deep ML & SHAP verification:\n`);

  const results = [];

  for (const row of rows) {
    const raw = JSON.parse(row.raw_data);
    const scenario = raw.scenario;
    const gtLabel = raw.ground_truth_label;
    const gtMitre = raw.ground_truth_mitre_id || "None";

    console.log(`-------------------------------------------------------`);
    console.log(`INCIDENT ID #${row.id} - [Scenario: ${scenario}]`);
    console.log(`Ground-Truth Label   : ${gtLabel} (MITRE: ${gtMitre})`);
    console.log(`Source IP / Port     : ${row.sourceIp} -> Dst Port: ${row.destinationPort} (${row.protocol})`);
    console.log(`Assigned Category    : ${row.category}`);
    console.log(`Assigned Risk Level  : ${row.riskLevel}`);
    console.log(`Threat Score         : ${row.threatScore} / 100`);

    // Supervised XGBoost + Unsupervised Isolation Forest in raw_data
    console.log(`\nML Model Inferences (from Raw Telemetry):`);
    console.log(`  Model Architecture : ${raw.mlModel || 'Combined XGBoost + Isolation Forest'}`);
    console.log(`  Predicted Class    : ${raw.mlPredictedClass} (${raw.mlPrediction})`);
    console.log(`  Attack Probability : ${(raw.mlAttackProbability * 100).toFixed(2)}%`);
    console.log(`  Isolation Forest   : Anomaly=${raw.mlAnomaly} (${raw.mlAnomalyLabel}) | Score: ${raw.mlAnomalyScore}`);
    console.log(`  Risk Engine Level  : ${raw.mlRiskLevel}`);

    // Live SHAP Explanation
    console.log(`\nGenerating Live SHAP Explanation via TreeExplainer...`);
    const shapResult = await explainSample(raw);

    console.log(`  SHAP Status        : ${shapResult.status}`);
    console.log(`  Model Evaluated    : ${shapResult.model}`);
    console.log(`  SHAP Prediction    : ${shapResult.prediction_label} (Prob: ${(shapResult.attack_probability * 100).toFixed(2)}%)`);
    console.log(`  Top 5 SHAP Contributing Features:`);
    shapResult.top_features.forEach((feat, idx) => {
      console.log(`    [#${idx + 1}] ${feat.feature.padEnd(20)} = ${String(feat.value).padEnd(10)} | SHAP: ${(feat.shap_value >= 0 ? '+' : '') + feat.shap_value.toFixed(4).padEnd(8)} (${feat.direction})`);
    });

    // MITRE ATT&CK Mapping
    const mitre = getMitreForIncident(
      row.category || raw.category || raw.scenario || raw.Label || "",
      raw.scenario || raw.attackType || row.action || "",
      row.riskLevel || ""
    );
    const knowledge = getKnowledgeForIncident(row.category || raw.scenario || "", raw.scenario || "");
    console.log(`\nMITRE ATT&CK & Knowledge Mapping:`);
    if (mitre) {
      console.log(`  Technique ID       : ${mitre.id}`);
      console.log(`  Technique Name     : ${mitre.name}`);
      console.log(`  Tactic             : ${mitre.tactic}`);
    } else {
      console.log(`  Technique          : No malicious MITRE technique mapped (Benign Baseline)`);
    }
    console.log(`  Playbook Action    : ${knowledge.technique}`);
    console.log(`  Top Recommendation : ${knowledge.mitigation[0]}`);

    results.push({
      id: row.id,
      scenario,
      gtLabel,
      gtMitre,
      prediction: raw.mlPrediction,
      prob: raw.mlAttackProbability,
      anomaly: raw.mlAnomaly,
      anomalyScore: raw.mlAnomalyScore,
      topFeature: shapResult.top_features[0]?.feature,
      mitreId: mitre?.id || "None"
    });
  }

  console.log("\n=======================================================");
  console.log("STAGE 3 SUMMARY TABLE OF REPRESENTATIVE INCIDENTS");
  console.log("=======================================================");
  console.table(results);

  db.close();
}

runStage3().catch(err => {
  console.error("Stage 3 Failure:", err);
  process.exit(1);
});

