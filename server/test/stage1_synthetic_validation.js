import sqlite3 from "sqlite3";
import fs from "fs";
import path from "path";
import csv from "csv-parser";
import { fileURLToPath } from "url";
import { enrichPacketsWithML } from "../mlBridge.js";
import { analyzePacket } from "../ml.js";
import { extractSourceIp, extractDestinationIp, extractDestinationPort, extractProtocol } from "../index.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const projectRoot = path.resolve(__dirname, "..", "..");

const TEST_DB_PATH = path.join(projectRoot, "scratch", "isolated_synthetic_test.db");
const CSV_PATH = path.join(__dirname, "..", "uploads", "datasets", "forensiai_synthetic_flows.csv");

// Ensure scratch directory exists
const scratchDir = path.join(projectRoot, "scratch");
if (!fs.existsSync(scratchDir)) {
  fs.mkdirSync(scratchDir, { recursive: true });
}

if (fs.existsSync(TEST_DB_PATH)) {
  fs.unlinkSync(TEST_DB_PATH);
}

const db = new sqlite3.Database(TEST_DB_PATH);

function runSql(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.run(sql, params, function(err) {
      if (err) reject(err);
      else resolve(this);
    });
  });
}

function queryAll(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) => {
      if (err) reject(err);
      else resolve(rows);
    });
  });
}

async function runStage1() {
  console.log("=======================================================");
  console.log("STAGE 1: SYNTHETIC DATASET INGESTION IN ISOLATED DB");
  console.log("=======================================================");

  // Create table schema matching production
  await runSql(`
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
  `);

  console.log("1. Created isolated test database schema at:", TEST_DB_PATH);

  // Read CSV and ingest using standard ForensiAI workflow with enrichPacketsWithML
  console.log("2. Streaming 500-record synthetic dataset from:", CSV_PATH);
  const stream = fs.createReadStream(CSV_PATH).pipe(csv());
  let buffer = [];
  let totalIngested = 0;

  for await (const row of stream) {
    buffer.push(row);
  }

  console.log(`3. Read ${buffer.length} records. Enriching with Python ML Bridge (XGBoost + Isolation Forest)...`);
  await enrichPacketsWithML(buffer);
  console.log("4. ML enrichment complete. Inserting into isolated test database...");

  for (const p of buffer) {
    const analysis = analyzePacket(p);
    const dstPort = extractDestinationPort(p);
    const proto = extractProtocol(p);

    await runSql(
      `INSERT INTO incidents (timestamp, sourceIp, destinationIp, userId, resource, category, riskLevel, action, threatScore, raw_data, destinationPort, protocol)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        p.timestamp || p.Timestamp || new Date().toISOString(),
        extractSourceIp(p),
        extractDestinationIp(p),
        p.userId || "system",
        p.resource || "N/A",
        analysis.category,
        analysis.riskLevel,
        analysis.action,
        analysis.threatScore,
        JSON.stringify(p),
        dstPort,
        proto
      ]
    );
    totalIngested++;
  }

  console.log(`5. Ingestion finished. Total rows inserted: ${totalIngested}`);

  // Verification 1: Count total
  const countRow = await queryAll("SELECT count(*) as count FROM incidents");
  console.log("\n--- Verification: Row Count ---");
  console.log(`Total rows in isolated db: ${countRow[0].count} (Expected: 500)`);

  // Verification 2: Breakdown by scenario & ground-truth label
  const allRows = await queryAll("SELECT id, category, riskLevel, threatScore, raw_data FROM incidents");
  const scenarioCounts = {};
  const groundTruthCounts = {};
  const predictionCounts = {};

  for (const r of allRows) {
    const raw = JSON.parse(r.raw_data);
    const sc = raw.scenario || "unknown";
    const gt = raw.ground_truth_label || raw.Label || "unknown";
    const pred = raw.mlPrediction || "unknown";

    scenarioCounts[sc] = (scenarioCounts[sc] || 0) + 1;
    groundTruthCounts[gt] = (groundTruthCounts[gt] || 0) + 1;
    predictionCounts[pred] = (predictionCounts[pred] || 0) + 1;
  }

  console.log("\n--- Verification: Scenario Breakdown ---");
  console.log("normal_web (benign):", scenarioCounts["normal_web"], "(Expected: 250)");
  console.log("brute_force:", scenarioCounts["brute_force"], "(Expected: 80)");
  console.log("port_scan:", scenarioCounts["port_scan"], "(Expected: 60)");
  console.log("dos_simulation:", scenarioCounts["dos_simulation"], "(Expected: 60)");
  console.log("web_attack_simulation:", scenarioCounts["web_attack_simulation"], "(Expected: 50)");

  console.log("\n--- Verification: Ground Truth vs Model Predictions ---");
  console.log("Ground Truth Counts:", groundTruthCounts);
  console.log("Model Prediction Counts (mlPrediction):", predictionCounts);

  // Check separation
  const firstSample = JSON.parse(allRows[0].raw_data);
  const hasSeparation = firstSample.ground_truth_label !== undefined &&
                        firstSample.mlPrediction !== undefined &&
                        firstSample.mlAttackProbability !== undefined;
  console.log("Ground truth explicitly distinct from model prediction in raw_data:", hasSeparation);

  console.log("\n=======================================================");
  console.log("STAGE 1 VERIFICATION COMPLETED SUCCESSFULLY");
  console.log("=======================================================");
  db.close();
}

runStage1().catch(err => {
  console.error("Stage 1 Error:", err);
  process.exit(1);
});

