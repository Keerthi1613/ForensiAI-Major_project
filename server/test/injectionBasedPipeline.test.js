/**
 * ForensiAI — Injection-Based Event Display & Deduplication Test Suite
 * Strictly isolated: uses a temporary SQLite database in OS temp dir.
 * Never modifies server/forensiai.db.
 *
 * Tests:
 * 1. No injection: 0 new detections, 0 incidents, historical rows preserved separately.
 * 2. Benign dataset: rows processed cleanly, 0 threats classified, 0 incidents created.
 * 3. Threat dataset: known threats detected with provenance (sourceId, timestamp, detectedAt, runId),
 *    incidents created only when rules justify.
 * 4. Repeated processing: exact same file re-processed is skipped as duplicate (0 duplicate events/incidents).
 * 5. Scope filtering: detected vs historical vs all remain strictly separated.
 * 6. Authorized live ingest (/api/ingest style): deduplicated on repeat submission.
 */

import fs from "fs";
import os from "os";
import path from "path";
import assert from "assert";
import sqlite3 from "sqlite3";
import {
  initializeProvenanceSchema,
  processCsvThroughPipeline,
  persistClassifiedBatch,
  buildScopeWhereClause,
  getIngestionRuns,
} from "../ingestionService.js";
import { analyzePacket } from "../ml.js";

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "forensiai_injection_test_"));
const testDbPath = path.join(tmpDir, "isolated_pipeline.db");
const benignCsv = path.join(tmpDir, "benign_sample.csv");
const threatCsv = path.join(tmpDir, "mixed_threat_sample.csv");

function dbRun(db, sql, params = []) {
  return new Promise((resolve, reject) => {
    db.run(sql, params, function (err) {
      if (err) reject(err);
      else resolve({ lastID: this.lastID, changes: this.changes });
    });
  });
}

function dbGet(db, sql, params = []) {
  return new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) => (err ? reject(err) : resolve(row)));
  });
}

function dbAll(db, sql, params = []) {
  return new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) => (err ? reject(err) : resolve(rows || [])));
  });
}

async function runTests() {
  console.log("=================================================================");
  console.log("  FORENSIAI INJECTION-BASED EVENT DISPLAY & DEDUP TEST SUITE");
  console.log("=================================================================\n");

  const db = new sqlite3.Database(testDbPath);

  // Create base pre-migration incidents table & seed 3 historical rows (simulating existing production data)
  await dbRun(
    db,
    `CREATE TABLE incidents (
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
    )`
  );

  await dbRun(
    db,
    `INSERT INTO incidents (timestamp, sourceIp, destinationIp, userId, resource, category, riskLevel, action, threatScore, raw_data)
     VALUES ('21/02/2018 01:55:46', '0.0.0.0', '0.0.0.0', 'system', 'N/A', 'DDOS attack-HOIC', 'High', 'Mitigation Active', 99.5, '{}')`
  );
  await dbRun(
    db,
    `INSERT INTO incidents (timestamp, sourceIp, destinationIp, userId, resource, category, riskLevel, action, threatScore, raw_data)
     VALUES ('21/02/2018 01:56:00', '0.0.0.0', '0.0.0.0', 'system', 'N/A', 'Normal Traffic', 'Low', 'Logged', 5.2, '{}')`
  );

  // Run additive provenance migration
  await initializeProvenanceSchema(db);

  // TEST 1: No injection
  console.log("▶ Test 1: No Injection State (Baseline Verification)");
  const histCount = (await dbGet(db, "SELECT COUNT(*) as c FROM incidents WHERE recordOrigin = 'historical'")).c;
  const newBefore = (await dbGet(db, "SELECT COUNT(*) as c FROM incidents WHERE recordOrigin = 'detected'")).c;
  const threatsNewBefore = (await dbGet(db, "SELECT COUNT(*) as c FROM incidents WHERE recordOrigin = 'detected' AND isThreat = 1")).c;
  const secIncBefore = (await dbGet(db, "SELECT COUNT(*) as c FROM security_incidents")).c;

  assert.strictEqual(histCount, 2, "Historical records must be preserved untouched");
  assert.strictEqual(newBefore, 0, "Zero new flows when nothing has been injected");
  assert.strictEqual(threatsNewBefore, 0, "Zero new threats when nothing has been injected");
  assert.strictEqual(secIncBefore, 0, "Zero new security incidents when nothing has been injected");
  console.log(`  ✅ PASS: historical=${histCount}, newFlows=${newBefore}, newThreats=${threatsNewBefore}, escalatedIncidents=${secIncBefore}\n`);

  // TEST 2: Benign dataset (no fabricated threats!)
  console.log("▶ Test 2: Benign Dataset Processing");
  fs.writeFileSync(
    benignCsv,
    [
      "Timestamp,Src IP,Dst IP,Dst Port,Protocol,Label",
      "2026-12-26T10:00:00Z,192.0.2.10,198.51.100.5,443,6,Benign",
      "2026-12-26T10:01:00Z,192.0.2.11,198.51.100.5,80,6,Benign",
      "2026-12-26T10:02:00Z,192.0.2.12,198.51.100.8,53,17,Normal",
    ].join("\n")
  );

  // Mock deterministic ML output matching real benign traffic
  const benignEnrich = async (rows) => {
    for (const r of rows) {
      r.mlPrediction = "BENIGN";
      r.mlAttackProbability = 0.03;
      r.mlAnomaly = false;
      r.mlRiskLevel = "Low";
      r.mlAttackType = "BENIGN";
    }
  };

  const benignRun = await processCsvThroughPipeline(db, {
    filePath: benignCsv,
    sourceType: "dataset_upload",
    sourceId: "ds_benign_001",
    sourceName: "benign_sample.csv",
    enrichFn: benignEnrich,
  });

  assert.strictEqual(benignRun.status, "completed");
  assert.strictEqual(benignRun.rowsProcessed, 3);
  assert.strictEqual(benignRun.threatsDetected, 0, "Benign dataset must produce 0 threats");
  assert.strictEqual(benignRun.benignCount, 3, "All 3 rows must be classified as benign");
  assert.strictEqual(benignRun.incidentsCreated, 0, "Benign dataset must create 0 incidents");

  const benignNewThreats = (await dbGet(db, "SELECT COUNT(*) as c FROM incidents WHERE recordOrigin = 'detected' AND isThreat = 1")).c;
  assert.strictEqual(benignNewThreats, 0, "Threat Events view must show 0 rows after benign upload");
  console.log(`  ✅ PASS: processed=${benignRun.rowsProcessed}, threats=${benignRun.threatsDetected}, benign=${benignRun.benignCount}, incidents=${benignRun.incidentsCreated}\n`);

  // Also test deterministic fallback (no ML output & no label threat signature)
  const fallbackNoLabel = analyzePacket({ sourceIp: "192.0.2.99", dstPort: "443", action: "GET /index.html" });
  assert.strictEqual(fallbackNoLabel.isThreat, false, "Unlabeled flow without ML output must never invent a threat");
  assert.strictEqual(fallbackNoLabel.threatScore, 0, "Must never add random noise threat score");

  // TEST 3: Mixed dataset containing known threats
  console.log("▶ Test 3: Dataset Containing Known Threats");
  fs.writeFileSync(
    threatCsv,
    [
      "Timestamp,Src IP,Dst IP,Dst Port,Protocol,Label",
      "2026-12-26T11:00:00Z,203.0.113.50,198.51.100.10,80,6,DDOS attack-HOIC",
      "2026-12-26T11:00:05Z,203.0.113.51,198.51.100.10,22,6,Brute Force -Web",
      "2026-12-26T11:00:10Z,203.0.113.52,198.51.100.10,443,6,Benign",
      "2026-12-26T11:00:15Z,203.0.113.53,198.51.100.10,8080,6,Port Scan",
    ].join("\n")
  );

  const threatEnrich = async (rows) => {
    for (const r of rows) {
      if (r.Label.includes("DDOS")) {
        r.mlPrediction = "ATTACK";
        r.mlAttackProbability = 0.97;
        r.mlAnomaly = true;
        r.mlRiskLevel = "High";
        r.mlAttackType = "DDOS attack-HOIC";
      } else if (r.Label.includes("Brute Force")) {
        r.mlPrediction = "ATTACK";
        r.mlAttackProbability = 0.89;
        r.mlAnomaly = true;
        r.mlRiskLevel = "High";
        r.mlAttackType = "Brute Force -Web";
      } else if (r.Label.includes("Port Scan")) {
        r.mlPrediction = "ATTACK";
        r.mlAttackProbability = 0.58;
        r.mlAnomaly = false;
        r.mlRiskLevel = "Medium";
        r.mlAttackType = "Port Scan";
      } else {
        r.mlPrediction = "BENIGN";
        r.mlAttackProbability = 0.04;
        r.mlAnomaly = false;
        r.mlRiskLevel = "Low";
        r.mlAttackType = "BENIGN";
      }
    }
  };

  const threatRun = await processCsvThroughPipeline(db, {
    filePath: threatCsv,
    sourceType: "dataset_upload",
    sourceId: "ds_threats_002",
    sourceName: "mixed_threat_sample.csv",
    enrichFn: threatEnrich,
  });

  assert.strictEqual(threatRun.status, "completed");
  assert.strictEqual(threatRun.rowsProcessed, 4);
  assert.strictEqual(threatRun.threatsDetected, 3, "Must detect exactly 3 threats (2 High + 1 Medium)");
  assert.strictEqual(threatRun.benignCount, 1, "Must keep 1 benign flow out of Threat Events");
  assert.strictEqual(threatRun.incidentsCreated, 2, "Must escalate exactly 2 High-severity incidents (not Medium p=0.58)");

  // Verify provenance columns on detected threat rows
  const detectedThreats = await dbAll(
    db,
    "SELECT * FROM incidents WHERE sourceId = 'ds_threats_002' AND isThreat = 1 ORDER BY id ASC"
  );
  assert.strictEqual(detectedThreats.length, 3);
  for (const row of detectedThreats) {
    assert.strictEqual(row.recordOrigin, "detected");
    assert.strictEqual(row.sourceType, "dataset_upload");
    assert.strictEqual(row.sourceId, "ds_threats_002");
    assert.strictEqual(row.ingestionRunId, threatRun.runId);
    assert(row.timestamp && row.timestamp.startsWith("2026-12-26T11:00:"), "Original event timestamp preserved");
    assert(row.detectedAt && row.detectedAt.length > 0, "Detection timestamp recorded separately");
    assert(row.eventFingerprint && row.eventFingerprint.length === 64, "SHA-256 fingerprint recorded");
    assert.strictEqual(row.mlClassified, 1);
  }
  console.log(`  ✅ PASS: processed=${threatRun.rowsProcessed}, threats=${threatRun.threatsDetected}, benign=${threatRun.benignCount}, incidents=${threatRun.incidentsCreated}, provenance verified\n`);

  // TEST 4: Repeated processing of identical dataset (Deduplication)
  console.log("▶ Test 4: Repeated Processing Deduplication");
  const repeatRun = await processCsvThroughPipeline(db, {
    filePath: threatCsv,
    sourceType: "dataset_upload",
    sourceId: "ds_threats_002_retry",
    sourceName: "mixed_threat_sample.csv",
    enrichFn: threatEnrich,
  });

  assert.strictEqual(repeatRun.status, "duplicate_skipped", "Re-processing identical dataset must be skipped");
  assert.strictEqual(repeatRun.rowsProcessed, 0, "0 new rows processed on duplicate upload");
  assert.strictEqual(repeatRun.threatsDetected, 0, "0 new threats created on duplicate upload");
  assert.strictEqual(repeatRun.incidentsCreated, 0, "0 new incidents created on duplicate upload");
  assert.strictEqual(repeatRun.duplicatesSkipped, 4, "4 duplicate rows reported as skipped");

  const totalEventsAfterRepeat = (await dbGet(db, "SELECT COUNT(*) as c FROM incidents")).c;
  const totalIncAfterRepeat = (await dbGet(db, "SELECT COUNT(*) as c FROM security_incidents")).c;
  assert.strictEqual(totalEventsAfterRepeat, 2 + 3 + 4, "Total event count must not grow on duplicate upload");
  assert.strictEqual(totalIncAfterRepeat, 2, "Total incident count must not grow on duplicate upload");
  console.log(`  ✅ PASS: status=${repeatRun.status}, dupesSkipped=${repeatRun.duplicatesSkipped}, totalEvents=${totalEventsAfterRepeat}, totalIncidents=${totalIncAfterRepeat}\n`);

  // TEST 5: Authorized live traffic batch dedup
  console.log("▶ Test 5: Authorized Live Traffic Batch Deduplication");
  const liveBatch = [
    {
      Timestamp: "2026-12-26T12:00:00Z",
      "Src IP": "203.0.113.90",
      "Dst IP": "198.51.100.20",
      "Dst Port": "22",
      Protocol: "6",
      Label: "Brute Force",
      mlPrediction: "ATTACK",
      mlAttackProbability: 0.92,
      mlAnomaly: true,
      mlRiskLevel: "High",
      mlAttackType: "Brute Force",
    },
  ];
  const live1 = await persistClassifiedBatch(db, liveBatch, {
    sourceType: "live_traffic",
    sourceId: "sensor_edge_01",
    ingestionRunId: "run_live_1",
    dedupNamespace: "sensor_edge_01",
    skipEnrichment: true,
  });
  const live2 = await persistClassifiedBatch(db, liveBatch, {
    sourceType: "live_traffic",
    sourceId: "sensor_edge_01",
    ingestionRunId: "run_live_2",
    dedupNamespace: "sensor_edge_01",
    skipEnrichment: true,
  });
  assert.strictEqual(live1.threatsDetected, 1);
  assert.strictEqual(live1.incidentsCreated, 1);
  assert.strictEqual(live2.threatsDetected, 0);
  assert.strictEqual(live2.duplicatesSkipped, 1);
  assert.strictEqual(live2.incidentsCreated, 0);
  console.log(`  ✅ PASS: firstBatch threats=${live1.threatsDetected}, repeatBatch dupesSkipped=${live2.duplicatesSkipped}\n`);

  // TEST 6: Scope separation & run history verification
  console.log("▶ Test 6: Scope Separation & Processing Run Audit Log");
  const scopeDet = buildScopeWhereClause("detected");
  const scopeHist = buildScopeWhereClause("historical");
  const scopeAll = buildScopeWhereClause("all");
  const countDet = (await dbGet(db, `SELECT COUNT(*) as c FROM incidents WHERE ${scopeDet.clause} AND isThreat = 1`)).c;
  const countHist = (await dbGet(db, `SELECT COUNT(*) as c FROM incidents WHERE ${scopeHist.clause} AND isThreat = 1`)).c;
  const countAll = (await dbGet(db, `SELECT COUNT(*) as c FROM incidents WHERE ${scopeAll.clause} AND isThreat = 1`)).c;
  assert.strictEqual(countDet, 4, "3 from CSV + 1 from live traffic");
  assert.strictEqual(countHist, 1, "Only 1 historical row was High threat");
  assert.strictEqual(countAll, 5, "detected + historical = all");

  const runs = await getIngestionRuns(db, 20);
  assert.strictEqual(runs.length, 3, "3 CSV runs recorded (benign, threat, duplicate_skipped)");
  console.log(`  ✅ PASS: scope threats detected=${countDet}, historical=${countHist}, all=${countAll}, runs=${runs.length}\n`);

  db.close();
  fs.rmSync(tmpDir, { recursive: true, force: true });

  console.log("=================================================================");
  console.log("  ALL 6 INJECTION-BASED PIPELINE TESTS PASSED");
  console.log("=================================================================");
}

runTests().catch((err) => {
  console.error("❌ TEST FAILURE:", err);
  try {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  } catch {}
  process.exit(1);
});

