import crypto from "crypto";
import fs from "fs";
import csv from "csv-parser";
import { analyzePacket, extractSourceLabel } from "./ml.js";
import { enrichPacketsWithML } from "./mlBridge.js";

/**
 * Safely extracts source IP without fabricating an attacker address.
 */
export function extractSourceIp(p) {
  if (!p || typeof p !== "object") return "0.0.0.0";
  const val =
    p.sourceIp ||
    p["Src IP"] ||
    p["src_ip"] ||
    p["Source IP"] ||
    p.Source ||
    p.src ||
    p.source ||
    p["Src_IP"] ||
    p["SRC IP"] ||
    p["Source_IP"] ||
    p.SrcIP ||
    p.srcIp;
  return val !== undefined && val !== null && String(val).trim() !== ""
    ? String(val).trim()
    : "0.0.0.0";
}

export function extractDestinationIp(p) {
  if (!p || typeof p !== "object") return "0.0.0.0";
  const val =
    p.destinationIp ||
    p["Dst IP"] ||
    p["dst_ip"] ||
    p["Destination IP"] ||
    p.Destination ||
    p.dst ||
    p.destination ||
    p["Dst_IP"] ||
    p["DST IP"] ||
    p["Destination_IP"] ||
    p.DstIP ||
    p.dstIp;
  return val !== undefined && val !== null && String(val).trim() !== ""
    ? String(val).trim()
    : "0.0.0.0";
}

export function extractDestinationPort(p) {
  if (!p || typeof p !== "object") return null;
  const val =
    p.destinationPort ||
    p.dstPort ||
    p["Dst Port"] ||
    p["dst_port"] ||
    p["Destination Port"] ||
    p.port ||
    p.Port ||
    p["Dst_Port"];
  if (val !== undefined && val !== null && String(val).trim() !== "") {
    const num = parseInt(val, 10);
    return isNaN(num) ? String(val).trim() : num;
  }
  return null;
}

export function extractProtocol(p) {
  if (!p || typeof p !== "object") return null;
  const val = p.protocol || p["Protocol"] || p.proto || p.Proto;
  if (val !== undefined && val !== null && String(val).trim() !== "") {
    const strVal = String(val).trim();
    if (strVal === "6") return "TCP (6)";
    if (strVal === "17") return "UDP (17)";
    if (strVal === "1") return "ICMP (1)";
    return strVal;
  }
  return null;
}

export function extractEventTimestamp(p) {
  if (!p || typeof p !== "object") return null;
  const val = p.timestamp || p.Timestamp || p.EVENT_TIMESTAMP || p.event_timestamp || p.time || p.Time;
  if (val !== undefined && val !== null && String(val).trim() !== "") {
    return String(val).trim();
  }
  return null;
}

/**
 * Computes a streaming SHA-256 hash of a file on disk for duplicate dataset detection.
 */
export function computeFileHash(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    const stream = fs.createReadStream(filePath);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("end", () => resolve(hash.digest("hex")));
    stream.on("error", reject);
  });
}

/**
 * Computes a deterministic fingerprint for a single row/packet to prevent duplicate insertion.
 * Uses canonical sorted JSON of the original raw fields (excluding mutable ML metadata).
 */
export function computeCanonicalRowHash(row) {
  const clean = {};
  const keys = Object.keys(row || {})
    .filter((k) => !k.startsWith("ml") && k !== "_occurrence")
    .sort();
  for (const k of keys) {
    const val = row[k];
    clean[k] = val === undefined || val === null ? "" : String(val).trim();
  }
  return crypto.createHash("sha256").update(JSON.stringify(clean)).digest("hex");
}

export function computeEventFingerprint(namespace, rowHash, occurrence = 0) {
  return crypto
    .createHash("sha256")
    .update(`${namespace}:${rowHash}:${occurrence}`)
    .digest("hex");
}

/**
 * Applies additive, zero-data-loss schema migrations for provenance tracking,
 * deduplication, ingestion run logs, and escalated security incidents.
 */
export function initializeProvenanceSchema(db) {
  return new Promise((resolve) => {
    const runSafe = (sql) =>
      new Promise((res) => {
        db.run(sql, () => res());
      });

    db.serialize(async () => {
      // 1. Additive provenance columns on incidents table
      await runSafe(`ALTER TABLE incidents ADD COLUMN sourceType TEXT DEFAULT 'historical'`);
      await runSafe(`ALTER TABLE incidents ADD COLUMN sourceId TEXT DEFAULT 'historical_archive'`);
      await runSafe(`ALTER TABLE incidents ADD COLUMN detectedAt TEXT`);
      await runSafe(`ALTER TABLE incidents ADD COLUMN ingestionRunId TEXT`);
      await runSafe(`ALTER TABLE incidents ADD COLUMN eventFingerprint TEXT`);
      await runSafe(`ALTER TABLE incidents ADD COLUMN recordOrigin TEXT DEFAULT 'historical'`);
      await runSafe(`ALTER TABLE incidents ADD COLUMN isThreat INTEGER DEFAULT 0`);
      await runSafe(`ALTER TABLE incidents ADD COLUMN mlClassified INTEGER DEFAULT 0`);

      // 2. Backfill existing pre-migration rows WITHOUT modifying any original values
      //    Every existing row is explicitly preserved as 'historical' and flagged accurately
      await runSafe(
        `UPDATE incidents SET recordOrigin = 'historical' WHERE recordOrigin IS NULL OR recordOrigin = ''`
      );
      await runSafe(
        `UPDATE incidents SET sourceType = 'historical' WHERE sourceType IS NULL OR sourceType = ''`
      );
      await runSafe(
        `UPDATE incidents SET sourceId = 'historical_archive' WHERE sourceId IS NULL OR sourceId = ''`
      );
      await runSafe(
        `UPDATE incidents SET isThreat = CASE WHEN riskLevel IN ('High', 'Medium') THEN 1 ELSE 0 END WHERE recordOrigin = 'historical' AND isThreat = 0 AND riskLevel IN ('High', 'Medium')`
      );

      // 3. Indexes for fast scope queries and strict deduplication
      await runSafe(
        `CREATE UNIQUE INDEX IF NOT EXISTS idx_incidents_fingerprint ON incidents(eventFingerprint) WHERE eventFingerprint IS NOT NULL`
      );
      await runSafe(`CREATE INDEX IF NOT EXISTS idx_incidents_origin ON incidents(recordOrigin)`);
      await runSafe(`CREATE INDEX IF NOT EXISTS idx_incidents_isThreat ON incidents(isThreat)`);
      await runSafe(`CREATE INDEX IF NOT EXISTS idx_incidents_sourceId ON incidents(sourceId)`);
      await runSafe(`CREATE INDEX IF NOT EXISTS idx_incidents_runId ON incidents(ingestionRunId)`);

      // 4. Processing run registry (prevents duplicate reprocessing & provides full audit trail)
      await runSafe(`
        CREATE TABLE IF NOT EXISTS ingestion_runs (
          id TEXT PRIMARY KEY,
          sourceType TEXT NOT NULL,
          sourceId TEXT NOT NULL,
          sourceName TEXT,
          fileHash TEXT,
          status TEXT NOT NULL,
          rowsProcessed INTEGER DEFAULT 0,
          threatsDetected INTEGER DEFAULT 0,
          benignCount INTEGER DEFAULT 0,
          duplicatesSkipped INTEGER DEFAULT 0,
          incidentsCreated INTEGER DEFAULT 0,
          mlUsed INTEGER DEFAULT 0,
          errorMessage TEXT,
          startedAt TEXT NOT NULL,
          completedAt TEXT
        )
      `);
      await runSafe(`CREATE INDEX IF NOT EXISTS idx_runs_fileHash ON ingestion_runs(fileHash)`);
      await runSafe(`CREATE INDEX IF NOT EXISTS idx_runs_status ON ingestion_runs(status)`);

      // 5. Escalated security incidents table (created strictly when detection rules justify it)
      await runSafe(`
        CREATE TABLE IF NOT EXISTS security_incidents (
          id TEXT PRIMARY KEY,
          sourceEventId INTEGER,
          sourceType TEXT NOT NULL,
          sourceId TEXT NOT NULL,
          ingestionRunId TEXT,
          category TEXT,
          riskLevel TEXT NOT NULL,
          threatScore REAL,
          sourceIp TEXT,
          destinationIp TEXT,
          eventTimestamp TEXT,
          detectedAt TEXT NOT NULL,
          reason TEXT,
          status TEXT DEFAULT 'Open'
        )
      `);
      await runSafe(
        `CREATE UNIQUE INDEX IF NOT EXISTS idx_sec_inc_event ON security_incidents(sourceEventId) WHERE sourceEventId IS NOT NULL`
      );
      await runSafe(`CREATE INDEX IF NOT EXISTS idx_sec_inc_sourceId ON security_incidents(sourceId)`);

      resolve();
    });
  });
}

function dbGet(db, sql, params = []) {
  return new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) => (err ? reject(err) : resolve(row)));
  });
}

function dbRun(db, sql, params = []) {
  return new Promise((resolve, reject) => {
    db.run(sql, params, function (err) {
      if (err) reject(err);
      else resolve({ lastID: this.lastID, changes: this.changes });
    });
  });
}

function dbAll(db, sql, params = []) {
  return new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) => (err ? reject(err) : resolve(rows || [])));
  });
}

/**
 * Evaluates whether a detected event justifies escalating into a formal incident.
 * Strictly deterministic — never creates incidents for benign/low-risk traffic.
 */
export function evaluateIncidentRule(analysis, packet) {
  if (!analysis || !analysis.isThreat) {
    return { createIncident: false, reason: null };
  }
  const mlPred = packet?.mlPrediction || packet?.ml_prediction;
  const mlProb = typeof packet?.mlAttackProbability === "number" ? packet.mlAttackProbability : null;
  const isAnomaly = Boolean(packet?.mlAnomaly || analysis.anomaly);

  if (analysis.riskLevel === "High") {
    const probText = mlProb !== null ? ` (XGBoost p=${(mlProb * 100).toFixed(1)}%)` : "";
    return {
      createIncident: true,
      reason: `High-severity threat classified as ${analysis.category}${probText}`,
    };
  }
  if (mlPred === "ATTACK" && isAnomaly) {
    return {
      createIncident: true,
      reason: `Correlated ATTACK prediction + Isolation Forest anomaly (${analysis.category})`,
    };
  }
  if (analysis.riskLevel === "Medium" && mlProb !== null && mlProb >= 0.65) {
    return {
      createIncident: true,
      reason: `Elevated threat probability (${(mlProb * 100).toFixed(1)}%) for ${analysis.category}`,
    };
  }
  return { createIncident: false, reason: null };
}

/**
 * Inserts a batch of ML-enriched packets with strict deduplication, full provenance,
 * original event timestamp + detection timestamp separation, and justified incident creation.
 */
export async function persistClassifiedBatch(db, packets, options = {}) {
  const {
    sourceType = "dataset_upload",
    sourceId = "unknown_source",
    ingestionRunId = null,
    dedupNamespace = sourceId,
    occurrenceMap = new Map(),
    detectedAt = new Date().toISOString(),
    skipEnrichment = false,
  } = options;

  let mlUsed = false;
  if (!skipEnrichment && packets.length > 0) {
    try {
      await enrichPacketsWithML(packets);
      mlUsed = packets.some((p) => typeof p.mlAttackProbability === "number");
    } catch (err) {
      mlUsed = false;
    }
  } else {
    mlUsed = packets.some((p) => typeof p.mlAttackProbability === "number");
  }

  let rowsProcessed = 0;
  let threatsDetected = 0;
  let benignCount = 0;
  let duplicatesSkipped = 0;
  let incidentsCreated = 0;

  for (const p of packets) {
    rowsProcessed++;
    const rawHash = computeCanonicalRowHash(p);
    const occ = occurrenceMap.get(rawHash) || 0;
    occurrenceMap.set(rawHash, occ + 1);
    const fingerprint = computeEventFingerprint(dedupNamespace, rawHash, occ);

    // Check analysis from ACTUAL ML-enriched packet (never stripping ml* fields!)
    const analysis = analyzePacket(p);
    const isThreat = analysis.isThreat ? 1 : 0;
    const mlClassified = analysis.mlClassified ? 1 : 0;
    const originalTimestamp = extractEventTimestamp(p);
    const srcIp = extractSourceIp(p);
    const dstIp = extractDestinationIp(p);
    const dstPort = extractDestinationPort(p);
    const protocol = extractProtocol(p);

    // Strip any internal helper keys before storing raw_data
    const rawPayload = { ...p };
    if (rawPayload.sourceLabel === undefined && analysis.sourceLabel) {
      rawPayload.sourceLabel = analysis.sourceLabel;
    }

    const insertResult = await dbRun(
      db,
      `INSERT OR IGNORE INTO incidents (
        timestamp, sourceIp, destinationIp, userId, resource,
        category, riskLevel, action, threatScore, raw_data,
        destinationPort, protocol,
        sourceType, sourceId, detectedAt, ingestionRunId,
        eventFingerprint, recordOrigin, isThreat, mlClassified
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        originalTimestamp,
        srcIp,
        dstIp,
        p.userId || "system",
        p.resource || "N/A",
        analysis.category,
        analysis.riskLevel,
        analysis.action,
        analysis.threatScore,
        JSON.stringify(rawPayload),
        dstPort,
        protocol,
        sourceType,
        sourceId,
        detectedAt,
        ingestionRunId,
        fingerprint,
        "detected",
        isThreat,
        mlClassified,
      ]
    );

    if (insertResult.changes === 0) {
      duplicatesSkipped++;
      continue;
    }

    if (isThreat === 1) {
      threatsDetected++;
      const ruleEval = evaluateIncidentRule(analysis, p);
      if (ruleEval.createIncident) {
        const incidentId = `INC-${crypto.randomUUID().replace(/-/g, "").slice(0, 10).toUpperCase()}`;
        const incRes = await dbRun(
          db,
          `INSERT OR IGNORE INTO security_incidents (
            id, sourceEventId, sourceType, sourceId, ingestionRunId,
            category, riskLevel, threatScore, sourceIp, destinationIp,
            eventTimestamp, detectedAt, reason, status
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            incidentId,
            insertResult.lastID,
            sourceType,
            sourceId,
            ingestionRunId,
            analysis.category,
            analysis.riskLevel,
            analysis.threatScore,
            srcIp,
            dstIp,
            originalTimestamp,
            detectedAt,
            ruleEval.reason,
            "Open",
          ]
        );
        if (incRes.changes > 0) {
          incidentsCreated++;
        }
      }
    } else {
      benignCount++;
    }
  }

  return {
    rowsProcessed,
    threatsDetected,
    benignCount,
    duplicatesSkipped,
    incidentsCreated,
    mlUsed,
  };
}

/**
 * Processes an entire CSV file through the ForensiAI ML pipeline with file-hash
 * deduplication, run tracking, provenance metadata, and incident escalation rules.
 */
export async function processCsvThroughPipeline(db, options = {}) {
  const {
    filePath,
    sourceType = "dataset_upload",
    sourceId,
    sourceName,
    batchSize = 1000,
    enrichFn = null, // Optional override for isolated unit tests
  } = options;

  const startedAt = new Date().toISOString();
  const runId = `run_${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;
  const fileHash = await computeFileHash(filePath);

  // Check if this exact dataset file was already processed successfully
  const existingRun = await dbGet(
    db,
    `SELECT * FROM ingestion_runs WHERE fileHash = ? AND status = 'completed' LIMIT 1`,
    [fileHash]
  );

  if (existingRun) {
    const completedAt = new Date().toISOString();
    const skippedCount = existingRun.rowsProcessed || 0;
    await dbRun(
      db,
      `INSERT INTO ingestion_runs (
        id, sourceType, sourceId, sourceName, fileHash, status,
        rowsProcessed, threatsDetected, benignCount, duplicatesSkipped,
        incidentsCreated, mlUsed, errorMessage, startedAt, completedAt
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        runId,
        sourceType,
        sourceId,
        sourceName || sourceId,
        fileHash,
        "duplicate_skipped",
        0,
        0,
        0,
        skippedCount,
        0,
        0,
        `Identical dataset content already processed in run ${existingRun.id} (${existingRun.sourceName || existingRun.sourceId})`,
        startedAt,
        completedAt,
      ]
    );
    return {
      runId,
      fileHash,
      status: "duplicate_skipped",
      duplicateOfRunId: existingRun.id,
      rowsProcessed: 0,
      threatsDetected: 0,
      benignCount: 0,
      duplicatesSkipped: skippedCount,
      incidentsCreated: 0,
      mlUsed: false,
      startedAt,
      completedAt,
    };
  }

  // Register processing run
  await dbRun(
    db,
    `INSERT INTO ingestion_runs (
      id, sourceType, sourceId, sourceName, fileHash, status, startedAt
    ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
    [runId, sourceType, sourceId, sourceName || sourceId, fileHash, "processing", startedAt]
  );

  const occurrenceMap = new Map();
  let buffer = [];
  let totalProcessed = 0;
  let totalThreats = 0;
  let totalBenign = 0;
  let totalDuplicates = 0;
  let totalIncidents = 0;
  let anyMlUsed = false;

  const processBuffer = async (rows) => {
    if (enrichFn) {
      await enrichFn(rows);
    } else {
      try {
        await enrichPacketsWithML(rows);
      } catch (err) {
        // Leave rows un-enriched; ml.js will handle deterministically without fabricating random scores
      }
    }
    const batchStats = await persistClassifiedBatch(db, rows, {
      sourceType,
      sourceId,
      ingestionRunId: runId,
      dedupNamespace: fileHash,
      occurrenceMap,
      detectedAt: new Date().toISOString(),
      skipEnrichment: true,
    });
    totalProcessed += batchStats.rowsProcessed;
    totalThreats += batchStats.threatsDetected;
    totalBenign += batchStats.benignCount;
    totalDuplicates += batchStats.duplicatesSkipped;
    totalIncidents += batchStats.incidentsCreated;
    if (batchStats.mlUsed) anyMlUsed = true;
  };

  try {
    const stream = fs.createReadStream(filePath).pipe(csv());
    for await (const row of stream) {
      buffer.push(row);
      if (buffer.length >= batchSize) {
        await processBuffer(buffer);
        buffer = [];
      }
    }
    if (buffer.length > 0) {
      await processBuffer(buffer);
      buffer = [];
    }

    const completedAt = new Date().toISOString();
    const finalStatus =
      totalProcessed > 0 && totalDuplicates === totalProcessed ? "duplicate_skipped" : "completed";

    await dbRun(
      db,
      `UPDATE ingestion_runs SET
        status = ?, rowsProcessed = ?, threatsDetected = ?, benignCount = ?,
        duplicatesSkipped = ?, incidentsCreated = ?, mlUsed = ?, completedAt = ?
       WHERE id = ?`,
      [
        finalStatus,
        totalProcessed,
        totalThreats,
        totalBenign,
        totalDuplicates,
        totalIncidents,
        anyMlUsed ? 1 : 0,
        completedAt,
        runId,
      ]
    );

    return {
      runId,
      fileHash,
      status: finalStatus,
      rowsProcessed: totalProcessed,
      threatsDetected: totalThreats,
      benignCount: totalBenign,
      duplicatesSkipped: totalDuplicates,
      incidentsCreated: totalIncidents,
      mlUsed: anyMlUsed,
      startedAt,
      completedAt,
    };
  } catch (err) {
    const completedAt = new Date().toISOString();
    await dbRun(
      db,
      `UPDATE ingestion_runs SET status = 'failed', errorMessage = ?, completedAt = ? WHERE id = ?`,
      [err.message, completedAt, runId]
    );
    throw err;
  }
}

/**
 * Helper to translate a scope query param into a safe SQL WHERE fragment.
 * Defaults to 'detected' when enforcing strict new-detection display, or accepts 'historical' | 'all'.
 */
export function buildScopeWhereClause(scope = "all") {
  const normalized = String(scope || "all").toLowerCase();
  if (normalized === "detected" || normalized === "new") {
    return { scope: "detected", clause: "recordOrigin = 'detected'" };
  }
  if (normalized === "historical") {
    return { scope: "historical", clause: "recordOrigin = 'historical'" };
  }
  return { scope: "all", clause: "1=1" };
}

export async function getIngestionRuns(db, limit = 50) {
  return dbAll(
    db,
    `SELECT * FROM ingestion_runs ORDER BY startedAt DESC LIMIT ?`,
    [Number(limit) || 50]
  );
}

export { extractSourceLabel };

