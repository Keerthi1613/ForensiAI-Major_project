import express from "express";
import cors from "cors";
import jwt from "jsonwebtoken";
import bcrypt from "bcryptjs";
import sqlite3 from "sqlite3";
import fs from "fs";
import path from "path";
import crypto from "crypto";
import csv from "csv-parser";
import multer from "multer";
import { fileURLToPath } from "url";
import dotenv from "dotenv";
import { analyzePacket } from "./ml.js";
import { sanitizeFilename, validateDataset, parseCSVLine } from "./datasetValidator.js";
import { profileDataset } from "./datasetProfiler.js";
import { MLPreprocessingPipeline } from "./mlPreprocessingPipeline.js";
import { enrichPacketsWithML, explainSample } from "./mlBridge.js";
import { getKnowledgeForIncident, getMitreForIncident } from "./knowledge_base.js";
import { SQL_HOURLY_AGGREGATION } from "./timestampUtils.js";
import {
  initializeProvenanceSchema,
  processCsvThroughPipeline,
  persistClassifiedBatch,
  buildScopeWhereClause,
  getIngestionRuns,
} from "./ingestionService.js";

const app = express();
const PORT = 8080;
const SECRET_KEY = "cyber_stealth_secret_2024";

export function extractSourceIp(p) {
  if (!p || typeof p !== "object") return "0.0.0.0";
  const val = p.sourceIp || p["Src IP"] || p["src_ip"] || p["Source IP"] || p.Source || p.src || p.source || p["Src_IP"] || p["SRC IP"] || p["Source_IP"] || p.SrcIP || p.srcIp;
  return (val !== undefined && val !== null && String(val).trim() !== "") ? String(val).trim() : "0.0.0.0";
}

export function extractDestinationIp(p) {
  if (!p || typeof p !== "object") return "0.0.0.0";
  const val = p.destinationIp || p["Dst IP"] || p["dst_ip"] || p["Destination IP"] || p.Destination || p.dst || p.destination || p["Dst_IP"] || p["DST IP"] || p["Destination_IP"] || p.DstIP || p.dstIp;
  return (val !== undefined && val !== null && String(val).trim() !== "") ? String(val).trim() : "0.0.0.0";
}

export function extractDestinationPort(p) {
  if (!p || typeof p !== "object") return null;
  const val = p.destinationPort || p.dstPort || p["Dst Port"] || p["dst_port"] || p["Destination Port"] || p.port || p.Port || p["Dst_Port"];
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

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
dotenv.config({ path: path.join(__dirname, ".env") });
dotenv.config({ path: path.resolve(__dirname, "..", ".env") });

// --- STORAGE & DATABASE INITIALIZATION (Render-Ready) ---
const PERSISTENT_PATH = process.env.RENDER_DISK_PATH || __dirname;
const dbPath = process.env.DB_PATH || path.join(PERSISTENT_PATH, "forensiai.db");
const archiveDir = path.join(PERSISTENT_PATH, "archive");
const datasetsDir = path.join(PERSISTENT_PATH, "uploads", "datasets");

if (!fs.existsSync(archiveDir)) {
  fs.mkdirSync(archiveDir, { recursive: true });
  console.log(`📁 Archive Directory Created: ${archiveDir}`);
}

if (!fs.existsSync(datasetsDir)) {
  fs.mkdirSync(datasetsDir, { recursive: true });
  console.log(`📁 Datasets Upload Directory Created: ${datasetsDir}`);
}

// Configure Multer for archive uploads
const archiveStorage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, archiveDir);
  },
  filename: (req, file, cb) => {
    const sanitized = sanitizeFilename(file.originalname);
    cb(null, `upload_${Date.now()}_${sanitized}`);
  }
});
const upload = multer({
  storage: archiveStorage,
  limits: { fileSize: 500 * 1024 * 1024 } // Support up to 500MB forensic files
});

// Configure Multer for Module 1 Dataset Ingestion
const datasetStorage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, datasetsDir);
  },
  filename: (req, file, cb) => {
    const uniqueSuffix = `${Date.now()}_${crypto.randomBytes(6).toString("hex")}`;
    const sanitized = sanitizeFilename(file.originalname);
    cb(null, `dataset_${uniqueSuffix}_${sanitized}`);
  }
});
const datasetUpload = multer({
  storage: datasetStorage,
  limits: { fileSize: 500 * 1024 * 1024 }
});

app.use(cors({
  origin: "*",
  methods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization"]
}));
app.use(express.json({ limit: '100mb' }));
app.use(express.urlencoded({ extended: true, limit: '100mb' }));

const db = new sqlite3.Database(dbPath);

// Enable high-concurrency WAL mode and set a busy timeout
db.serialize(() => {
  db.run('PRAGMA journal_mode = WAL;');
  db.run('PRAGMA busy_timeout = 5000;');

  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE,
    password TEXT,
    role TEXT DEFAULT 'Analyst'
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS incidents (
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
    raw_data TEXT
  )`);

  // Module 1: Ingested Datasets Metadata Table
  db.run(`CREATE TABLE IF NOT EXISTS datasets (
    id TEXT PRIMARY KEY,
    filename TEXT NOT NULL,
    originalFilename TEXT NOT NULL,
    fileSize INTEGER NOT NULL,
    rowCount INTEGER NOT NULL,
    columnCount INTEGER NOT NULL,
    columnNames TEXT NOT NULL,
    validationStatus TEXT NOT NULL,
    validationDetails TEXT,
    profileDetails TEXT,
    uploadedBy TEXT DEFAULT 'Analyst',
    createdAt DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  // Migration: add profileDetails column if not already present
  db.run(`ALTER TABLE datasets ADD COLUMN profileDetails TEXT`, () => { });

  // Migration: add destinationPort and protocol to incidents table if not present
  db.run(`ALTER TABLE incidents ADD COLUMN destinationPort INTEGER`, () => { });
  db.run(`ALTER TABLE incidents ADD COLUMN protocol TEXT`, () => { });

  // Optimized Indexes for High-Performance Queries
  db.run(`CREATE INDEX IF NOT EXISTS idx_timestamp ON incidents(timestamp)`);
  db.run(`CREATE INDEX IF NOT EXISTS idx_risk ON incidents(riskLevel)`);
  db.run(`CREATE INDEX IF NOT EXISTS idx_category ON incidents(category)`);
  db.run(`CREATE INDEX IF NOT EXISTS idx_dataset_created ON datasets(createdAt)`);
});

// Set longer busy timeout to handle background ingestion locks more gracefully
db.run('PRAGMA busy_timeout = 30000;');

// Additive, zero-data-loss schema migrations for provenance, deduplication, run tracking & incidents
initializeProvenanceSchema(db)
  .then(() => console.log("✅ Provenance & deduplication schema verified (historical records preserved)."))
  .catch((err) => console.error("❌ Provenance schema init error:", err));

// --- AUTH MIDDLEWARE ---
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];
  if (!token) return res.sendStatus(401);

  jwt.verify(token, SECRET_KEY, (err, user) => {
    if (err) {
      console.error("❌ JWT Verification Error:", err.message);
      return res.sendStatus(403);
    }
    req.user = user;
    next();
  });
};

// --- AUTH ENDPOINTS ---
app.post("/api/register", async (req, res) => {
  const { username, password } = req.body;
  const hashedPassword = await bcrypt.hash(password, 10);
  db.run("INSERT INTO users (username, password) VALUES (?, ?)", [username, hashedPassword], (err) => {
    if (err) return res.status(400).json({ error: "Username already exists" });
    res.status(201).json({ message: "Analyst registered" });
  });
});

app.post("/api/login", (req, res) => {
  const { username, password } = req.body;
  console.log(`🔐 Login Attempt: ${username}`);
  db.get("SELECT * FROM users WHERE username = ?", [username], async (err, user) => {
    if (err) {
      console.error("❌ Login DB Error:", err);
      return res.status(500).json({ error: "Auth System Error" });
    }
    if (!user) return res.status(400).json({ error: "Analyst not found" });
    const valid = await bcrypt.compare(password, user.password);
    if (!valid) return res.status(400).json({ error: "Invalid credentials" });
    const token = jwt.sign({ id: user.id, username: user.username, role: user.role }, SECRET_KEY, { expiresIn: "24h" });
    console.log(`✅ Login Success: ${username}`);
    res.json({ token, user: { username: user.username, role: user.role } });
  });
});

// --- CORE SOC ENDPOINTS ---

app.post("/api/ingest", async (req, res) => {
  const { data, sourceId, sourceName } = req.body;
  if (!Array.isArray(data)) return res.status(400).json({ error: "Invalid signal format" });
  if (data.length === 0) {
    return res.json({
      message: "No records provided for ingestion",
      rowsProcessed: 0,
      threatsDetected: 0,
      benignCount: 0,
      duplicatesSkipped: 0,
      incidentsCreated: 0,
      count: 0,
    });
  }

  const resolvedSourceId = String(
    sourceId || req.headers["x-traffic-source-id"] || "authorized_api_ingest"
  ).trim();
  const runId = `run_${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;
  const startedAt = new Date().toISOString();

  try {
    await new Promise((resolve, reject) => {
      db.run(
        `INSERT INTO ingestion_runs (id, sourceType, sourceId, sourceName, status, startedAt) VALUES (?, ?, ?, ?, ?, ?)`,
        [runId, "live_traffic", resolvedSourceId, sourceName || resolvedSourceId, "processing", startedAt],
        (err) => (err ? reject(err) : resolve())
      );
    });

    const stats = await persistClassifiedBatch(db, data, {
      sourceType: "live_traffic",
      sourceId: resolvedSourceId,
      ingestionRunId: runId,
      dedupNamespace: resolvedSourceId,
      detectedAt: new Date().toISOString(),
    });

    const finalStatus =
      stats.rowsProcessed > 0 && stats.duplicatesSkipped === stats.rowsProcessed
        ? "duplicate_skipped"
        : "completed";

    await new Promise((resolve) => {
      db.run(
        `UPDATE ingestion_runs SET status = ?, rowsProcessed = ?, threatsDetected = ?, benignCount = ?, duplicatesSkipped = ?, incidentsCreated = ?, mlUsed = ?, completedAt = ? WHERE id = ?`,
        [
          finalStatus,
          stats.rowsProcessed,
          stats.threatsDetected,
          stats.benignCount,
          stats.duplicatesSkipped,
          stats.incidentsCreated,
          stats.mlUsed ? 1 : 0,
          new Date().toISOString(),
          runId,
        ],
        () => resolve()
      );
    });

    res.json({
      message:
        finalStatus === "duplicate_skipped"
          ? "Duplicate traffic batch skipped; no duplicate events created."
          : "Authorized traffic batch processed.",
      runId,
      sourceId: resolvedSourceId,
      status: finalStatus,
      count: stats.threatsDetected + stats.benignCount,
      ...stats,
    });
  } catch (err) {
    console.error("❌ Ingest Error:", err);
    await new Promise((resolve) => {
      db.run(
        `UPDATE ingestion_runs SET status = 'failed', errorMessage = ?, completedAt = ? WHERE id = ?`,
        [err.message, new Date().toISOString(), runId],
        () => resolve()
      );
    });
    res.status(500).json({ error: "Signal ingestion failed" });
  }
});

app.post("/api/upload", (req, res) => {
  upload.single("file")(req, res, (err) => {
    if (err instanceof multer.MulterError) {
      console.error("❌ Multer Error:", err);
      return res.status(400).json({ error: `Upload Protocol Error: ${err.message}` });
    } else if (err) {
      console.error("❌ Unknown Upload Error:", err);
      return res.status(500).json({ error: "Forensic Uplink Interrupted" });
    }

    if (!req.file) return res.status(400).json({ error: "No telemetry packet provided" });

    const filePath = req.file.path;
    const sourceId = `upl_${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;
    console.log(`📡 Forensic Uplink Received: ${req.file.originalname}`);

    res.json({
      message: "Forensic uplink initiated. Processing in SOC background.",
      filename: req.file.filename,
      sourceId,
      status: "processing"
    });

    setImmediate(async () => {
      try {
        const result = await processCsvThroughPipeline(db, {
          filePath,
          sourceType: "dataset_upload",
          sourceId,
          sourceName: req.file.originalname,
          batchSize: 1000,
        });
        console.log(
          `✅ Uplink Run ${result.runId} [${result.status}]: processed=${result.rowsProcessed}, threats=${result.threatsDetected}, benign=${result.benignCount}, dupes=${result.duplicatesSkipped}, incidents=${result.incidentsCreated}`
        );
      } catch (err) {
        console.error("❌ Uplink Pipeline Error:", err);
      }
    });
  });
});

// --- MODULE 1: DATASET INGESTION & VALIDATION ENDPOINTS ---

// Upload and Validate CSV Dataset
app.post("/api/datasets/upload", (req, res) => {
  datasetUpload.single("file")(req, res, async (err) => {
    if (err instanceof multer.MulterError) {
      console.error("❌ Multer Error:", err);
      return res.status(400).json({
        success: false,
        error: `File Upload Error: ${err.message}`,
        validation: {
          status: "ERROR",
          isValid: false,
          errors: [`File Upload Error: ${err.message}`],
          warnings: [],
          checks: { fileExtension: false, fileSize: false, encoding: false, csvStructure: false, columnCount: false, duplicateColumns: false, rowCount: false }
        }
      });
    } else if (err) {
      console.error("❌ Upload Error:", err);
      return res.status(500).json({
        success: false,
        error: "Dataset upload stream interrupted",
        validation: {
          status: "ERROR",
          isValid: false,
          errors: ["Dataset upload stream interrupted"],
          warnings: [],
          checks: {}
        }
      });
    }

    if (!req.file) {
      return res.status(400).json({
        success: false,
        error: "No dataset file provided",
        validation: {
          status: "INVALID",
          isValid: false,
          errors: ["No dataset file provided in request."],
          warnings: [],
          checks: {}
        }
      });
    }

    const filePath = req.file.path;
    const storedFilename = req.file.filename;
    const originalFilename = sanitizeFilename(req.file.originalname);

    console.log(`📥 Dataset Uplink Received: ${originalFilename} (${storedFilename})`);

    let uploadedBy = "Analyst";
    const authHeader = req.headers["authorization"];
    const token = authHeader && authHeader.split(" ")[1];
    if (token) {
      try {
        const decoded = jwt.verify(token, SECRET_KEY);
        if (decoded?.username) uploadedBy = decoded.username;
      } catch (e) { }
    }

    try {
      const validationReport = await validateDataset(filePath, {
        originalFilename,
        maxFileSize: 500 * 1024 * 1024,
        minRows: 1,
        minColumns: 2
      });

      const datasetId = `ds_${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;

      if (!validationReport.isValid) {
        if (fs.existsSync(filePath)) {
          try { fs.unlinkSync(filePath); } catch (e) { }
        }

        return res.status(400).json({
          success: false,
          error: "Dataset validation failed",
          dataset: {
            id: null,
            filename: originalFilename,
            originalFilename,
            fileSize: validationReport.metadata.fileSize,
            fileSizeFormatted: validationReport.metadata.fileSizeFormatted,
            rowCount: validationReport.metadata.rowCount,
            columnCount: validationReport.metadata.columnCount,
            columnNames: validationReport.metadata.columnNames,
            validationStatus: validationReport.status,
            uploadedBy
          },
          validation: validationReport
        });
      }

      const validationDetails = JSON.stringify({
        errors: validationReport.errors,
        warnings: validationReport.warnings,
        checks: validationReport.checks,
        sampleRows: validationReport.metadata.sampleRows
      });

      const columnNamesJson = JSON.stringify(validationReport.metadata.columnNames);

      await new Promise((resolve, reject) => {
        db.run(
          `INSERT INTO datasets (id, filename, originalFilename, fileSize, rowCount, columnCount, columnNames, validationStatus, validationDetails, uploadedBy) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            datasetId,
            storedFilename,
            originalFilename,
            validationReport.metadata.fileSize,
            validationReport.metadata.rowCount,
            validationReport.metadata.columnCount,
            columnNamesJson,
            validationReport.status,
            validationDetails,
            uploadedBy
          ],
          (insertErr) => {
            if (insertErr) reject(insertErr);
            else resolve();
          }
        );
      });

      console.log(`✅ Dataset Ingested & Validated: ${datasetId} [${validationReport.status}] (${validationReport.metadata.rowCount} rows, ${validationReport.metadata.columnCount} cols)`);

      // Run validated dataset through the unified ML detection, deduplication & provenance pipeline
      setImmediate(async () => {
        try {
          const result = await processCsvThroughPipeline(db, {
            filePath,
            sourceType: "dataset_upload",
            sourceId: datasetId,
            sourceName: originalFilename,
            batchSize: 1000,
          });
          console.log(
            `✅ Dataset Pipeline Run ${result.runId} [${result.status}]: processed=${result.rowsProcessed}, threats=${result.threatsDetected}, benign=${result.benignCount}, dupes=${result.duplicatesSkipped}, incidents=${result.incidentsCreated}`
          );
        } catch (err) {
          console.error("❌ Dataset Pipeline Stream Error:", err);
        }
      });

      return res.status(200).json({
        success: true,
        message: "Dataset uploaded and validated successfully",
        dataset: {
          id: datasetId,
          filename: originalFilename,
          originalFilename,
          fileSize: validationReport.metadata.fileSize,
          fileSizeFormatted: validationReport.metadata.fileSizeFormatted,
          rowCount: validationReport.metadata.rowCount,
          columnCount: validationReport.metadata.columnCount,
          columnNames: validationReport.metadata.columnNames,
          validationStatus: validationReport.status,
          uploadedBy,
          createdAt: new Date().toISOString()
        },
        validation: validationReport
      });
    } catch (valErr) {
      console.error("❌ Dataset Validation Error:", valErr);
      return res.status(500).json({
        success: false,
        error: `Dataset processing error: ${valErr.message}`,
        validation: {
          status: "ERROR",
          isValid: false,
          errors: [valErr.message],
          warnings: [],
          checks: {}
        }
      });
    }
  });
});

// Active Profiling Jobs tracking for live frontend progress reporting
const activeProfilingJobs = new Map();

// Progress Endpoint for live profiling status
app.get("/api/datasets/:id/profile/progress", (req, res) => {
  const { id } = req.params;
  const job = activeProfilingJobs.get(id);
  if (job) {
    res.json(job);
  } else {
    res.json({
      status: "idle",
      rowsProcessed: 0,
      progress: 0,
      message: "No active profiling job running"
    });
  }
});

// List all ingested datasets
app.get("/api/datasets", (req, res) => {
  db.all("SELECT * FROM datasets ORDER BY createdAt DESC", [], (err, rows) => {
    if (err) {
      console.error("❌ Datasets Fetch DB Error:", err);
      return res.status(500).json({ error: "Failed to retrieve datasets" });
    }
    const datasets = (rows || []).map(r => {
      let parsedCols = [];
      let parsedDetails = {};
      let parsedProfile = null;
      try { parsedCols = JSON.parse(r.columnNames || "[]"); } catch (e) { }
      try { parsedDetails = JSON.parse(r.validationDetails || "{}"); } catch (e) { }
      try { parsedProfile = JSON.parse(r.profileDetails || "null"); } catch (e) { }

      return {
        id: r.id,
        filename: r.originalFilename || r.filename,
        originalFilename: r.originalFilename,
        fileSize: r.fileSize,
        rowCount: r.rowCount,
        columnCount: r.columnCount,
        columnNames: parsedCols,
        validationStatus: r.validationStatus,
        validationDetails: parsedDetails,
        profile: parsedProfile,
        uploadedBy: r.uploadedBy,
        createdAt: r.createdAt
      };
    });
    res.json(datasets);
  });
});

// Get dataset by ID
app.get("/api/datasets/:id", (req, res) => {
  db.get("SELECT * FROM datasets WHERE id = ?", [req.params.id], (err, row) => {
    if (err) {
      console.error("❌ Dataset Fetch DB Error:", err);
      return res.status(500).json({ error: "Database error" });
    }
    if (!row) {
      return res.status(404).json({ error: "Dataset not found" });
    }

    let parsedCols = [];
    let parsedDetails = {};
    let parsedProfile = null;
    try { parsedCols = JSON.parse(row.columnNames || "[]"); } catch (e) { }
    try { parsedDetails = JSON.parse(row.validationDetails || "{}"); } catch (e) { }
    try { parsedProfile = JSON.parse(row.profileDetails || "null"); } catch (e) { }

    res.json({
      id: row.id,
      filename: row.originalFilename || row.filename,
      originalFilename: row.originalFilename,
      fileSize: row.fileSize,
      rowCount: row.rowCount,
      columnCount: row.columnCount,
      columnNames: parsedCols,
      validationStatus: row.validationStatus,
      validationDetails: parsedDetails,
      profile: parsedProfile,
      uploadedBy: row.uploadedBy,
      createdAt: row.createdAt
    });
  });
});

// Module 2: Profile Dataset
app.get("/api/datasets/:id/profile", async (req, res) => {
  const { id } = req.params;
  const targetColumn = req.query.targetColumn;

  db.get("SELECT * FROM datasets WHERE id = ?", [id], async (err, row) => {
    if (err) {
      console.error("❌ Dataset Profiling DB Error:", err);
      return res.status(500).json({ error: "Database error" });
    }
    if (!row) {
      return res.status(404).json({ error: "Dataset not found" });
    }

    const filePath = path.join(datasetsDir, row.filename);
    if (!fs.existsSync(filePath)) {
      return res.status(404).json({ error: "Dataset source file not found on disk" });
    }

    let cachedProfile = null;
    try { cachedProfile = JSON.parse(row.profileDetails || "null"); } catch (e) { }
    if (cachedProfile && (!targetColumn || cachedProfile.target?.targetColumn === targetColumn)) {
      return res.json({
        datasetId: id,
        filename: row.originalFilename || row.filename,
        originalFilename: row.originalFilename,
        fileSize: row.fileSize,
        validationStatus: row.validationStatus,
        profile: cachedProfile
      });
    }

    try {
      console.log(`📊 Streaming Dataset Profiler: ${row.originalFilename} (${id})...`);
      activeProfilingJobs.set(id, {
        rowsProcessed: 0,
        progress: 0,
        status: "processing",
        message: `Profiling ${row.originalFilename}...`,
        startTime: Date.now()
      });

      const profile = await profileDataset(filePath, {
        targetColumn,
        onProgress: (p) => {
          activeProfilingJobs.set(id, {
            rowsProcessed: p.rowsProcessed,
            progress: p.progress,
            status: p.status,
            message: `Processed ${p.rowsProcessed.toLocaleString()} rows (${p.progress}%)...`,
            startTime: activeProfilingJobs.get(id)?.startTime || Date.now()
          });
        }
      });

      activeProfilingJobs.set(id, {
        rowsProcessed: profile.summary.totalRows,
        progress: 100,
        status: "completed",
        message: "Profiling completed successfully."
      });

      db.run("UPDATE datasets SET profileDetails = ? WHERE id = ?", [JSON.stringify(profile), id], () => { });

      res.json({
        datasetId: id,
        filename: row.originalFilename || row.filename,
        originalFilename: row.originalFilename,
        fileSize: row.fileSize,
        validationStatus: row.validationStatus,
        profile
      });
    } catch (profileErr) {
      activeProfilingJobs.set(id, {
        rowsProcessed: 0,
        progress: 0,
        status: "error",
        message: profileErr.message
      });
      console.error("❌ Profiling Engine Error:", profileErr);
      res.status(500).json({ error: `Profiling failed: ${profileErr.message}` });
    }
  });
});

app.post("/api/datasets/:id/profile", async (req, res) => {
  const { id } = req.params;
  const { targetColumn } = req.body;

  db.get("SELECT * FROM datasets WHERE id = ?", [id], async (err, row) => {
    if (err) return res.status(500).json({ error: "Database error" });
    if (!row) return res.status(404).json({ error: "Dataset not found" });

    const filePath = path.join(datasetsDir, row.filename);
    if (!fs.existsSync(filePath)) {
      return res.status(404).json({ error: "Dataset source file not found on disk" });
    }

    try {
      console.log(`📊 Streaming Dataset Profiler (Target Update): ${row.originalFilename} (${id})...`);
      activeProfilingJobs.set(id, {
        rowsProcessed: 0,
        progress: 0,
        status: "processing",
        message: `Profiling ${row.originalFilename}...`,
        startTime: Date.now()
      });

      const profile = await profileDataset(filePath, {
        targetColumn,
        onProgress: (p) => {
          activeProfilingJobs.set(id, {
            rowsProcessed: p.rowsProcessed,
            progress: p.progress,
            status: p.status,
            message: `Processed ${p.rowsProcessed.toLocaleString()} rows (${p.progress}%)...`,
            startTime: activeProfilingJobs.get(id)?.startTime || Date.now()
          });
        }
      });

      activeProfilingJobs.set(id, {
        rowsProcessed: profile.summary.totalRows,
        progress: 100,
        status: "completed",
        message: "Profiling completed successfully."
      });

      db.run("UPDATE datasets SET profileDetails = ? WHERE id = ?", [JSON.stringify(profile), id], () => { });

      res.json({
        datasetId: id,
        filename: row.originalFilename || row.filename,
        originalFilename: row.originalFilename,
        fileSize: row.fileSize,
        validationStatus: row.validationStatus,
        profile
      });
    } catch (profileErr) {
      activeProfilingJobs.set(id, {
        rowsProcessed: 0,
        progress: 0,
        status: "error",
        message: profileErr.message
      });
      console.error("❌ Profiling Engine Error:", profileErr);
      res.status(500).json({ error: `Profiling failed: ${profileErr.message}` });
    }
  });
});

// Helper to read all CSV rows from file
async function loadCsvRows(filePath) {
  const readline = (await import("readline")).default;
  const fileStream = fs.createReadStream(filePath, { encoding: "utf8" });
  const rl = readline.createInterface({ input: fileStream, crlfDelay: Infinity });

  let headers = [];
  let isFirstLine = true;
  const rows = [];

  for await (let rawLine of rl) {
    if (isFirstLine && rawLine.charCodeAt(0) === 0xfeff) rawLine = rawLine.slice(1);
    const trimmed = rawLine.trim();
    if (!trimmed) continue;

    const parsed = parseCSVLine(rawLine);
    if (parsed.unclosedQuote) continue;

    if (isFirstLine) {
      isFirstLine = false;
      headers = parsed.fields.map(h => h.trim());
      continue;
    }

    const rowObj = {};
    headers.forEach((h, idx) => {
      rowObj[h] = parsed.fields[idx] ?? "";
    });
    rows.push(rowObj);
  }

  return { headers, rows };
}

// Module 3: Preprocess Dataset (Train/Test Split, Fit, Transform, Leakage-Proof)
app.post("/api/datasets/:id/preprocess", async (req, res) => {
  const { id } = req.params;
  const {
    targetColumn,
    testSize = 0.2,
    numericalScaling = "standard",
    categoricalEncoding = "onehot",
    deriveTimestamps = true,
    handleIdentifiers = "exclude",
    randomSeed = 42
  } = req.body || {};

  db.get("SELECT * FROM datasets WHERE id = ?", [id], async (err, row) => {
    if (err) return res.status(500).json({ error: "Database error" });
    if (!row) return res.status(404).json({ error: "Dataset not found" });

    const filePath = path.join(datasetsDir, row.filename);
    if (!fs.existsSync(filePath)) {
      return res.status(404).json({ error: "Dataset source file not found on disk" });
    }

    try {
      console.log(`⚙️ Executing ML Preprocessing Pipeline for ${row.originalFilename} (${id})...`);
      const { headers, rows } = await loadCsvRows(filePath);

      if (rows.length === 0) {
        return res.status(400).json({ error: "Dataset contains no data rows to preprocess" });
      }

      const { trainRows, testRows } = MLPreprocessingPipeline.trainTestSplit(rows, {
        testSize: Number(testSize),
        shuffle: true,
        randomSeed: Number(randomSeed),
        targetColumn
      });

      const pipeline = new MLPreprocessingPipeline({
        targetColumn: targetColumn || null,
        numericalScaling,
        categoricalEncoding,
        deriveTimestamps,
        handleIdentifiers,
        randomSeed: Number(randomSeed)
      });

      pipeline.fit(trainRows);

      const trainTransformed = pipeline.transform(trainRows);
      const testTransformed = pipeline.transform(testRows);

      res.json({
        datasetId: id,
        filename: row.originalFilename || row.filename,
        leakagePreventionAudit: {
          isLeakageProof: true,
          status: "VERIFIED",
          trainRowCount: trainRows.length,
          testRowCount: testRows.length,
          splitRatio: `${((1 - testSize) * 100).toFixed(0)}% / ${(testSize * 100).toFixed(0)}%`,
          message: "Preprocessing transformers fitted strictly on training partition with zero test sample leakage."
        },
        pipelineConfig: pipeline.options,
        schema: {
          featureNames: pipeline.outputFeatureSchema,
          featureCount: pipeline.outputFeatureSchema.length,
          featureMetadata: pipeline.featureMetadata,
          numericalFeatures: pipeline.numericalFeatures,
          categoricalFeatures: pipeline.categoricalFeatures,
          timestampFeatures: pipeline.timestampFeatures,
          identifierFeatures: pipeline.identifierFeatures,
          excludedFeatures: pipeline.excludedFeatures,
          targetColumn: pipeline.targetColumn,
          targetClasses: pipeline.targetParams.classes || []
        },
        matrices: {
          trainShape: [trainTransformed.rowCount, trainTransformed.featureCount],
          testShape: [testTransformed.rowCount, testTransformed.featureCount],
          sampleTransformedTrain: trainTransformed.X.slice(0, 5),
          sampleTransformedTest: testTransformed.X.slice(0, 5),
          sampleTrainTarget: trainTransformed.y.slice(0, 5),
          sampleTestTarget: testTransformed.y.slice(0, 5)
        }
      });
    } catch (prepErr) {
      console.error("❌ Preprocessing Engine Error:", prepErr);
      res.status(500).json({ error: `Preprocessing failed: ${prepErr.message}` });
    }
  });
});

app.get("/api/datasets/:id/preprocess/schema", async (req, res) => {
  const { id } = req.params;
  const targetColumn = req.query.targetColumn;

  db.get("SELECT * FROM datasets WHERE id = ?", [id], async (err, row) => {
    if (err) return res.status(500).json({ error: "Database error" });
    if (!row) return res.status(404).json({ error: "Dataset not found" });

    const filePath = path.join(datasetsDir, row.filename);
    if (!fs.existsSync(filePath)) {
      return res.status(404).json({ error: "Dataset file not found" });
    }

    try {
      const { rows } = await loadCsvRows(filePath);
      const pipeline = new MLPreprocessingPipeline({ targetColumn });
      pipeline.fit(rows.slice(0, 100));

      res.json({
        datasetId: id,
        featureNames: pipeline.outputFeatureSchema,
        featureMetadata: pipeline.featureMetadata,
        excludedFeatures: pipeline.excludedFeatures
      });
    } catch (e) {
      res.status(500).json({ error: e.message });
    }
  });
});

// Delete dataset by ID
app.delete("/api/datasets/:id", (req, res) => {
  db.get("SELECT * FROM datasets WHERE id = ?", [req.params.id], (err, row) => {
    if (err) return res.status(500).json({ error: "Database error" });
    if (!row) return res.status(404).json({ error: "Dataset not found" });

    const filePath = path.join(datasetsDir, row.filename);
    if (fs.existsSync(filePath)) {
      try { fs.unlinkSync(filePath); } catch (e) { console.error("Could not delete dataset file:", e); }
    }

    db.run("DELETE FROM datasets WHERE id = ?", [req.params.id], (delErr) => {
      if (delErr) return res.status(500).json({ error: "Failed to delete dataset record" });
      res.json({ message: "Dataset deleted successfully", id: req.params.id });
    });
  });
});

app.get("/api/archive", (req, res) => {
  const targetDir = fs.existsSync(archiveDir)
    ? archiveDir
    : path.join(process.cwd(), "archive");
  if (!fs.existsSync(targetDir)) {
    return res.json([]);
  }

  const files = fs.readdirSync(targetDir)
    .filter((file) => file.endsWith(".csv"))
    .map((file) => {
      const stats = fs.statSync(path.join(targetDir, file));
      return {
        name: file,
        size: (stats.size / (1024 * 1024)).toFixed(2) + " MB",
        modified: stats.mtime,
      };
    });

  res.json(files);
});

app.post("/api/archive/ingest", async (req, res) => {
  const { filename } = req.body;
  if (!filename || typeof filename !== "string") {
    return res.status(400).json({ error: "Archive filename is required" });
  }
  const safeName = path.basename(filename);
  const primaryPath = path.join(archiveDir, safeName);
  const fallbackPath = path.join(process.cwd(), "archive", safeName);
  const filePath = fs.existsSync(primaryPath) ? primaryPath : fallbackPath;

  if (!fs.existsSync(filePath)) {
    return res.status(404).json({ error: "Archive file not found" });
  }

  try {
    const result = await processCsvThroughPipeline(db, {
      filePath,
      sourceType: "archive_ingest",
      sourceId: `archive:${safeName}`,
      sourceName: safeName,
      batchSize: 1000,
    });

    const isDuplicate = result.status === "duplicate_skipped";
    res.json({
      message: isDuplicate
        ? `Archive ${safeName} was already processed; ${result.duplicatesSkipped} duplicate records skipped.`
        : `Archive ${safeName} processed successfully (${result.threatsDetected} threats, ${result.benignCount} benign, ${result.incidentsCreated} incidents created).`,
      count: result.threatsDetected + result.benignCount,
      ...result,
    });
  } catch (err) {
    console.error("❌ Archive Pipeline Error:", err);
    if (!res.headersSent) res.status(500).json({ error: "Forensic stream failure" });
  }
});

// Processing / Detection Run Audit Trail
app.get("/api/ingestion-runs", async (req, res) => {
  try {
    const limit = parseInt(req.query.limit, 10) || 50;
    const runs = await getIngestionRuns(db, limit);
    res.json(runs);
  } catch (err) {
    console.error("❌ Ingestion Runs Error:", err);
    res.status(500).json({ error: "Failed to load processing runs" });
  }
});

app.get("/api/ingestion-runs/:id", (req, res) => {
  db.get("SELECT * FROM ingestion_runs WHERE id = ?", [req.params.id], (err, row) => {
    if (err) return res.status(500).json({ error: "Failed to load processing run" });
    if (!row) return res.status(404).json({ error: "Processing run not found" });
    res.json(row);
  });
});

// Escalated Security Incidents (created strictly when detection rules justify it)
app.get("/api/security-incidents", (req, res) => {
  const limit = parseInt(req.query.limit, 10) || 200;
  const sourceId = req.query.sourceId;
  const whereParts = [];
  const params = [];
  if (sourceId) {
    whereParts.push("sourceId = ?");
    params.push(sourceId);
  }
  const whereSql = whereParts.length > 0 ? `WHERE ${whereParts.join(" AND ")}` : "";
  params.push(limit);
  db.all(
    `SELECT * FROM security_incidents ${whereSql} ORDER BY detectedAt DESC LIMIT ?`,
    params,
    (err, rows) => {
      if (err) return res.status(500).json({ error: "Failed to load security incidents" });
      res.json(rows || []);
    }
  );
});

app.get("/api/dashboard", async (req, res) => {
  console.log("📊 Dashboard Request Received...");
  try {
    const { scope, clause } = buildScopeWhereClause(req.query.scope || "all");

    const totalLogs = await new Promise((resolve) =>
      db.get(`SELECT COUNT(*) as count FROM incidents WHERE ${clause}`, (err, row) => resolve(row?.count || 0))
    );
    const suspiciousEvents = await new Promise((resolve) =>
      db.get(`SELECT COUNT(*) as count FROM incidents WHERE ${clause} AND (isThreat = 1 OR riskLevel != 'Low')`, (err, row) => resolve(row?.count || 0))
    );
    const activeIncidents = await new Promise((resolve) =>
      db.get(`SELECT COUNT(*) as count FROM incidents WHERE ${clause} AND riskLevel = 'High'`, (err, row) => resolve(row?.count || 0))
    );
    const lowCount = await new Promise((resolve) =>
      db.get(`SELECT COUNT(*) as count FROM incidents WHERE ${clause} AND riskLevel = 'Low'`, (err, row) => resolve(row?.count || 0))
    );
    const mediumCount = await new Promise((resolve) =>
      db.get(`SELECT COUNT(*) as count FROM incidents WHERE ${clause} AND riskLevel = 'Medium'`, (err, row) => resolve(row?.count || 0))
    );
    const highCount = activeIncidents;

    const newFlowCount = await new Promise((resolve) =>
      db.get("SELECT COUNT(*) as count FROM incidents WHERE recordOrigin = 'detected'", (err, row) => resolve(row?.count || 0))
    );
    const newDetectionsCount = await new Promise((resolve) =>
      db.get("SELECT COUNT(*) as count FROM incidents WHERE recordOrigin = 'detected' AND (isThreat = 1 OR riskLevel != 'Low')", (err, row) => resolve(row?.count || 0))
    );
    const historicalRecordsCount = await new Promise((resolve) =>
      db.get("SELECT COUNT(*) as count FROM incidents WHERE recordOrigin = 'historical'", (err, row) => resolve(row?.count || 0))
    );
    const historicalThreatsCount = await new Promise((resolve) =>
      db.get("SELECT COUNT(*) as count FROM incidents WHERE recordOrigin = 'historical' AND (isThreat = 1 OR riskLevel != 'Low')", (err, row) => resolve(row?.count || 0))
    );
    const escalatedIncidentsCount = await new Promise((resolve) =>
      db.get("SELECT COUNT(*) as count FROM security_incidents", (err, row) => resolve(row?.count || 0))
    );
    const totalRuns = await new Promise((resolve) =>
      db.get("SELECT COUNT(*) as count FROM ingestion_runs", (err, row) => resolve(row?.count || 0))
    );
    const latestRun = await new Promise((resolve) =>
      db.get("SELECT * FROM ingestion_runs ORDER BY startedAt DESC LIMIT 1", (err, row) => resolve(row || null))
    );

    const lowPercentage = totalLogs > 0 ? Number(((lowCount / totalLogs) * 100).toFixed(1)) : 0;
    const mediumPercentage = totalLogs > 0 ? Number(((mediumCount / totalLogs) * 100).toFixed(1)) : 0;
    const highPercentage = totalLogs > 0 ? Number(((highCount / totalLogs) * 100).toFixed(1)) : 0;

    const categoryData = await new Promise((resolve) => {
      db.all(`SELECT category as name, COUNT(*) as value FROM incidents WHERE ${clause} GROUP BY category ORDER BY value DESC LIMIT 10`, (err, rows) => resolve(rows || []));
    });

    const timeData = await new Promise((resolve) => {
      db.all(
        `SELECT ${SQL_HOURLY_AGGREGATION} as name, COUNT(*) as value FROM incidents WHERE ${clause} GROUP BY name HAVING name IS NOT NULL ORDER BY name ASC LIMIT 24`,
        (err, rows) => resolve(rows || [])
      );
    });

    const recentAlerts = await new Promise((resolve) => {
      db.all(
        `SELECT * FROM incidents WHERE ${clause} AND (isThreat = 1 OR riskLevel != 'Low') ORDER BY id DESC LIMIT 5`,
        (err, rows) => resolve(err ? [] : (rows || []))
      );
    });

    let computedRiskLevel = totalLogs === 0 ? "None" : "Low";
    if (highCount > 0 || (totalLogs > 0 && suspiciousEvents > totalLogs * 0.2)) {
      computedRiskLevel = "High";
    } else if (mediumCount > 0 || suspiciousEvents > 0) {
      computedRiskLevel = "Medium";
    }

    console.log(`✅ Dashboard Data Synthesized (scope=${scope}, total=${totalLogs}, newDetections=${newDetectionsCount}).`);
    res.json({
      scope,
      totalLogs,
      suspiciousEvents,
      activeIncidents,
      lowCount,
      mediumCount,
      highCount,
      lowPercentage,
      mediumPercentage,
      highPercentage,
      riskLevel: computedRiskLevel,
      newFlowCount,
      newDetectionsCount,
      historicalRecordsCount,
      historicalThreatsCount,
      escalatedIncidentsCount,
      totalRuns,
      latestRun,
      lineChartData: timeData,
      barChartData: categoryData.map((c) => ({
        name: c.name && c.name.length > 15 ? c.name.substring(0, 12) + "..." : (c.name || "Unclassified"),
        value: c.value,
      })),
      recentAlerts,
    });
  } catch (err) {
    console.error("❌ Dashboard Optimization Error:", err);
    res.status(500).json({ error: "Intelligence Engine Timeout" });
  }
});

app.get("/api/incidents", (req, res) => {
  const limitVal = req.query.limit ? parseInt(req.query.limit, 10) : 200;
  const limitClause = limitVal > 0 ? `LIMIT ${limitVal}` : "";
  const { clause } = buildScopeWhereClause(req.query.scope || "all");
  const includeBenign = String(req.query.includeBenign || "").toLowerCase() === "true";
  const threatClause = includeBenign ? "1=1" : "(isThreat = 1 OR riskLevel != 'Low')";
  const sourceId = req.query.sourceId;
  const params = [];
  let sourceClause = "1=1";
  if (sourceId) {
    sourceClause = "sourceId = ?";
    params.push(sourceId);
  }

  db.all(
    `SELECT * FROM incidents WHERE ${clause} AND ${threatClause} AND ${sourceClause} ORDER BY CASE WHEN riskLevel = 'High' THEN 1 WHEN riskLevel = 'Medium' THEN 2 ELSE 3 END, id DESC ${limitClause}`,
    params,
    (err, rows) => {
      if (err) return res.sendStatus(500);
      res.json(rows || []);
    }
  );
});

app.get("/api/incidents/:id/explain", async (req, res) => {
  const { id } = req.params;
  db.get("SELECT * FROM incidents WHERE id = ?", [id], async (err, row) => {
    if (err) return res.status(500).json({ error: "Database query error" });
    if (!row) return res.status(404).json({ error: "Incident not found" });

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

    try {
      const explanation = await explainSample(sample);
      const mitre = getMitreForIncident(
        row.category || sample.category || sample.scenario || sample.Label || "",
        sample.scenario || sample.attackType || row.action || "",
        row.riskLevel || ""
      );
      res.json({
        incidentId: row.id,
        sourceIp: row.sourceIp,
        destinationIp: row.destinationIp,
        destinationPort: row.destinationPort || extractDestinationPort(sample),
        protocol: row.protocol || extractProtocol(sample),
        groundTruthLabel: sample.ground_truth_label || sample.Label || null,
        groundTruthScenario: sample.scenario || null,
        groundTruthMitre: sample.ground_truth_mitre_id || null,
        mitre,
        ...explanation
      });
    } catch (expErr) {
      console.warn("⚠️ SHAP Explanation unavailable, returning telemetry fallback:", expErr.message);
      const mitre = getMitreForIncident(
        row.category || sample.category || sample.scenario || sample.Label || "",
        sample.scenario || sample.attackType || row.action || "",
        row.riskLevel || ""
      );
      res.json({
        incidentId: row.id,
        sourceIp: row.sourceIp,
        destinationIp: row.destinationIp,
        destinationPort: row.destinationPort || extractDestinationPort(sample),
        protocol: row.protocol || extractProtocol(sample),
        groundTruthLabel: sample.ground_truth_label || sample.Label || null,
        groundTruthScenario: sample.scenario || null,
        groundTruthMitre: sample.ground_truth_mitre_id || null,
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
        note: `Real-time SHAP computation unavailable: ${expErr.message}. Serving extracted incident telemetry.`
      });
    }
  });
});

app.post("/api/explain", async (req, res) => {
  let sample = req.body.sample || req.body.raw_data || req.body || {};
  if (typeof sample === "string") {
    try { sample = JSON.parse(sample); } catch (e) { sample = {}; }
  }
  if (!sample || typeof sample !== "object") {
    sample = {};
  }
  try {
    const explanation = await explainSample(sample);
    const mitre = getMitreForIncident(
      sample.category || sample.scenario || sample.Label || "",
      JSON.stringify(sample),
      sample.riskLevel || sample.risk_level || ""
    );
    res.json({
      ...explanation,
      mitre
    });
  } catch (expErr) {
    console.warn("⚠️ SHAP Explanation unavailable, returning telemetry fallback:", expErr.message);
    const mitre = getMitreForIncident(
      sample.category || sample.scenario || sample.Label || "",
      JSON.stringify(sample),
      sample.riskLevel || sample.risk_level || ""
    );
    res.json({
      status: "fallback",
      model: sample.mlModel || "Combined XGBoost + Isolation Forest",
      predicted_class: sample.mlPredictedClass !== undefined ? sample.mlPredictedClass : (String(sample?.riskLevel).toLowerCase() === 'high' ? 1 : 0),
      prediction_label: sample.mlPrediction || (String(sample?.riskLevel).toLowerCase() === 'high' ? 'ATTACK' : 'BENIGN'),
      attack_probability: sample.mlAttackProbability !== undefined ? sample.mlAttackProbability : (sample?.threatScore ? sample.threatScore / 100 : 0.0),
      anomaly: sample.mlAnomaly !== undefined ? sample.mlAnomaly : (String(sample?.riskLevel).toLowerCase() === 'high'),
      anomaly_label: sample.mlAnomalyLabel || (String(sample?.riskLevel).toLowerCase() === 'high' ? 'YES' : 'NO'),
      anomaly_score: sample.mlAnomalyScore !== undefined ? sample.mlAnomalyScore : null,
      risk_level: sample?.riskLevel || "Low",
      attack_type: sample.mlAttackType || sample?.category || "Unknown Attack",
      top_features: [],
      mitre,
      note: `Real-time SHAP computation unavailable: ${expErr.message}. Serving extracted incident telemetry.`
    });
  }
});

// Notifications strictly surface ONLY newly detected pipeline threats (never historical rows as fresh alerts)
app.get("/api/notifications", (req, res) => {
  db.all(
    "SELECT id, timestamp, detectedAt, sourceType, sourceId, action, category, riskLevel FROM incidents WHERE recordOrigin = 'detected' AND (isThreat = 1 OR riskLevel != 'Low') ORDER BY id DESC LIMIT 5",
    [],
    (err, rows) => {
      if (err) return res.sendStatus(500);
      const notifications = (rows || []).map((r) => ({
        id: r.id,
        title: `Alert: ${r.action} — ${r.category}`,
        timestamp: r.detectedAt || r.timestamp,
        eventTimestamp: r.timestamp,
        sourceId: r.sourceId,
        riskLevel: r.riskLevel,
      }));
      res.json(notifications);
    }
  );
});

app.get("/api/timeline", (req, res) => {
  const { clause } = buildScopeWhereClause(req.query.scope || "all");
  const threatsOnly = String(req.query.threatsOnly || "").toLowerCase() !== "false";
  const threatClause = threatsOnly ? "(isThreat = 1 OR riskLevel != 'Low')" : "1=1";
  db.all(
    `SELECT id, timestamp, detectedAt, sourceType, sourceId, ingestionRunId, recordOrigin, isThreat, sourceIp, destinationIp, category, riskLevel, action, threatScore, action as title, category as description, riskLevel as status FROM incidents WHERE ${clause} AND ${threatClause} ORDER BY CASE WHEN riskLevel = 'High' THEN 1 WHEN riskLevel = 'Medium' THEN 2 ELSE 3 END, id DESC LIMIT 100`,
    [],
    (err, rows) => {
      if (err) return res.sendStatus(500);
      res.json(rows || []);
    }
  );
});



async function queryLocalOllama(userMessage, context) {
  const ollamaHost = process.env.OLLAMA_HOST || "http://127.0.0.1:11434";
  const modelName = process.env.OLLAMA_MODEL || "llama3.2:1b";

  let incidentBlock = "";
  if (context.incident) {
    const inc = context.incident;
    incidentBlock = `
[Selected Incident Investigation Context]
- Incident ID: #${inc.id}
- Source IP: ${inc.sourceIp} | Destination IP: ${inc.destinationIp || "0.0.0.0"} (Port: ${inc.destinationPort || "N/A"}, Protocol: ${inc.protocol || "N/A"})
- Category: ${inc.category} | Risk Level: ${inc.riskLevel} | Threat Score: ${inc.threatScore}/100
- Ground-Truth Label: ${inc.groundTruthLabel || "N/A"} (Scenario: ${inc.groundTruthScenario || "N/A"})
- XGBoost Prediction: ${inc.prediction_label || "N/A"} (Attack Probability: ${inc.attack_probability !== undefined ? (Number(inc.attack_probability) * 100).toFixed(1) + "%" : "N/A"})
- Isolation Forest Anomaly: ${inc.anomaly ? "YES (Statistical Outlier)" : "NO (Normal Distribution)"} (Decision Score: ${inc.anomaly_score !== null && inc.anomaly_score !== undefined ? inc.anomaly_score : "N/A"})
- Top SHAP Features: ${Array.isArray(inc.top_features) && inc.top_features.length > 0 ? inc.top_features.map((f, i) => `#${i + 1} ${f.feature}=${f.value} (${f.direction}, SHAP: ${f.shap_value})`).join("; ") : "Not calculated / Unavailable"}
- Associated MITRE ATT&CK: ${inc.mitre ? `${inc.mitre.id} - ${inc.mitre.name}` : (inc.groundTruthMitre ? `Ground-Truth ${inc.groundTruthMitre}` : "None / Benign Baseline")}
- Suggested Remediation: ${Array.isArray(inc.remediation) ? inc.remediation.join("; ") : "Standard SOC triage"}
`;
  }

  const systemPrompt = `You are ForensiAI, an expert SOC digital forensics & threat analyst AI assistant.
Answer the security analyst's question concisely using the provided telemetry summary, incident context, and MITRE ATT&CK knowledge.
${incidentBlock}
[SOC Telemetry Summary]
- Total Network Signals Indexed: ${context.total}
- High Risk Signals: ${context.high}
- Average Threat Score: ${context.avgThreat}/100
- Primary Threat Pattern: ${context.topCategory || "None"}
- MITRE ATT&CK Technique: ${context.mitre ? `${context.mitre.id} (${context.mitre.name})` : (context.knowledge ? context.knowledge.technique : "None")}
- Top Source IP: ${context.topIp || "Unknown"}
- Recommended Mitigation: ${context.knowledge ? context.knowledge.mitigation.join("; ") : "Standard SOC posture"}

[User Question]
${userMessage}

Rules:
1. Clearly distinguish ground-truth dataset labels from statistical ML predictions.
2. Never claim the LLM independently detected or blocked the attack.
3. If SHAP or other metrics are unavailable, state that data is unavailable.
4. Keep the response factual, concise, and under 150 words.`;

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 15000);


  try {
    const response = await fetch(`${ollamaHost}/api/generate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      signal: controller.signal,
      body: JSON.stringify({
        model: modelName,
        prompt: systemPrompt,
        stream: false,
        options: {
          temperature: 0.3,
          num_predict: 200
        }
      })
    });

    clearTimeout(timeoutId);

    if (!response.ok) {
      throw new Error(`Ollama HTTP status ${response.status}`);
    }

    const data = await response.json();
    if (data && typeof data.response === "string" && data.response.trim().length > 0) {
      return data.response.trim();
    }
    throw new Error("Ollama returned empty response string");
  } catch (err) {
    clearTimeout(timeoutId);
    throw err;
  }
}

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

    // 1. Incident-specific contextual response if an active incident was provided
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

    // 2. Global Buffer Fallback if not answered by incident-specific logic
    if (!ruleResponse) {
      if (lowerMsg.includes("summar") || lowerMsg.includes("overview") || lowerMsg.includes("status")) {
        ruleResponse = `📊 INVESTIGATION SUMMARY\n\n` +
          `Total Signals: ${total} | High Risk: ${high} | Avg Threat: ${avgThreat}/100\n\n` +
          `🔍 PRIMARY PATTERN: ${topCategory ? topCategory[0] : "None"}\n` +
          `🛡️ TECHNIQUE: ${mitre ? `${mitre.id} - ${mitre.name}` : (knowledge ? knowledge.technique : "Generic Pattern")}\n` +
          `📝 DESCRIPTION: ${knowledge ? knowledge.description : "Continuous monitoring recommended."}\n\n` +
          `💡 MITIGATION STEPS:\n` +
          (knowledge ? knowledge.mitigation.map(m => `• ${m}`).join("\n") : "• Maintain standard SOC posture.\n• Review logs for anomalies.") +
          `\n\nRecommendation: ${high > 5 ? "⚠️ Escalate to Tier-2 SOC immediately." : "✅ Risk posture is stable."}`;
      } else if (lowerMsg.includes("high") || lowerMsg.includes("critical")) {
        const highEvents = (rows || []).filter(r => r.riskLevel === "High").slice(0, 5);
        ruleResponse = `🔴 HIGH RISK EVENTS (${high} total)\n\n` + (highEvents.length > 0
          ? highEvents.map(e => `• [${e.category}] ${e.sourceIp} → ${e.destinationIp} | Score: ${e.threatScore} | ${e.action}`).join("\n")
          : "No high risk events detected.");
      } else if (lowerMsg.includes("recommend") || lowerMsg.includes("action") || lowerMsg.includes("mitigat")) {
        ruleResponse = `🛡️ SOC MITIGATION PLAYBOOK\n\n` +
          `Based on current buffer (${topCategory ? topCategory[0] : "N/A"}): \n\n` +
          (knowledge ? knowledge.mitigation.map(m => `✅ ${m}`).join("\n") : "• Review top source IP: " + (topIp ? topIp[0] : "N/A") + "\n• Perform baseline audit.") +
          `\n\n• Primary Actor: ${topIp ? topIp[0] : "Internal/Unknown"}\n• Recommended Action: ${high > 5 ? "Activate Incident Response" : "Log & Monitor"}`;
      } else {
        ruleResponse = `🤖 ForensiAI Incident Analyst\n\nBuffer Status: ${total} signals indexed | ${high} high-risk\n\nTry asking: "Summarize the findings", "What are the mitigation steps?", or "Show high risk events".`;
      }
    }

    const context = {
      total,
      high,
      avgThreat,
      topCategory: topCategory ? topCategory[0] : null,
      knowledge,
      mitre,
      topIp: topIp ? topIp[0] : null,
      incident: incident || null
    };

    try {
      const ollamaResponse = await queryLocalOllama(message, context);
      return res.json({ response: ollamaResponse, source: "ollama", model: process.env.OLLAMA_MODEL || "llama3.2:1b" });
    } catch (ollamaErr) {
      console.warn(`⚠️ Ollama local model fallback to rule engine: ${ollamaErr.message}`);
      return res.json({ response: ruleResponse, source: "rule_engine" });
    }
  });
});


app.get("/api/report", async (req, res) => {
  console.log("📄 Generating Forensic Integrity Report...");
  try {
    const { scope, clause } = buildScopeWhereClause(req.query.scope || "all");
    const total = await new Promise((resolve) => db.get(`SELECT COUNT(*) as count FROM incidents WHERE ${clause}`, (err, row) => resolve(Number(row?.count || 0))));
    const high = await new Promise((resolve) => db.get(`SELECT COUNT(*) as count FROM incidents WHERE ${clause} AND riskLevel = 'High'`, (err, row) => resolve(Number(row?.count || 0))));
    const medium = await new Promise((resolve) => db.get(`SELECT COUNT(*) as count FROM incidents WHERE ${clause} AND riskLevel = 'Medium'`, (err, row) => resolve(Number(row?.count || 0))));
    const low = await new Promise((resolve) => db.get(`SELECT COUNT(*) as count FROM incidents WHERE ${clause} AND riskLevel = 'Low'`, (err, row) => resolve(Number(row?.count || 0))));

    const newDetectionsCount = await new Promise((resolve) => db.get("SELECT COUNT(*) as count FROM incidents WHERE recordOrigin = 'detected' AND (isThreat = 1 OR riskLevel != 'Low')", (err, row) => resolve(Number(row?.count || 0))));
    const historicalRecordsCount = await new Promise((resolve) => db.get("SELECT COUNT(*) as count FROM incidents WHERE recordOrigin = 'historical'", (err, row) => resolve(Number(row?.count || 0))));
    const ingestionRunsCount = await new Promise((resolve) => db.get("SELECT COUNT(*) as count FROM ingestion_runs", (err, row) => resolve(Number(row?.count || 0))));

    const lowPct = total > 0 ? Number(((low / total) * 100).toFixed(1)) : 0;
    const mediumPct = total > 0 ? Number(((medium / total) * 100).toFixed(1)) : 0;
    const highPct = total > 0 ? Number(((high / total) * 100).toFixed(1)) : 0;

    console.log(`📊 Report Stats (scope=${scope}): Total=${total}, High=${high}, Medium=${medium}, Low=${low}`);

    const categoryBreakdown = await new Promise((resolve) => {
      db.all(`SELECT category as name, COUNT(*) as count FROM incidents WHERE ${clause} GROUP BY category ORDER BY count DESC`, (err, rows) => resolve(rows || []));
    });

    const unassignedIpCount = await new Promise((resolve) => {
      db.get(`SELECT COUNT(*) as count FROM incidents WHERE ${clause} AND (sourceIp = '0.0.0.0' OR sourceIp IS NULL OR sourceIp = '')`, (err, row) => resolve(Number(row?.count || 0)));
    });
    const unassignedIpPercentage = total > 0 ? Number(((unassignedIpCount / total) * 100).toFixed(1)) : 0;

    const validTopSourceIps = await new Promise((resolve) => {
      db.all(`SELECT sourceIp as ip, COUNT(*) as count FROM incidents WHERE ${clause} AND sourceIp IS NOT NULL AND sourceIp != '0.0.0.0' AND sourceIp != '' GROUP BY sourceIp ORDER BY count DESC LIMIT 10`, (err, rows) => resolve(rows || []));
    });

    const rawTopIps = await new Promise((resolve) => {
      db.all(`SELECT sourceIp as ip, COUNT(*) as count FROM incidents WHERE ${clause} AND sourceIp IS NOT NULL GROUP BY sourceIp ORDER BY count DESC LIMIT 10`, (err, rows) => resolve(rows || []));
    });

    const timeBounds = await new Promise((resolve) => {
      db.all(`SELECT DISTINCT timestamp FROM incidents WHERE ${clause} AND timestamp IS NOT NULL AND timestamp != ''`, (err, rows) => {
        if (err || !rows || rows.length === 0) {
          return resolve({ earliestTimestamp: null, latestTimestamp: null, earliestIso: null, latestIso: null, timeSpan: "N/A" });
        }
        const parseTs = (ts) => {
          if (!ts) return null;
          if (ts.includes('/')) {
            const parts = ts.split(' ');
            const dmy = parts[0].split('/');
            const time = parts[1] || '00:00:00';
            return new Date(`${dmy[2]}-${dmy[1]}-${dmy[0]}T${time}Z`).getTime();
          }
          return new Date(ts).getTime();
        };
        let minT = Infinity, maxT = -Infinity;
        let minStr = '', maxStr = '';
        for (const r of rows) {
          const t = parseTs(r.timestamp);
          if (!isNaN(t)) {
            if (t < minT) { minT = t; minStr = r.timestamp; }
            if (t > maxT) { maxT = t; maxStr = r.timestamp; }
          }
        }
        resolve({
          earliestTimestamp: minStr || null,
          latestTimestamp: maxStr || null,
          earliestIso: isFinite(minT) ? new Date(minT).toISOString() : minStr,
          latestIso: isFinite(maxT) ? new Date(maxT).toISOString() : maxStr,
          timeSpan: minStr && maxStr ? `${minStr} to ${maxStr}` : "N/A"
        });
      });
    });

    const avgScoreResult = await new Promise((resolve) => db.get(`SELECT AVG(threatScore) as avg FROM incidents WHERE ${clause}`, (err, row) => resolve(row?.avg)));
    const avgScore = avgScoreResult ? Number(avgScoreResult).toFixed(1) : "0.0";

    const recentHighRisk = await new Promise((resolve) => {
      db.all(
        `SELECT id, sourceIp, destinationIp, category, action, threatScore, timestamp, detectedAt, sourceType, sourceId, recordOrigin FROM incidents WHERE ${clause} AND (isThreat = 1 OR riskLevel != 'Low') ORDER BY id DESC LIMIT 5`,
        (err, rows) => resolve(err ? [] : (rows || []))
      );
    });

    const riskScore = total === 0 ? "No Data" : high > (total * 0.2) ? "Critical" : (high > 0 || medium > (total * 0.2)) ? "High" : (medium > 0) ? "Medium" : "Stable";

    console.log("✅ Report Synthesis Complete.");
    res.json({
      summary: "ForensiAI Network Integrity Report",
      generationTime: new Date().toISOString(),
      scope,
      incidents: total,
      high, medium, low,
      lowPercentage: lowPct,
      mediumPercentage: mediumPct,
      highPercentage: highPct,
      avgThreatScore: avgScore,
      riskScore,
      newDetectionsCount,
      historicalRecordsCount,
      ingestionRunsCount,
      categoryBreakdown,
      topSourceIps: validTopSourceIps.length > 0 ? validTopSourceIps : rawTopIps,
      validTopSourceIps,
      rawTopSourceIps: rawTopIps,
      unassignedIpCount,
      unassignedIpPercentage,
      earliestTimestamp: timeBounds.earliestTimestamp,
      latestTimestamp: timeBounds.latestTimestamp,
      earliestIso: timeBounds.earliestIso,
      latestIso: timeBounds.latestIso,
      telemetryTimeSpan: timeBounds.timeSpan,
      recentHighRisk
    });
  } catch (err) {
    console.error("❌ Reporting Optimization Error:", err);
    res.status(500).json({ error: "Reporting Engine Failure" });
  }
});

const server = app.listen(PORT, () => {
  console.log(`SOC ENGINE ACTIVE ON PORT ${PORT}`);
}).on('error', (err) => {
  if (err.code === 'EADDRINUSE') {
    console.log(`Port ${PORT} is already active.`);
  } else {
    console.error("Server listen error:", err);
  }
});

server.timeout = 600000;
server.keepAliveTimeout = 610000;
server.headersTimeout = 620000;