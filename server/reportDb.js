import sqlite3 from "sqlite3";
import fs from "fs";
import path from "path";
import crypto from "crypto";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PERSISTENT_PATH = process.env.RENDER_DISK_PATH || __dirname;
export const DEFAULT_REPORTS_DB_PATH = path.join(PERSISTENT_PATH, "reports.db");
export const DEFAULT_REPORTS_STORAGE_DIR = path.join(PERSISTENT_PATH, "reports_storage");

/**
 * Validates and sanitizes a report PDF filename to prevent path traversal.
 * Only allows basename format with alphanumeric characters, dashes, underscores, and dots.
 * Explicitly rejects directory separators, path traversal sequences ('..'), and null bytes.
 *
 * @param {string} filename - Candidate filename
 * @returns {string} Sanitized filename
 * @throws {Error} If filename is invalid or contains traversal characters
 */
export function sanitizeReportFilename(filename) {
  if (!filename || typeof filename !== "string") {
    throw new Error("Invalid filename: filename must be a non-empty string");
  }

  // Reject null bytes, backslashes, forward slashes, and control characters
  if (filename.includes("\0") || filename.includes("/") || filename.includes("\\")) {
    throw new Error("Path traversal detected: filename contains illegal path separator characters");
  }

  // Reject directory navigation sequences
  if (filename.includes("..") || filename.trim() === "." || filename.trim() === "") {
    throw new Error("Path traversal detected: filename contains relative traversal sequence");
  }

  const base = path.basename(filename);
  if (base !== filename) {
    throw new Error("Path traversal detected: filename must not contain directory paths");
  }

  // Strict whitelist for file naming: alphanumeric, dash, underscore, dot
  const safePattern = /^[a-zA-Z0-9_\-\.]+$/;
  if (!safePattern.test(base)) {
    throw new Error("Invalid filename format: contains disallowed characters");
  }

  return base;
}

/**
 * Resolves the absolute filesystem path for a report PDF inside the configured storage directory.
 * Guarantees the resolved path resides strictly within the storage directory.
 *
 * @param {string} storageDir - Base storage directory path
 * @param {string} filename - Filename to resolve
 * @returns {string} Safe absolute filesystem path
 * @throws {Error} If resolved path escapes storage directory
 */
export function resolveReportPdfPath(storageDir, filename) {
  const safeName = sanitizeReportFilename(filename);
  const resolvedBase = path.resolve(storageDir);
  const resolvedTarget = path.resolve(resolvedBase, safeName);

  // Check prefix to guarantee strictly within target directory
  if (!resolvedTarget.startsWith(resolvedBase + path.sep) && resolvedTarget !== resolvedBase) {
    throw new Error("Path traversal detected: target path escapes storage directory");
  }

  return resolvedTarget;
}

/**
 * Generates a stable, collision-resistant report identifier.
 * Format: REP-{TYPE_PREFIX}-{YYYYMMDD}-{HEX6}
 * Example: REP-INC-20261012-A3F8B1
 *
 * @param {string} reportType - Report type category ('INCIDENT', 'DATASET', 'GLOBAL_SUMMARY', etc.)
 * @returns {string} Formatted stable report ID
 */
export function generateReportId(reportType = "GEN") {
  const normalizedType = String(reportType || "GEN").toUpperCase().trim();
  let prefix = "GEN";
  if (normalizedType.includes("INCIDENT")) prefix = "INC";
  else if (normalizedType.includes("DATASET")) prefix = "DS";
  else if (normalizedType.includes("GLOBAL") || normalizedType.includes("SUMMARY") || normalizedType.includes("NETWORK")) prefix = "NET";

  const now = new Date();
  const yyyy = now.getUTCFullYear();
  const mm = String(now.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(now.getUTCDate()).padStart(2, "0");
  const dateSegment = `${yyyy}${mm}${dd}`;

  const hexEntropy = crypto.randomBytes(3).toString("hex").toUpperCase();
  return `REP-${prefix}-${dateSegment}-${hexEntropy}`;
}

/**
 * ReportRegistry manages the dedicated SQLite report registry and its underlying storage.
 */
export class ReportRegistry {
  /**
   * @param {Object} [options]
   * @param {string} [options.dbPath] - Path to SQLite database file (or ':memory:')
   * @param {string} [options.storageDir] - Path to directory where PDFs are stored
   */
  constructor(options = {}) {
    this.dbPath = options.dbPath || DEFAULT_REPORTS_DB_PATH;
    this.storageDir = options.storageDir || DEFAULT_REPORTS_STORAGE_DIR;
    this.db = null;
    this._initialized = false;
    this._initPromise = null;
  }

  /**
   * Initializes the registry database connection and ensures schema & storage directory exist.
   * Can be safely called multiple times.
   *
   * @returns {Promise<void>}
   */
  async initialize() {
    if (this._initialized && this.db) {
      return;
    }
    if (this._initPromise) {
      return this._initPromise;
    }

    this._initPromise = (async () => {
      // Ensure storage directory exists if using standard filesystem
      if (this.storageDir && this.storageDir !== ":memory:") {
        if (!fs.existsSync(this.storageDir)) {
          fs.mkdirSync(this.storageDir, { recursive: true });
        }
      }

      // Ensure parent directory of database file exists
      if (this.dbPath && this.dbPath !== ":memory:") {
        const parentDir = path.dirname(path.resolve(this.dbPath));
        if (!fs.existsSync(parentDir)) {
          fs.mkdirSync(parentDir, { recursive: true });
        }
      }

      // Open database connection
      await new Promise((resolve, reject) => {
        this.db = new sqlite3.Database(this.dbPath, (err) => {
          if (err) reject(new Error(`Failed to open report registry database (${this.dbPath}): ${err.message}`));
          else resolve();
        });
      });

      // Enable foreign keys and optimize timeout
      await this._run("PRAGMA busy_timeout = 10000;");

      // Initialize schema: dedicated reports table & indices
      await this._run(`
        CREATE TABLE IF NOT EXISTS generated_reports (
          id TEXT PRIMARY KEY,
          reportType TEXT NOT NULL,
          targetId TEXT,
          title TEXT NOT NULL,
          generatedAt TEXT NOT NULL,
          generatedBy TEXT DEFAULT 'Analyst',
          summary TEXT,
          evidenceSnapshot TEXT NOT NULL,
          pdfFilename TEXT,
          fileSizeBytes INTEGER DEFAULT 0
        )
      `);

      await this._run(`
        CREATE INDEX IF NOT EXISTS idx_reports_generatedAt ON generated_reports (generatedAt DESC);
      `);
      await this._run(`
        CREATE INDEX IF NOT EXISTS idx_reports_type ON generated_reports (reportType);
      `);

      this._initialized = true;
    })();

    return this._initPromise;
  }

  /**
   * Internal helper to execute a SQL statement.
   * @private
   */
  _run(sql, params = []) {
    return new Promise((resolve, reject) => {
      if (!this.db) return reject(new Error("Database not connected"));
      this.db.run(sql, params, function (err) {
        if (err) reject(err);
        else resolve({ id: this.lastID, changes: this.changes });
      });
    });
  }

  /**
   * Internal helper to get a single row.
   * @private
   */
  _get(sql, params = []) {
    return new Promise((resolve, reject) => {
      if (!this.db) return reject(new Error("Database not connected"));
      this.db.get(sql, params, (err, row) => {
        if (err) reject(err);
        else resolve(row);
      });
    });
  }

  /**
   * Internal helper to get all rows.
   * @private
   */
  _all(sql, params = []) {
    return new Promise((resolve, reject) => {
      if (!this.db) return reject(new Error("Database not connected"));
      this.db.all(sql, params, (err, rows) => {
        if (err) reject(err);
        else resolve(rows || []);
      });
    });
  }

  /**
   * Normalizes and parses the database row into a structured report object.
   * @private
   */
  _formatRow(row) {
    if (!row) return null;
    let parsedSnapshot = {};
    if (typeof row.evidenceSnapshot === "string") {
      try {
        parsedSnapshot = JSON.parse(row.evidenceSnapshot);
      } catch (e) {
        parsedSnapshot = { raw: row.evidenceSnapshot, parseError: true };
      }
    } else if (typeof row.evidenceSnapshot === "object" && row.evidenceSnapshot !== null) {
      parsedSnapshot = row.evidenceSnapshot;
    }

    return {
      id: row.id,
      reportType: row.reportType,
      targetId: row.targetId || null,
      title: row.title,
      generatedAt: row.generatedAt,
      generatedBy: row.generatedBy || "Analyst",
      summary: row.summary || "",
      evidenceSnapshot: parsedSnapshot,
      pdfFilename: row.pdfFilename || null,
      fileSizeBytes: Number(row.fileSizeBytes) || 0
    };
  }

  /**
   * Creates and registers a new report record in the registry.
   *
   * @param {Object} reportData
   * @param {string} [reportData.id] - Optional custom ID; if omitted, generates stable ID
   * @param {string} reportData.reportType - "INCIDENT" | "DATASET" | "GLOBAL_SUMMARY"
   * @param {string} [reportData.targetId] - Incident ID or Dataset ID
   * @param {string} reportData.title - Report title
   * @param {string} [reportData.generatedAt] - ISO timestamp (defaults to current time)
   * @param {string} [reportData.generatedBy] - Analyst username or 'Analyst'
   * @param {string} [reportData.summary] - Executive summary text
   * @param {Object|string} reportData.evidenceSnapshot - Forensic evidence snapshot
   * @param {string} [reportData.pdfFilename] - Stored PDF filename
   * @param {number} [reportData.fileSizeBytes] - File size in bytes
   * @returns {Promise<Object>} Created formatted report record
   */
  async createReport(reportData) {
    await this.initialize();

    if (!reportData || typeof reportData !== "object") {
      throw new Error("Report creation failed: invalid input data");
    }

    const reportType = String(reportData.reportType || "GLOBAL_SUMMARY").toUpperCase().trim();
    const id = (reportData.id && String(reportData.id).trim()) || generateReportId(reportType);

    if (!reportData.title || typeof reportData.title !== "string" || reportData.title.trim() === "") {
      throw new Error("Report creation failed: non-empty title is required");
    }
    const title = reportData.title.trim();

    const targetId = reportData.targetId ? String(reportData.targetId).trim() : null;
    const generatedAt = reportData.generatedAt && !isNaN(Date.parse(reportData.generatedAt))
      ? new Date(reportData.generatedAt).toISOString()
      : new Date().toISOString();

    const generatedBy = (reportData.generatedBy && String(reportData.generatedBy).trim()) || "Analyst";
    const summary = reportData.summary ? String(reportData.summary).trim() : "";

    // Serialize evidence snapshot
    let snapshotJson = "{}";
    if (typeof reportData.evidenceSnapshot === "string") {
      try {
        JSON.parse(reportData.evidenceSnapshot);
        snapshotJson = reportData.evidenceSnapshot;
      } catch (e) {
        snapshotJson = JSON.stringify({ rawText: reportData.evidenceSnapshot });
      }
    } else if (typeof reportData.evidenceSnapshot === "object" && reportData.evidenceSnapshot !== null) {
      snapshotJson = JSON.stringify(reportData.evidenceSnapshot);
    } else {
      snapshotJson = JSON.stringify({});
    }

    // Sanitize PDF filename if provided
    let safeFilename = null;
    if (reportData.pdfFilename) {
      safeFilename = sanitizeReportFilename(reportData.pdfFilename);
    }

    const fileSizeBytes = Math.max(0, parseInt(reportData.fileSizeBytes, 10) || 0);

    try {
      await this._run(
        `INSERT INTO generated_reports (id, reportType, targetId, title, generatedAt, generatedBy, summary, evidenceSnapshot, pdfFilename, fileSizeBytes)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [id, reportType, targetId, title, generatedAt, generatedBy, summary, snapshotJson, safeFilename, fileSizeBytes]
      );
    } catch (dbErr) {
      if (dbErr.message && (dbErr.message.includes("UNIQUE") || dbErr.message.includes("constraint"))) {
        throw new Error(`Report ID collision: report with ID "${id}" already exists`);
      }
      throw new Error(`Failed to insert report into registry: ${dbErr.message}`);
    }

    return this.getReportById(id);
  }

  /**
   * Retrieves a single report record by ID.
   *
   * @param {string} id - Report ID
   * @returns {Promise<Object|null>} Formatted report object or null if not found
   */
  async getReportById(id) {
    await this.initialize();
    if (!id || typeof id !== "string") return null;

    const row = await this._get("SELECT * FROM generated_reports WHERE id = ?", [id.trim()]);
    if (!row) return null;
    return this._formatRow(row);
  }

  /**
   * Lists generated reports with optional filtering, sorting, and pagination.
   *
   * @param {Object} [filter]
   * @param {string} [filter.reportType] - Optional filter by report type
   * @param {string} [filter.targetId] - Optional filter by target incident/dataset ID
   * @param {number} [filter.limit=50] - Maximum rows to return
   * @param {number} [filter.offset=0] - Offset for pagination
   * @returns {Promise<Array<Object>>} Array of report records
   */
  async listReports(filter = {}) {
    await this.initialize();

    const conditions = [];
    const params = [];

    if (filter.reportType) {
      conditions.push("reportType = ?");
      params.push(String(filter.reportType).toUpperCase().trim());
    }

    if (filter.targetId) {
      conditions.push("targetId = ?");
      params.push(String(filter.targetId).trim());
    }

    const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";
    const limit = Math.max(1, Math.min(parseInt(filter.limit, 10) || 50, 500));
    const offset = Math.max(0, parseInt(filter.offset, 10) || 0);

    const query = `
      SELECT * FROM generated_reports
      ${whereClause}
      ORDER BY generatedAt DESC
      LIMIT ? OFFSET ?
    `;
    params.push(limit, offset);

    const rows = await this._all(query, params);
    return rows.map((r) => this._formatRow(r));
  }

  /**
   * Returns total count of registered reports.
   *
   * @param {Object} [filter]
   * @returns {Promise<number>}
   */
  async countReports(filter = {}) {
    await this.initialize();
    const conditions = [];
    const params = [];

    if (filter.reportType) {
      conditions.push("reportType = ?");
      params.push(String(filter.reportType).toUpperCase().trim());
    }

    const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";
    const row = await this._get(`SELECT COUNT(*) as count FROM generated_reports ${whereClause}`, params);
    return Number(row?.count || 0);
  }

  /**
   * Deletes a report record from the registry and optionally removes its PDF file from storage.
   *
   * @param {string} id - Report ID to delete
   * @param {Object} [options]
   * @param {boolean} [options.deletePdfFile=false] - Whether to delete the underlying PDF file
   * @returns {Promise<{ success: boolean, deletedId: string, fileDeleted: boolean, notFound: boolean }>}
   */
  async deleteReport(id, options = {}) {
    await this.initialize();
    if (!id || typeof id !== "string") {
      return { success: false, deletedId: id, fileDeleted: false, notFound: true };
    }

    const existing = await this.getReportById(id.trim());
    if (!existing) {
      return { success: false, deletedId: id, fileDeleted: false, notFound: true };
    }

    let fileDeleted = false;
    if (options.deletePdfFile && existing.pdfFilename && this.storageDir && this.storageDir !== ":memory:") {
      try {
        const filePath = resolveReportPdfPath(this.storageDir, existing.pdfFilename);
        if (fs.existsSync(filePath)) {
          fs.unlinkSync(filePath);
          fileDeleted = true;
        }
      } catch (fileErr) {
        console.warn(`[ReportRegistry] Warning deleting PDF file: ${fileErr.message}`);
      }
    }

    const result = await this._run("DELETE FROM generated_reports WHERE id = ?", [id.trim()]);
    return {
      success: result.changes > 0,
      deletedId: id.trim(),
      fileDeleted,
      notFound: false
    };
  }

  /**
   * Resolves the safe path for a report's PDF.
   *
   * @param {string} filename - Stored filename
   * @returns {string} Safe absolute path
   */
  getPdfPath(filename) {
    return resolveReportPdfPath(this.storageDir, filename);
  }

  /**
   * Closes the SQLite database connection.
   *
   * @returns {Promise<void>}
   */
  async close() {
    if (!this.db) return;
    return new Promise((resolve) => {
      this.db.close(() => {
        this.db = null;
        this._initialized = false;
        this._initPromise = null;
        resolve();
      });
    });
  }
}

/**
 * Creates a standalone ReportRegistry instance for isolated custom or test environments.
 *
 * @param {Object} options
 * @param {string} [options.dbPath] - Database path
 * @param {string} [options.storageDir] - Storage directory path
 * @returns {ReportRegistry}
 */
export function createReportRegistry(options = {}) {
  return new ReportRegistry(options);
}

// Default singleton instance configured for production paths
export const defaultReportRegistry = new ReportRegistry({
  dbPath: DEFAULT_REPORTS_DB_PATH,
  storageDir: DEFAULT_REPORTS_STORAGE_DIR
});

export default defaultReportRegistry;
