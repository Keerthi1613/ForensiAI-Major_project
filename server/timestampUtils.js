/**
 * ForensiAI Timestamp Utilities (Backend)
 * Robust parsing, formatting, and SQL aggregation expressions for forensic telemetry.
 * Supports: ISO 8601, DD/MM/YYYY HH:mm:ss, SQLite datetime, Unix epoch seconds/ms, and missing/invalid values.
 * Never mutates or rewrites stored evidence in the database.
 */

/**
 * Parses any incoming timestamp string, number, or Date into a valid Date object.
 * Returns null if the value is missing, empty, or cannot be parsed. Never throws or returns Invalid Date.
 *
 * @param {any} val - Raw timestamp value
 * @returns {Date|null}
 */
export function parseTimestamp(val) {
  if (val === null || val === undefined) return null;
  if (val instanceof Date) {
    return isNaN(val.getTime()) ? null : val;
  }

  // Handle numbers or numeric strings (Unix epoch seconds or milliseconds)
  if (typeof val === "number" || (typeof val === "string" && /^\s*-?\d+(?:\.\d+)?\s*$/.test(val))) {
    const num = Number(val);
    if (!Number.isFinite(num)) return null;
    // Values with absolute magnitude < 1e11 (roughly year 5138 in seconds) are Unix seconds
    const ms = Math.abs(num) < 1e11 ? num * 1000 : num;
    const d = new Date(ms);
    return isNaN(d.getTime()) ? null : d;
  }

  if (typeof val !== "string") return null;
  const str = val.trim();
  if (!str) return null;

  // 1. Handle British/European slash format: DD/MM/YYYY or D/M/YYYY (with optional time)
  // e.g. "21/02/2018 01:55:46", "05/02/2018 14:30:00", "21/02/2018"
  const slashMatch = str.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})(?:[\sT]+(\d{1,2}):(\d{1,2})(?::(\d{1,2})(?:\.(\d+))?)?)?$/);
  if (slashMatch) {
    const day = parseInt(slashMatch[1], 10);
    const month = parseInt(slashMatch[2], 10) - 1; // 0-indexed in JS
    const year = parseInt(slashMatch[3], 10);
    const hour = slashMatch[4] !== undefined ? parseInt(slashMatch[4], 10) : 0;
    const minute = slashMatch[5] !== undefined ? parseInt(slashMatch[5], 10) : 0;
    const second = slashMatch[6] !== undefined ? parseInt(slashMatch[6], 10) : 0;
    const ms = slashMatch[7] !== undefined ? parseInt(slashMatch[7].padEnd(3, "0").slice(0, 3), 10) : 0;

    if (
      month >= 0 && month <= 11 &&
      day >= 1 && day <= 31 &&
      hour >= 0 && hour <= 23 &&
      minute >= 0 && minute <= 59 &&
      second >= 0 && second <= 59
    ) {
      const d = new Date(year, month, day, hour, minute, second, ms);
      // Validate that calendar overflow did not occur (e.g., Feb 31 -> March 3)
      if (d.getFullYear() === year && d.getMonth() === month && d.getDate() === day) {
        return d;
      }
    }
    return null;
  }

  // 2. Handle SQLite datetime format: YYYY-MM-DD HH:mm:ss (with optional ms)
  const sqliteMatch = str.match(/^(\d{4})-(\d{2})-(\d{2})\s+(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?$/);
  if (sqliteMatch) {
    const year = parseInt(sqliteMatch[1], 10);
    const month = parseInt(sqliteMatch[2], 10) - 1;
    const day = parseInt(sqliteMatch[3], 10);
    const hour = parseInt(sqliteMatch[4], 10);
    const minute = parseInt(sqliteMatch[5], 10);
    const second = parseInt(sqliteMatch[6], 10);
    const ms = sqliteMatch[7] !== undefined ? parseInt(sqliteMatch[7].padEnd(3, "0").slice(0, 3), 10) : 0;

    const d = new Date(year, month, day, hour, minute, second, ms);
    if (d.getFullYear() === year && d.getMonth() === month && d.getDate() === day) {
      return d;
    }
  }

  // 3. Fallback to native ISO 8601 parsing
  const d = new Date(str);
  if (!isNaN(d.getTime())) {
    return d;
  }

  return null;
}

/**
 * Extracts "HH:00" hour bucket string from any supported timestamp value.
 * @param {any} val
 * @returns {string|null} e.g. "01:00" or null
 */
export function extractHourBucket(val) {
  const d = parseTimestamp(val);
  if (!d) return null;
  const h = String(d.getHours()).padStart(2, "0");
  return `${h}:00`;
}

/**
 * SQL Expression snippet for grouping incidents by hour into name ("HH:00").
 * Handles DD/MM/YYYY, ISO 8601, SQLite datetime, and numeric Unix timestamps without requiring schema changes.
 */
export const SQL_HOURLY_AGGREGATION = `
  CASE 
    WHEN timestamp LIKE '%/%/____ %' THEN 
      printf('%02d:00', CAST(substr(timestamp, instr(timestamp, ' ') + 1, instr(substr(timestamp, instr(timestamp, ' ') + 1), ':') - 1) AS INTEGER))
    WHEN timestamp LIKE '____-__-__T__:__:__%' OR timestamp LIKE '____-__-__ __:__:__%' THEN 
      substr(timestamp, 12, 2) || ':00'
    WHEN CAST(timestamp AS INTEGER) > 0 AND CAST(timestamp AS INTEGER) < 100000000000 THEN
      strftime('%H:00', datetime(CAST(timestamp AS INTEGER), 'unixepoch'))
    WHEN CAST(timestamp AS INTEGER) >= 100000000000 THEN
      strftime('%H:00', datetime(CAST(timestamp AS INTEGER) / 1000, 'unixepoch'))
    WHEN strftime('%H:00', timestamp) IS NOT NULL THEN
      strftime('%H:00', timestamp)
    ELSE NULL
  END
`.trim();
