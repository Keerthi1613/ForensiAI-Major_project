/**
 * ForensiAI Timestamp & Format Utilities (Frontend)
 * Robust parsing and formatting for security telemetry timestamps.
 * Supports:
 * - ISO 8601 strings (e.g. "2026-09-10T19:27:12.185Z")
 * - British/European slash dates: DD/MM/YYYY HH:mm:ss or D/M/YYYY (e.g. "21/02/2018 01:55:46")
 * - SQLite datetime strings: "YYYY-MM-DD HH:mm:ss"
 * - Unix epoch seconds (numeric or string, e.g. 1519178146)
 * - Unix epoch milliseconds (numeric or string, e.g. 1519178146000)
 * - Missing values (null, undefined, "", whitespace) -> returns fallback (never current time)
 * - Invalid values (unparseable, corrupt) -> returns fallback (never "Invalid Date")
 */

/**
 * Parses any incoming timestamp representation into a valid Date object.
 * Returns null if the value is missing, empty, or cannot be parsed.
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

  // 1. British/European slash format: DD/MM/YYYY or D/M/YYYY (with optional time)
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
      // Validate that calendar overflow did not occur (e.g. Feb 31 -> March 3)
      if (d.getFullYear() === year && d.getMonth() === month && d.getDate() === day) {
        return d;
      }
    }
    return null;
  }

  // 2. SQLite datetime format: YYYY-MM-DD HH:mm:ss (with optional ms)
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
 * Formats any timestamp into a human-readable localized string.
 * Never throws and never displays "Invalid Date".
 *
 * @param {any} val - Raw timestamp value
 * @param {Intl.DateTimeFormatOptions & { fallback?: string }} [options] - Formatting options
 * @returns {string}
 */
export function formatTimestamp(val, options = {}) {
  const d = parseTimestamp(val);
  const fallback = options.fallback !== undefined ? options.fallback : "-";
  if (!d) return fallback;

  try {
    // If specific Intl options provided, use them
    const { fallback: _fb, ...intlOptions } = options;
    if (Object.keys(intlOptions).length > 0) {
      return d.toLocaleString(undefined, intlOptions);
    }
    // Default format
    return d.toLocaleString(undefined, {
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit"
    });
  } catch (err) {
    return fallback;
  }
}

/**
 * Formats only the date part of a timestamp.
 *
 * @param {any} val - Raw timestamp value
 * @param {string} [fallback="-"]
 * @param {Intl.DateTimeFormatOptions} [options]
 * @returns {string} e.g. "Feb 21, 2018"
 */
export function formatDateOnly(val, fallback = "-", options = {}) {
  const d = parseTimestamp(val);
  if (!d) return fallback;
  try {
    return d.toLocaleDateString(undefined, {
      year: "numeric",
      month: "short",
      day: "2-digit",
      ...options
    });
  } catch (err) {
    return fallback;
  }
}

/**
 * Formats only the time part of a timestamp.
 *
 * @param {any} val - Raw timestamp value
 * @param {string} [fallback="-"]
 * @param {Intl.DateTimeFormatOptions} [options]
 * @returns {string} e.g. "01:55:46"
 */
export function formatTimeOnly(val, fallback = "-", options = {}) {
  const d = parseTimestamp(val);
  if (!d) return fallback;
  try {
    return d.toLocaleTimeString(undefined, {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      ...options
    });
  } catch (err) {
    return fallback;
  }
}

/**
 * Extracts "HH:00" hour string from any timestamp.
 *
 * @param {any} val
 * @returns {string|null}
 */
export function getTimestampHour(val) {
  const d = parseTimestamp(val);
  if (!d) return null;
  const h = String(d.getHours()).padStart(2, "0");
  return `${h}:00`;
}
