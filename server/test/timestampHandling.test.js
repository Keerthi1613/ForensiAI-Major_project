import sqlite3 from "sqlite3";
import { parseTimestamp, extractHourBucket, SQL_HOURLY_AGGREGATION } from "../timestampUtils.js";

let passedTests = 0;
let totalTests = 0;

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
console.log("  FORENSIAI - ROBUST TIMESTAMP HANDLING TEST SUITE");
console.log("========================================================\n");

// ----------------------------------------------------
// Test 1: Valid ISO 8601 Formats
// ----------------------------------------------------
console.log("▶ Running Test 1: ISO 8601 Timestamps...");
{
  const isoUtc = "2026-09-10T19:27:12.185Z";
  const d1 = parseTimestamp(isoUtc);
  assert(d1 instanceof Date && !isNaN(d1.getTime()), "Parsed full ISO UTC string");
  assert(d1.getUTCFullYear() === 2026, "ISO year matches 2026");
  assert(d1.getUTCMonth() === 8, "ISO month matches September (index 8)");
  assert(d1.getUTCDate() === 10, "ISO day matches 10");
  assert(d1.getUTCHours() === 19, "ISO UTC hours match 19");

  const isoNoMs = "2026-09-10T19:27:12Z";
  const d2 = parseTimestamp(isoNoMs);
  assert(d2 instanceof Date && d2.getUTCSeconds() === 12, "Parsed ISO string without ms");

  const isoDateOnly = "2026-09-10";
  const d3 = parseTimestamp(isoDateOnly);
  assert(d3 instanceof Date && d3.getUTCFullYear() === 2026, "Parsed ISO date-only string");
}

// ----------------------------------------------------
// Test 2: Slash Formats (DD/MM/YYYY HH:mm:ss)
// ----------------------------------------------------
console.log("\n▶ Running Test 2: British/European Slash Formats (DD/MM/YYYY)...");
{
  // Sample from CSE-CIC-IDS2018: 21/02/2018 01:55:46
  const slash1 = "21/02/2018 01:55:46";
  const d1 = parseTimestamp(slash1);
  assert(d1 instanceof Date && !isNaN(d1.getTime()), "Parsed DD/MM/YYYY with high day (21)");
  assert(d1.getFullYear() === 2018, "Year is 2018");
  assert(d1.getMonth() === 1, "Month is February (index 1)");
  assert(d1.getDate() === 21, "Day is 21");
  assert(d1.getHours() === 1, "Hours is 1");
  assert(d1.getMinutes() === 55, "Minutes is 55");
  assert(d1.getSeconds() === 46, "Seconds is 46");

  // End of month
  const slash2 = "28/02/2018 23:59:59";
  const d2 = parseTimestamp(slash2);
  assert(d2 instanceof Date && d2.getDate() === 28 && d2.getHours() === 23, "Parsed end-of-month DD/MM/YYYY");

  // Leap day
  const slashLeap = "29/02/2020 12:00:00";
  const dLeap = parseTimestamp(slashLeap);
  assert(dLeap instanceof Date && dLeap.getDate() === 29 && dLeap.getMonth() === 1, "Parsed leap year Feb 29");
}

// ----------------------------------------------------
// Test 3: Ambiguous Slash Formats (Day <= 12)
// ----------------------------------------------------
console.log("\n▶ Running Test 3: Ambiguous Slash Formats (Day <= 12)...");
{
  // In cybersecurity benchmark telemetry, 05/02/2018 is Feb 5th (DD/MM/YYYY), not May 2nd
  const amb1 = "05/02/2018 01:55:46";
  const d1 = parseTimestamp(amb1);
  assert(d1.getDate() === 5, "Ambiguous date parsed day as 5 (not May 2nd)");
  assert(d1.getMonth() === 1, "Ambiguous date parsed month as February (index 1)");

  const amb2 = "01/12/2018 10:00:00";
  const d2 = parseTimestamp(amb2);
  assert(d2.getDate() === 1 && d2.getMonth() === 11, "01/12/2018 parsed as Dec 1st");
}

// ----------------------------------------------------
// Test 4: SQLite Datetime Strings
// ----------------------------------------------------
console.log("\n▶ Running Test 4: SQLite Datetime Strings...");
{
  const sqliteStr = "2026-09-10 19:27:12";
  const d = parseTimestamp(sqliteStr);
  assert(d instanceof Date && !isNaN(d.getTime()), "Parsed SQLite datetime YYYY-MM-DD HH:mm:ss");
  assert(d.getFullYear() === 2026 && d.getMonth() === 8 && d.getDate() === 10, "SQLite date fields correct");
  assert(d.getHours() === 19 && d.getMinutes() === 27 && d.getSeconds() === 12, "SQLite time fields correct");

  const sqliteWithMs = "2018-02-21 01:55:46.500";
  const dMs = parseTimestamp(sqliteWithMs);
  assert(dMs instanceof Date && dMs.getMilliseconds() === 500, "Parsed SQLite datetime with fractional seconds");
}

// ----------------------------------------------------
// Test 5: Unix Epoch Seconds & Milliseconds
// ----------------------------------------------------
console.log("\n▶ Running Test 5: Unix Epoch Seconds and Milliseconds...");
{
  // 1519178146 seconds = 2018-02-21T01:55:46.000Z
  const secNum = 1519178146;
  const dSec = parseTimestamp(secNum);
  assert(dSec instanceof Date && !isNaN(dSec.getTime()), "Parsed Unix epoch seconds (number)");
  assert(dSec.getUTCFullYear() === 2018 && dSec.getUTCMonth() === 1 && dSec.getUTCDate() === 21, "Unix seconds date matches UTC");

  const secStr = "1519178146";
  const dSecStr = parseTimestamp(secStr);
  assert(dSecStr instanceof Date && dSecStr.getTime() === dSec.getTime(), "Parsed Unix epoch seconds (string)");

  const msNum = 1519178146000;
  const dMs = parseTimestamp(msNum);
  assert(dMs instanceof Date && dMs.getTime() === 1519178146000, "Parsed Unix epoch milliseconds (number)");

  const msStr = "1519178146000";
  const dMsStr = parseTimestamp(msStr);
  assert(dMsStr instanceof Date && dMsStr.getTime() === 1519178146000, "Parsed Unix epoch milliseconds (string)");
}

// ----------------------------------------------------
// Test 6: Missing Values (Never substitute current time!)
// ----------------------------------------------------
console.log("\n▶ Running Test 6: Missing Values...");
{
  assert(parseTimestamp(null) === null, "null returns null (never current time)");
  assert(parseTimestamp(undefined) === null, "undefined returns null (never current time)");
  assert(parseTimestamp("") === null, "empty string returns null");
  assert(parseTimestamp("   ") === null, "whitespace string returns null");
}

// ----------------------------------------------------
// Test 7: Invalid & Malformed Values (Never throws or returns Invalid Date)
// ----------------------------------------------------
console.log("\n▶ Running Test 7: Invalid and Malformed Values...");
{
  assert(parseTimestamp("InvalidDateString") === null, "alphanumeric garbage returns null");
  assert(parseTimestamp("99/99/9999") === null, "impossible month/day returns null");
  assert(parseTimestamp("31/02/2018 12:00:00") === null, "Feb 31 (overflow date) returns null");
  assert(parseTimestamp(NaN) === null, "NaN returns null");
  assert(parseTimestamp({}) === null, "object returns null");
  assert(parseTimestamp([]) === null, "array returns null");
  assert(parseTimestamp(true) === null, "boolean returns null");
}

// ----------------------------------------------------
// Test 8: Extract Hour Bucket Helper
// ----------------------------------------------------
console.log("\n▶ Running Test 8: Extract Hour Bucket...");
{
  assert(extractHourBucket("21/02/2018 01:55:46") === "01:00", "Slash format hour is 01:00");
  assert(extractHourBucket("21/02/2018 14:05:00") === "14:00", "Slash format hour is 14:00");
  assert(extractHourBucket(null) === null, "null bucket is null");
  assert(extractHourBucket("invalid") === null, "invalid bucket is null");
}

// ----------------------------------------------------
// Test 9: In-Memory SQLite Aggregation with SQL_HOURLY_AGGREGATION
// ----------------------------------------------------
console.log("\n▶ Running Test 9: In-Memory SQLite SQL_HOURLY_AGGREGATION...");
const memDb = new sqlite3.Database(":memory:");

memDb.serialize(() => {
  memDb.run("CREATE TABLE test_incidents (id INTEGER PRIMARY KEY, timestamp TEXT)");

  const testRows = [
    "21/02/2018 01:55:46",       // Slash format -> 01:00
    "21/02/2018 01:10:00",       // Slash format -> 01:00
    "21/02/2018 02:40:15",       // Slash format -> 02:00
    "2026-09-10T19:27:12.185Z",  // ISO 8601 -> 19:00
    "2026-09-10 08:15:00",       // SQLite datetime -> 08:00
    "1519178146",                // Unix seconds (01:55:46 UTC) -> 01:00
    null,                        // Missing -> should be excluded by HAVING
    "",                          // Empty -> excluded
    "corrupted_value"            // Invalid -> excluded
  ];

  const stmt = memDb.prepare("INSERT INTO test_incidents (timestamp) VALUES (?)");
  testRows.forEach(r => stmt.run(r));
  stmt.finalize();

  const sql = `
    SELECT ${SQL_HOURLY_AGGREGATION} as name, COUNT(*) as value
    FROM test_incidents
    GROUP BY name
    HAVING name IS NOT NULL
    ORDER BY name ASC
  `;

  memDb.all(sql, (err, rows) => {
    if (err) {
      console.error("SQL Error:", err);
      process.exitCode = 1;
      return;
    }

    const resultMap = Object.fromEntries(rows.map(r => [r.name, r.value]));
    console.log("  Aggregated In-Memory Buckets:", resultMap);

    assert(!resultMap.hasOwnProperty("null"), "No null key in aggregation");
    assert(!resultMap.hasOwnProperty("Unknown"), "No Unknown key in aggregation");
    assert(resultMap["01:00"] >= 2, "01:00 bucket contains slash entries");
    assert(resultMap["02:00"] === 1, "02:00 bucket contains 1 entry");
    assert(resultMap["19:00"] === 1, "19:00 bucket contains ISO entry");
    assert(resultMap["08:00"] === 1, "08:00 bucket contains SQLite datetime entry");

    console.log("\n========================================================");
    console.log(`  TIMESTAMP TESTS COMPLETE: ${passedTests} / ${totalTests} PASSED`);
    console.log("========================================================\n");

    memDb.close();
  });
});
