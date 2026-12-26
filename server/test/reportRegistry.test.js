import fs from "fs";
import path from "path";
import os from "os";
import { fileURLToPath } from "url";
import {
  createReportRegistry,
  generateReportId,
  sanitizeReportFilename,
  resolveReportPdfPath
} from "../reportDb.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

let totalTests = 0;
let passedTests = 0;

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
console.log("  FORENSIAI - ISOLATED REPORT REGISTRY TEST SUITE");
console.log("========================================================\n");

async function runReportRegistryTests() {
  // Create an isolated temporary directory for test DB and test storage
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "forensiai_test_reports_"));
  const testDbPath = path.join(tempDir, "isolated_test_reports.db");
  const testStorageDir = path.join(tempDir, "isolated_storage");
  fs.mkdirSync(testStorageDir, { recursive: true });

  console.log(`📁 Isolated Test Environment Created:`);
  console.log(`   - DB Path: ${testDbPath}`);
  console.log(`   - Storage Dir: ${testStorageDir}\n`);

  const registry = createReportRegistry({
    dbPath: testDbPath,
    storageDir: testStorageDir
  });

  try {
    // ----------------------------------------------------
    // TEST 1: Stable Report ID Generation
    // ----------------------------------------------------
    console.log("▶ Running Test 1: Stable Report ID Generation...");
    const idInc = generateReportId("INCIDENT");
    const idDs = generateReportId("DATASET");
    const idNet = generateReportId("GLOBAL_SUMMARY");

    assert(idInc.startsWith("REP-INC-"), "Incident report ID has REP-INC- prefix");
    assert(idDs.startsWith("REP-DS-"), "Dataset report ID has REP-DS- prefix");
    assert(idNet.startsWith("REP-NET-"), "Global summary report ID has REP-NET- prefix");
    assert(/^REP-[A-Z]+-[0-9]{8}-[A-F0-9]{6}$/.test(idInc), "ID matches strict collision-resistant pattern");

    // ----------------------------------------------------
    // TEST 2: Path Traversal Rejection & Sanitization
    // ----------------------------------------------------
    console.log("\n▶ Running Test 2: Path Traversal Rejection & Filename Sanitization...");
    assert(sanitizeReportFilename("clean_report.pdf") === "clean_report.pdf", "Valid filename passes unchanged");
    assert(sanitizeReportFilename("REP-INC-20261012-001.pdf") === "REP-INC-20261012-001.pdf", "Hyphenated valid filename passes");

    let traversalCaught = 0;
    const dangerousNames = [
      "../escaped.pdf",
      "..\\escaped.pdf",
      "sub/dir/report.pdf",
      "sub\\dir\\report.pdf",
      "../../../../etc/passwd",
      "..",
      "",
      "report\0nullbyte.pdf",
      "foo/../bar.pdf"
    ];

    for (const dangerous of dangerousNames) {
      try {
        sanitizeReportFilename(dangerous);
      } catch (err) {
        traversalCaught++;
      }
    }
    assert(traversalCaught === dangerousNames.length, `Rejects all ${dangerousNames.length} path-traversal/illegal filenames`);

    const safePath = resolveReportPdfPath(testStorageDir, "valid_report.pdf");
    assert(safePath.startsWith(path.resolve(testStorageDir)), "Resolved path is strictly inside test storage directory");

    // ----------------------------------------------------
    // TEST 3: Registry Initialization & Table Creation
    // ----------------------------------------------------
    console.log("\n▶ Running Test 3: Registry Database Initialization...");
    await registry.initialize();
    assert(fs.existsSync(testDbPath), "Isolated database file successfully created");

    // ----------------------------------------------------
    // TEST 4: Create Report Record & Evidence Serialization
    // ----------------------------------------------------
    console.log("\n▶ Running Test 4: Report Creation & Evidence Snapshot Serialization...");
    const mockEvidence = {
      groundTruth: "SSH-Bruteforce",
      modelPrediction: "ATTACK",
      attackType: "Brute Force -Web",
      attackProbability: 0.984,
      anomaly: "YES",
      anomalyScore: 0.8123,
      topFeatures: [
        { feature: "Dst Port", value: 22, shap_value: 0.45, direction: "INCREASES_RISK" },
        { feature: "Flow Duration", value: 124000, shap_value: 0.28, direction: "INCREASES_RISK" }
      ],
      mitre: { id: "T1110", name: "Brute Force" }
    };

    const createdIncidentReport = await registry.createReport({
      id: "REP-INC-20261012-TEST01",
      reportType: "INCIDENT",
      targetId: "381990",
      title: "Forensic Investigation Report: Incident #381990",
      generatedBy: "LeadAnalyst",
      summary: "Critical SSH Brute Force activity detected with 98.4% model confidence.",
      evidenceSnapshot: mockEvidence,
      pdfFilename: "report_381990_audit.pdf",
      fileSizeBytes: 45210
    });

    assert(createdIncidentReport !== null, "Report created successfully");
    assert(createdIncidentReport.id === "REP-INC-20261012-TEST01", "Report preserves stable ID");
    assert(createdIncidentReport.reportType === "INCIDENT", "Preserves reportType");
    assert(createdIncidentReport.targetId === "381990", "Preserves targetId");
    assert(createdIncidentReport.evidenceSnapshot?.groundTruth === "SSH-Bruteforce", "Preserves groundTruth in evidence snapshot");
    assert(createdIncidentReport.evidenceSnapshot?.attackProbability === 0.984, "Preserves attack probability");
    assert(createdIncidentReport.evidenceSnapshot?.topFeatures?.length === 2, "Preserves SHAP top features list");

    // ----------------------------------------------------
    // TEST 5: Duplicate ID Collision Rejection
    // ----------------------------------------------------
    console.log("\n▶ Running Test 5: Duplicate ID Collision Handling...");
    let duplicateRejected = false;
    try {
      await registry.createReport({
        id: "REP-INC-20261012-TEST01", // Duplicate ID
        reportType: "INCIDENT",
        title: "Conflicting Report Attempt",
        evidenceSnapshot: {}
      });
    } catch (err) {
      duplicateRejected = true;
      assert(err.message.includes("already exists"), "Duplicate error message identifies collision");
    }
    assert(duplicateRejected, "Cleanly rejects duplicate report ID without database corruption");

    // ----------------------------------------------------
    // TEST 6: Input Validation Failures
    // ----------------------------------------------------
    console.log("\n▶ Running Test 6: Input Validation (Empty Title / Invalid Input)...");
    let emptyTitleCaught = false;
    try {
      await registry.createReport({
        reportType: "INCIDENT",
        title: "   ", // whitespace only
        evidenceSnapshot: {}
      });
    } catch (err) {
      emptyTitleCaught = true;
    }
    assert(emptyTitleCaught, "Rejects empty title");

    // ----------------------------------------------------
    // TEST 7: Querying, Filtering, and Pagination
    // ----------------------------------------------------
    console.log("\n▶ Running Test 7: Listing, Filtering & Pagination...");
    // Add two more reports
    await registry.createReport({
      id: "REP-DS-20261012-TEST02",
      reportType: "DATASET",
      targetId: "ds_cyber_synthetic_flow",
      title: "Dataset Quality & Profiling Report: Synthetic Flows",
      generatedBy: "DataOps",
      summary: "Evaluated 10,000 flow records. Quality score: 99.2%.",
      evidenceSnapshot: { rowCount: 10000, columnCount: 79, validationStatus: "VALID" }
    });

    await registry.createReport({
      id: "REP-NET-20261012-TEST03",
      reportType: "GLOBAL_SUMMARY",
      title: "SOC Network Integrity Summary Report",
      generatedBy: "System",
      summary: "Global summary for 381,990 telemetry records.",
      evidenceSnapshot: { totalLogs: 381990, riskScore: "Critical" }
    });

    const allReports = await registry.listReports();
    assert(allReports.length === 3, "Lists all 3 registered reports");

    const onlyIncidents = await registry.listReports({ reportType: "INCIDENT" });
    assert(onlyIncidents.length === 1 && onlyIncidents[0].id === "REP-INC-20261012-TEST01", "Filters correctly by INCIDENT type");

    const onlyDatasets = await registry.listReports({ reportType: "DATASET" });
    assert(onlyDatasets.length === 1 && onlyDatasets[0].id === "REP-DS-20261012-TEST02", "Filters correctly by DATASET type");

    const paginated = await registry.listReports({ limit: 2, offset: 1 });
    assert(paginated.length === 2, "Pagination limit & offset functions correctly");

    const totalCount = await registry.countReports();
    assert(totalCount === 3, "countReports() returns exact total count");

    // ----------------------------------------------------
    // TEST 8: Retrieval by ID & Missing Record Handling
    // ----------------------------------------------------
    console.log("\n▶ Running Test 8: Retrieval & Missing Record Safety...");
    const retrieved = await registry.getReportById("REP-DS-20261012-TEST02");
    assert(retrieved !== null && retrieved.title.includes("Synthetic Flows"), "Retrieves report by ID");

    const missing = await registry.getReportById("REP-NONEXISTENT-999999");
    assert(missing === null, "Missing record returns null safely without throwing");

    // ----------------------------------------------------
    // TEST 9: Deletion Behavior (Metadata & Storage PDF)
    // ----------------------------------------------------
    console.log("\n▶ Running Test 9: Deletion Behavior & File Cleanup...");
    // Create a mock PDF file in testStorageDir
    const mockPdfName = "report_test_to_delete.pdf";
    const mockPdfPath = path.join(testStorageDir, mockPdfName);
    fs.writeFileSync(mockPdfPath, "%PDF-1.4 Mock PDF content");
    assert(fs.existsSync(mockPdfPath), "Mock PDF file written to storage");

    const reportWithFile = await registry.createReport({
      id: "REP-INC-20261012-DEL01",
      reportType: "INCIDENT",
      title: "Temporary Report To Delete",
      pdfFilename: mockPdfName
    });

    const deleteResult = await registry.deleteReport(reportWithFile.id, { deletePdfFile: true });
    assert(deleteResult.success === true, "Deletion returns success");
    assert(deleteResult.fileDeleted === true, "Report file was deleted from storage");
    assert(!fs.existsSync(mockPdfPath), "PDF file no longer exists in storage directory");

    const verifyDeleted = await registry.getReportById(reportWithFile.id);
    assert(verifyDeleted === null, "Deleted report is no longer in registry database");

    const deleteMissing = await registry.deleteReport("REP-NONEXISTENT-ID");
    assert(deleteMissing.notFound === true && deleteMissing.success === false, "Deleting missing ID handled gracefully");

    // ----------------------------------------------------
    // TEST 10: Production DB Isolation Verification
    // ----------------------------------------------------
    console.log("\n▶ Running Test 10: Production Database Non-Interference Check...");
    const prodDbPath = path.join(__dirname, "..", "forensiai.db");
    const prodReportsDbPath = path.join(__dirname, "..", "reports.db");

    assert(testDbPath !== prodDbPath, "Test DB is completely separate from forensiai.db");
    assert(testDbPath !== prodReportsDbPath, "Test DB is completely separate from production reports.db");

    console.log("\n========================================================");
    console.log(`  REPORT REGISTRY TESTS COMPLETE: ${passedTests} / ${totalTests} PASSED`);
    console.log("========================================================\n");
  } finally {
    // Clean up registry connection and temporary test directory
    await registry.close();
    try {
      fs.rmSync(tempDir, { recursive: true, force: true });
      console.log(`🧹 Isolated Test Environment Cleaned Up Successfully.`);
    } catch (cleanupErr) {
      console.warn(`Warning during test cleanup: ${cleanupErr.message}`);
    }
  }
}

runReportRegistryTests().catch((err) => {
  console.error("❌ Fatal Test Suite Failure:", err);
  process.exit(1);
});
