import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { inspectModels, predictBatch } from "../mlBridge.js";
import { parseCSVLine } from "../datasetValidator.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const projectRoot = path.resolve(__dirname, "..", "..");

// Locate test CSV file
const testCsvPath = path.resolve(projectRoot, "..", "test-data", "02-22-2018_sample_100.csv");

async function runRealDataInferenceTest() {
  console.log("\n=======================================================");
  console.log("🧪 Real-Data XGBoost Inference Test (02-22-2018 sample)");
  console.log("=======================================================\n");

  console.log(`1. Target Test CSV File: ${testCsvPath}`);
  if (!fs.existsSync(testCsvPath)) {
    console.error(`❌ CSV File not found at ${testCsvPath}`);
    process.exit(1);
  }
  console.log(`   - Verified file exists (${(fs.statSync(testCsvPath).size / 1024).toFixed(2)} KB).\n`);

  // Step 1: Inspect model schema
  console.log("2. Fetching target 78-feature schema from XGBoost model...");
  const modelInfo = await inspectModels();
  const featureNames = modelInfo.binary_model.feature_names;
  console.log(`   - Target Model Expects ${featureNames.length} features.\n`);

  // Step 2: Read CSV file and extract rows
  console.log("3. Parsing CSV rows and extracting model feature fields...");
  const csvContent = fs.readFileSync(testCsvPath, "utf8");
  const lines = csvContent.split(/\r?\n/).filter(line => line.trim() !== "");

  if (lines.length <= 1) {
    console.error("❌ CSV file is empty or missing data rows");
    process.exit(1);
  }

  const headerLine = parseCSVLine(lines[0]).fields.map(h => h.trim());
  console.log(`   - CSV Total Columns: ${headerLine.length}`);
  console.log(`   - Columns present: Dst Port, Protocol, Timestamp, ..., Label`);

  const rowsData = [];
  const groundTruthLabels = [];

  for (let i = 1; i < lines.length; i++) {
    const parsed = parseCSVLine(lines[i]).fields;
    if (parsed.length < headerLine.length) continue;

    const rowDict = {};
    let labelVal = "Unknown";

    headerLine.forEach((colName, idx) => {
      if (colName === "Timestamp") {
        // Excluded from model features
        return;
      } else if (colName === "Label") {
        labelVal = parsed[idx] ? parsed[idx].trim() : "Unknown";
      } else {
        rowDict[colName] = parsed[idx];
      }
    });

    rowsData.push(rowDict);
    groundTruthLabels.push(labelVal);
  }

  console.log(`   - Successfully extracted ${rowsData.length} data rows.\n`);

  // Step 3: Run inference via bridge
  console.log("4. Sending 100 rows through XGBoost inference engine...");
  const startTime = Date.now();
  const result = await predictBatch(rowsData);
  const duration = Date.now() - startTime;

  if (result.status !== "success" || !result.predictions) {
    console.error(`❌ Batch Inference Failed: ${result.error}`);
    process.exit(1);
  }

  const predictions = result.predictions;
  console.log(`✅ Completed inference on ${predictions.length} rows in ${duration} ms!\n`);

  // Step 4: Calculate statistics
  let benignCount = 0;
  let attackCount = 0;
  let minProb = 1.0;
  let maxProb = 0.0;
  let totalProbSum = 0;
  let agreementCount = 0;

  predictions.forEach((pred, idx) => {
    const prob = pred.attack_probability;
    if (pred.predicted_class === 1) attackCount++;
    else benignCount++;

    if (prob < minProb) minProb = prob;
    if (prob > maxProb) maxProb = prob;
    totalProbSum += prob;

    const csvLabel = groundTruthLabels[idx] || "";
    const isCsvBenign = csvLabel.toLowerCase() === "benign";
    const isModelBenign = pred.predicted_class === 0;

    if (isCsvBenign === isModelBenign) {
      agreementCount++;
    }
  });

  const avgProb = totalProbSum / predictions.length;
  const agreementRate = ((agreementCount / predictions.length) * 100).toFixed(2);

  // Step 5: Report Results
  console.log("=======================================================");
  console.log("📊 REAL-DATA INFERENCE TEST REPORT");
  console.log("=======================================================");
  console.log(`   • Total Rows Processed   : ${predictions.length}`);
  console.log(`   • BENIGN Predictions     : ${benignCount} (${((benignCount / predictions.length) * 100).toFixed(1)}%)`);
  console.log(`   • ATTACK Predictions     : ${attackCount} (${((attackCount / predictions.length) * 100).toFixed(1)}%)`);
  console.log(`   • Minimum Attack Prob    : ${(minProb * 100).toFixed(4)}%`);
  console.log(`   • Maximum Attack Prob    : ${(maxProb * 100).toFixed(4)}%`);
  console.log(`   • Average Attack Prob    : ${(avgProb * 100).toFixed(4)}%`);
  console.log(`   • CSV Label Agreement    : ${agreementCount}/${predictions.length} (${agreementRate}%)\n`);

  console.log("📋 Sample Predictions (First 15 Rows):");
  console.log("-----------------------------------------------------------------------------------------");
  console.log("| Row # | CSV Label           | Model Prediction    | Attack Prob | Agreement Status    |");
  console.log("-----------------------------------------------------------------------------------------");

  for (let i = 0; i < Math.min(15, predictions.length); i++) {
    const p = predictions[i];
    const csvLabel = groundTruthLabels[i];
    const isCsvBenign = csvLabel.toLowerCase() === "benign";
    const isModelBenign = p.predicted_class === 0;
    const match = isCsvBenign === isModelBenign ? "MATCH ✅" : "MISMATCH ⚠️";

    const rowNumStr = String(i + 1).padStart(5, ' ');
    const csvLabelStr = csvLabel.padEnd(19, ' ');
    const modelPredStr = p.prediction_label.padEnd(19, ' ');
    const probStr = `${(p.attack_probability * 100).toFixed(2)}%`.padStart(11, ' ');
    const matchStr = match.padEnd(20, ' ');

    console.log(`| ${rowNumStr} | ${csvLabelStr} | ${modelPredStr} | ${probStr} | ${matchStr} |`);
  }
  console.log("-----------------------------------------------------------------------------------------\n");

  console.log("=======================================================");
  console.log("🎉 TEST PASSED: Real-data XGBoost inference verified!");
  console.log("=======================================================\n");

  process.exit(0);
}

runRealDataInferenceTest();
