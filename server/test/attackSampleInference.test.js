import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { inspectModels, predictBatch } from "../mlBridge.js";
import { parseCSVLine } from "../datasetValidator.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const projectRoot = path.resolve(__dirname, "..", "..");

const attackCsvPath = path.resolve(projectRoot, "..", "test-data", "02-22-2018_attack_sample_100.csv");

async function runAttackSampleTest() {
  let modelLoaded = "FAIL";
  let prepLoaded = "FAIL";
  let rowsTested = 0;
  let predictedAttack = 0;
  let predictedBenign = 0;
  let minProb = 1.0;
  let maxProb = 0.0;
  let totalProbSum = 0.0;
  let errors = [];

  try {
    // 1. Model & Preprocessing inspection test
    const info = await inspectModels();
    if (info && info.status === "success") {
      if (info.binary_model && info.binary_model.n_features === 78) {
        modelLoaded = "PASS";
      }
      if (info.preprocessing && info.preprocessing.n_features === 78) {
        prepLoaded = "PASS";
      }
    }
  } catch (e) {
    errors.push(`Model loading failed: ${e.message}`);
  }

  // 2. Read attack CSV file
  if (!fs.existsSync(attackCsvPath)) {
    errors.push(`Attack sample CSV not found at ${attackCsvPath}`);
  } else {
    try {
      const content = fs.readFileSync(attackCsvPath, "utf8");
      const lines = content.split(/\r?\n/).filter(line => line.trim() !== "");

      if (lines.length > 1) {
        const header = parseCSVLine(lines[0]).fields.map(h => h.trim());
        const rawRows = [];
        const groundTruth = [];

        for (let i = 1; i < lines.length; i++) {
          const parsed = parseCSVLine(lines[i]).fields;
          if (parsed.length < header.length) continue;

          const rowDict = {};
          let labelVal = "Unknown";

          header.forEach((col, idx) => {
            if (col === "Timestamp") return;
            if (col === "Label") {
              labelVal = parsed[idx] ? parsed[idx].trim() : "Unknown";
            } else {
              rowDict[col] = parsed[idx];
            }
          });

          rawRows.push(rowDict);
          groundTruth.push(labelVal);
        }

        rowsTested = rawRows.length;

        // 3. Batch prediction via existing ML bridge
        const res = await predictBatch(rawRows);

        if (res.status === "success" && res.predictions) {
          res.predictions.forEach((p) => {
            const prob = p.attack_probability;
            if (p.predicted_class === 1) {
              predictedAttack++;
            } else {
              predictedBenign++;
            }

            if (prob < minProb) minProb = prob;
            if (prob > maxProb) maxProb = prob;
            totalProbSum += prob;
          });
        } else {
          errors.push(res.error || "Batch inference error");
        }
      }
    } catch (err) {
      errors.push(`CSV parsing/inference error: ${err.message}`);
    }
  }

  // Print formatted report
  console.log("\n=======================================================");
  console.log("🧪 XGBoost Attack Sample Integration Test Report");
  console.log("=======================================================");
  console.log(`Model loaded: ${modelLoaded}`);
  console.log(`Preprocessing loaded: ${prepLoaded}`);
  console.log(`Rows tested: ${rowsTested}`);
  console.log(`Predicted ATTACK: ${predictedAttack}`);
  console.log(`Predicted BENIGN: ${predictedBenign}`);
  if (rowsTested > 0) {
    console.log(`Min Attack Probability: ${(minProb * 100).toFixed(4)}%`);
    console.log(`Max Attack Probability: ${(maxProb * 100).toFixed(4)}%`);
    console.log(`Average Attack Probability: ${((totalProbSum / rowsTested) * 100).toFixed(4)}%`);
  }
  console.log(`Errors: ${errors.length > 0 ? errors.join("; ") : "None"}`);
  console.log("=======================================================\n");

  process.exit(errors.length > 0 ? 1 : 0);
}

runAttackSampleTest();
