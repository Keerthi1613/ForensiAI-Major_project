import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { inspectModels, predictBatch } from "../mlBridge.js";
import { parseCSVLine } from "../datasetValidator.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const projectRoot = path.resolve(__dirname, "..", "..");

const benignCsvPath = path.resolve(projectRoot, "..", "test-data", "02-22-2018_sample_100.csv");

async function runBenignSampleTest() {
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

  if (!fs.existsSync(benignCsvPath)) {
    errors.push(`Benign sample CSV not found at ${benignCsvPath}`);
  } else {
    try {
      const content = fs.readFileSync(benignCsvPath, "utf8");
      const lines = content.split(/\r?\n/).filter(line => line.trim() !== "");

      if (lines.length > 1) {
        const header = parseCSVLine(lines[0]).fields.map(h => h.trim());
        const rawRows = [];

        for (let i = 1; i < lines.length; i++) {
          const parsed = parseCSVLine(lines[i]).fields;
          if (parsed.length < header.length) continue;

          const rowDict = {};
          header.forEach((col, idx) => {
            if (col === "Timestamp" || col === "Label") return;
            rowDict[col] = parsed[idx];
          });

          rawRows.push(rowDict);
        }

        rowsTested = rawRows.length;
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

  console.log("\n=======================================================");
  console.log("🧪 XGBoost Benign Sample Comparison Test Report");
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

runBenignSampleTest();
