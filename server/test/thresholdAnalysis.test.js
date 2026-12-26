import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { predictBatch } from "../mlBridge.js";
import { parseCSVLine } from "../datasetValidator.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const projectRoot = path.resolve(__dirname, "..", "..");

const attackCsvPath = path.resolve(projectRoot, "..", "test-data", "02-22-2018_attack_sample_100.csv");
const benignCsvPath = path.resolve(projectRoot, "..", "test-data", "02-22-2018_sample_100.csv");

function parseCsvFeatures(filePath) {
  const content = fs.readFileSync(filePath, "utf8");
  const lines = content.split(/\r?\n/).filter(line => line.trim() !== "");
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
  return rawRows;
}

async function runThresholdAnalysis() {
  const attackRows = parseCsvFeatures(attackCsvPath);
  const benignRows = parseCsvFeatures(benignCsvPath);

  const attackRes = await predictBatch(attackRows);
  const benignRes = await predictBatch(benignRows);

  const attackProbs = attackRes.predictions.map(p => p.attack_probability);
  const benignProbs = benignRes.predictions.map(p => p.attack_probability);

  const thresholds = [0.50, 0.20, 0.10, 0.05, 0.01];

  console.log("\n=======================================================");
  console.log("📊 THRESHOLD SENSITIVITY ANALYSIS REPORT");
  console.log("=======================================================\n");

  console.log("Threshold | Attack sample detected | Attack sample missed | Benign sample falsely detected");
  console.log("----------|------------------------|----------------------|---------------------------------");

  thresholds.forEach(t => {
    const attackDetected = attackProbs.filter(p => p >= t).length;
    const attackMissed = attackProbs.length - attackDetected;
    const benignFalsePositive = benignProbs.filter(p => p >= t).length;

    const tPct = `${(t * 100).toFixed(0)}%`.padEnd(9, ' ');
    const attDetStr = `${attackDetected} / ${attackProbs.length}`.padEnd(22, ' ');
    const attMissStr = `${attackMissed} / ${attackProbs.length}`.padEnd(20, ' ');
    const benFpStr = `${benignFalsePositive} / ${benignProbs.length}`;

    console.log(`${tPct} | ${attDetStr} | ${attMissStr} | ${benFpStr}`);
  });

  const attackMax = Math.max(...attackProbs);
  const attackAvg = attackProbs.reduce((a, b) => a + b, 0) / attackProbs.length;

  const benignMax = Math.max(...benignProbs);
  const benignAvg = benignProbs.reduce((a, b) => a + b, 0) / benignProbs.length;

  console.log("\n-------------------------------------------------------");
  console.log("📈 PROBABILITY DISTRIBUTION SUMMARY");
  console.log("-------------------------------------------------------");
  console.log(`Attack Sample (100 rows):`);
  console.log(`  • Maximum Attack Probability : ${(attackMax * 100).toFixed(4)}%`);
  console.log(`  • Average Attack Probability : ${(attackAvg * 100).toFixed(4)}%`);
  console.log(`\nBenign Sample (100 rows):`);
  console.log(`  • Maximum Attack Probability : ${(benignMax * 100).toFixed(4)}%`);
  console.log(`  • Average Attack Probability : ${(benignAvg * 100).toFixed(4)}%`);
  console.log("=======================================================\n");

  process.exit(0);
}

runThresholdAnalysis();
