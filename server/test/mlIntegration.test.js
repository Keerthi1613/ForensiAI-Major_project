import { inspectModels, predictSample, predictBatch } from "../mlBridge.js";
import path from "path";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const projectRoot = path.resolve(__dirname, "..", "..");

async function runMLIntegrationTests() {
  console.log("\n=======================================================");
  console.log("🧪 ForensiAI Multi-Model Integration Test Suite");
  console.log("=======================================================\n");

  let passed = 0;
  let failed = 0;

  const assert = (condition, message) => {
    if (condition) {
      console.log(`  ✅ PASS: ${message}`);
      passed++;
    } else {
      console.error(`  ❌ FAIL: ${message}`);
      failed++;
    }
  };

  try {
    // Test 1: Model Inspection & Artifact Verification
    console.log("▶ Running Test 1: Inspect Loaded Model Artifacts...");
    const modelInfo = await inspectModels();
    assert(modelInfo.status === "success", "Model inspection returned success");

    const combinedXgb = modelInfo.models_available?.combined_xgboost;
    const isoForest = modelInfo.models_available?.isolation_forest;

    assert(combinedXgb?.loaded === true, "Combined XGBoost binary model is loaded");
    assert(combinedXgb?.n_features === 43, "Combined XGBoost expects 43 features");
    assert(isoForest?.loaded === true, "Isolation Forest model is loaded");
    assert(isoForest?.n_features === 43, "Isolation Forest expects 43 features");

    // Test 2: Valid 43-Feature Inference & Output Metadata Schema
    console.log("\n▶ Running Test 2: Valid 43-Feature Sample Prediction...");
    const featureNames43 = combinedXgb.feature_names;
    const validSample = {};
    featureNames43.forEach((feat, idx) => {
      validSample[feat] = (idx * 5.5) % 100;
    });

    const predResult = await predictSample(validSample);
    assert(predResult.status === "success", "Sample prediction executed successfully");
    assert(typeof predResult.predicted_class === "number", "predicted_class is numeric");
    assert(["ATTACK", "BENIGN"].includes(predResult.prediction_label), "prediction_label is ATTACK or BENIGN");
    assert(typeof predResult.attack_probability === "number", "attack_probability is numeric");
    assert(typeof predResult.anomaly === "boolean", "anomaly flag is boolean");
    assert(["YES", "NO"].includes(predResult.anomaly_label), "anomaly_label is YES or NO");
    assert(typeof predResult.anomaly_score === "number", "anomaly_score is numeric");
    assert(["HIGH", "MEDIUM", "LOW"].includes(predResult.risk_level), "risk_level is HIGH, MEDIUM, or LOW");
    assert(predResult.model.includes("Combined XGBoost"), "model identifies as Combined XGBoost + Isolation Forest");

    // Test 3: Isolation Forest Anomaly Signal Output
    console.log("\n▶ Running Test 3: Isolation Forest Anomaly Detection Output...");
    const extremeAnomalousSample = {};
    featureNames43.forEach((feat) => {
      extremeAnomalousSample[feat] = 999999999.0; // Extreme out-of-distribution values
    });

    const isoResult = await predictSample(extremeAnomalousSample);
    assert(isoResult.status === "success", "Extreme sample prediction succeeded");
    assert(typeof isoResult.anomaly === "boolean", "Isolation Forest produced boolean anomaly signal");
    assert(typeof isoResult.anomaly_score === "number", "Isolation Forest produced numeric decision score");

    // Test 4: Missing Feature Handling & Median Imputation Safety
    console.log("\n▶ Running Test 4: Missing Feature Handling & Partial Payload...");
    const partialSample = {
      "Dst Port": 80,
      "Flow Duration": 120000
      // 41 features missing, should be imputed with training medians without crashing
    };

    const partialResult = await predictSample(partialSample);
    assert(partialResult.status === "success", "Partial payload processed safely without crashing");
    assert(partialResult.model_info.n_features === 43, "Partial payload successfully imputed to 43-feature matrix");

    // Test 5: Risk Engine Scoring Rules Verification
    console.log("\n▶ Running Test 5: Batch Inference & Risk Engine Scenarios...");
    const batchSamples = [
      validSample,
      partialSample,
      extremeAnomalousSample
    ];

    const batchRes = await predictBatch(batchSamples);
    assert(batchRes.status === "success", "Batch prediction succeeded");
    assert(batchRes.count === 3, "Returned 3 predictions for 3 input rows");
    batchRes.predictions.forEach((p, idx) => {
      assert(["HIGH", "MEDIUM", "LOW"].includes(p.risk_level), `Row #${idx + 1} assigned valid risk_level (${p.risk_level})`);
    });

    console.log("\n=======================================================");
    console.log(`📊 TOTAL INTEGRATION TESTS: ${passed + failed}`);
    console.log(`   PASSED: ${passed}`);
    console.log(`   FAILED: ${failed}`);
    console.log("=======================================================\n");

    if (failed === 0) {
      process.exit(0);
    } else {
      process.exit(1);
    }

  } catch (err) {
    console.error("\n❌ TEST FAILED WITH EXCEPTION:", err.message);
    console.error(err.stack);
    process.exit(1);
  }
}

runMLIntegrationTests();
