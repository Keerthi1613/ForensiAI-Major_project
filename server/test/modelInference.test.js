import { inspectModels, predictSample } from "../mlBridge.js";

async function runInferenceTest() {
  console.log("\n=======================================================");
  console.log("🧪 ForensiAI XGBoost Bridge Inference Verification Test");
  console.log("=======================================================\n");

  try {
    // Step 1: Inspect model to obtain exact feature names list
    console.log("1. Inspecting model to obtain target feature schema...");
    const modelInfo = await inspectModels();
    const featureNames = modelInfo.binary_model.feature_names;
    console.log(`   - Verified ${featureNames.length} features expected by trained model.\n`);

    // Step 2: Create a synthetic 78-feature input payload (DO NOT USE REAL DATASET ROW)
    console.log("2. Generating synthetic 78-feature test payload...");
    const syntheticPayload = {};
    featureNames.forEach((feat, idx) => {
      // Assign synthetic non-zero mock values, testing edge cases like null, inf, or standard numbers
      if (idx === 0) syntheticPayload[feat] = 80;          // e.g. Dst Port
      else if (idx === 1) syntheticPayload[feat] = 6;       // e.g. Protocol (TCP)
      else if (idx === 2) syntheticPayload[feat] = 150000;  // e.g. Flow Duration
      else if (idx === 15) syntheticPayload[feat] = Infinity; // Edge case: inf test for preprocessing
      else if (idx === 20) syntheticPayload[feat] = null;   // Edge case: missing test for median impute
      else syntheticPayload[feat] = (idx * 3.14) % 100;
    });

    console.log(`   - Synthetic input created with ${Object.keys(syntheticPayload).length} features.`);
    console.log(`   - Sample edge case features tested: Dst Port=80, Protocol=6, Flow Byts/s=Infinity (to be imputed with median), Flow IAT Min=null (to be imputed with median).\n`);

    // Step 3: Send synthetic payload to Python XGBoost engine via bridge
    console.log("3. Executing single prediction via Node.js -> Python bridge...");
    const startTime = Date.now();
    const result = await predictSample(syntheticPayload);
    const duration = Date.now() - startTime;

    console.log("✅ Inference executed successfully!\n");

    console.log("=======================================================");
    console.log("📊 PREDICTION RESULT REPORT");
    console.log("=======================================================");
    console.log(`   • Model Name / Type  : ${result.model_info.model_type}`);
    console.log(`   • Feature Count      : ${result.model_info.feature_count}`);
    console.log(`   • Predicted Class    : ${result.predicted_class}`);
    console.log(`   • Prediction Label   : ${result.prediction_label}`);
    console.log(`   • Class 0 (Benign) P : ${(result.probabilities.class_0 * 100).toFixed(4)}%`);
    console.log(`   • Class 1 (Threat) P : ${(result.probabilities.class_1 * 100).toFixed(4)}%`);
    console.log(`   • Inference Time     : ${duration} ms`);

    console.log("\n=======================================================");
    console.log("🎉 TEST PASSED: XGBoost bridge inference verified!");
    console.log("=======================================================\n");

    process.exit(0);
  } catch (err) {
    console.error("❌ INFERENCE TEST FAILED:");
    console.error(err.message);
    process.exit(1);
  }
}

runInferenceTest();
