import { inspectModels } from "../mlBridge.js";
import path from "path";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const projectRoot = path.resolve(__dirname, "..", "..");

async function runModelLoadingTest() {
  console.log("\n=======================================================");
  console.log("🧪 ForensiAI ML Model Artifact Loading Verification Test");
  console.log("=======================================================\n");

  const expectedBinaryPath = path.join(projectRoot, "ml", "models", "xgboost_forensiai_binary.joblib");
  const expectedPrepPath = path.join(projectRoot, "ml", "models", "xgboost_forensiai_multiday_preprocessing.joblib");

  console.log(`1. Target Model File Paths:`);
  console.log(`   - Binary Model: ${expectedBinaryPath}`);
  console.log(`   - Preprocessing Artifact: ${expectedPrepPath}\n`);

  try {
    console.log("2. Invoking Python ML Bridge to load models...");
    const modelInfo = await inspectModels();

    console.log("✅ ML Bridge successfully communicated with Python engine & loaded model artifacts!\n");

    console.log("=======================================================");
    console.log("📊 MODEL INSPECTION REPORT");
    console.log("=======================================================");
    
    const binary = modelInfo.binary_model;
    const prep = modelInfo.preprocessing;

    console.log(`\n🤖 Binary Model Summary:`);
    console.log(`   • Model Type         : ${binary.model_type}`);
    console.log(`   • Number of Features : ${binary.n_features}`);
    console.log(`   • Number of Classes  : ${binary.n_classes}`);
    console.log(`   • Target Classes     : ${JSON.stringify(binary.classes)}`);
    console.log(`   • Feature Names (${binary.feature_names.length}) :`);
    binary.feature_names.forEach((name, idx) => {
      console.log(`      [${String(idx + 1).padStart(2, '0')}] ${name}`);
    });

    console.log(`\n⚙️ Preprocessing Artifact Summary:`);
    console.log(`   • Object Type        : ${prep.object_type}`);
    console.log(`   • Number of Features : ${prep.n_features}`);
    console.log(`   • Medians Count      : ${prep.medians_count}`);

    console.log("\n=======================================================");
    console.log("🎉 TEST PASSED: Trained XGBoost model is fully loadable!");
    console.log("=======================================================\n");

    process.exit(0);
  } catch (err) {
    console.error("❌ TEST FAILED: Unable to load model artifacts.");
    console.error(err.message);
    process.exit(1);
  }
}

runModelLoadingTest();
