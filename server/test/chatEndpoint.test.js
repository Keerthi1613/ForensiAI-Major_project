import http from "http";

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
console.log("  FORENSIAI - AI ANALYST CHAT ENDPOINT TEST SUITE");
console.log("========================================================\n");

function postChat(payload) {
  return new Promise((resolve, reject) => {
    const data = JSON.stringify(payload);
    const req = http.request(
      {
        hostname: "localhost",
        port: 8080,
        path: "/api/chat",
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(data)
        },
        timeout: 30000
      },
      (res) => {
        let body = "";
        res.on("data", (chunk) => (body += chunk));
        res.on("end", () => {
          try {
            resolve({ status: res.statusCode, data: JSON.parse(body) });
          } catch (e) {
            resolve({ status: res.statusCode, raw: body });
          }
        });
      }
    );

    req.on("error", (err) => reject(err));
    req.on("timeout", () => {
      req.destroy();
      reject(new Error("Request timed out"));
    });
    req.write(data);
    req.end();
  });
}

async function runChatTests() {
  try {
    // Test 1: Validation - missing message payload
    console.log("▶ Running Test 1: Message Payload Validation (Missing Message)...");
    const resEmpty = await postChat({});
    assert(resEmpty.status === 400, "Missing message returns HTTP 400");
    assert(resEmpty.data?.error === "Message string required", "Returns error: Message string required");

    // Test 2: Validation - non-string message
    console.log("\n▶ Running Test 2: Message Payload Validation (Non-string)...");
    const resNonString = await postChat({ message: 12345 });
    assert(resNonString.status === 400, "Non-string message returns HTTP 400");

    // Test 3: Investigation Summary Query
    console.log("\n▶ Running Test 3: Standard Query ('Summarize findings')...");
    const resSummary = await postChat({ message: "Summarize findings" });
    assert(resSummary.status === 200, "Summary query returns HTTP 200");
    assert(typeof resSummary.data?.response === "string" && resSummary.data.response.length > 0, "Response is non-empty string");
    assert(resSummary.data?.source === "ollama" || resSummary.data?.source === "rule_engine", "Source is ollama or rule_engine");
    if (resSummary.data?.source === "ollama") {
      assert(typeof resSummary.data?.model === "string", "Ollama source declares model name");
    }

    // Test 4: High Risk Events Query
    console.log("\n▶ Running Test 4: High Risk Query ('Show high risk events')...");
    const resHigh = await postChat({ message: "Show high risk events" });
    assert(resHigh.status === 200, "High risk query returns HTTP 200");
    assert(typeof resHigh.data?.response === "string", "Returns high risk findings");

    // Test 5: Mitigation Playbook Query
    console.log("\n▶ Running Test 5: Mitigation Query ('Recommend mitigation steps')...");
    const resMitigate = await postChat({ message: "Recommend mitigation steps" });
    assert(resMitigate.status === 200, "Mitigation query returns HTTP 200");
    assert(typeof resMitigate.data?.response === "string", "Returns playbook guidance");

    // Test 6: Security and Disclosure Sanity Check
    console.log("\n▶ Running Test 6: Security & Disclosure Check...");
    const respText = (resSummary.data?.response || "") + (resMitigate.data?.response || "");
    assert(!respText.includes("cyber_stealth_secret"), "Does not leak internal JWT secrets");
    assert(!respText.includes("forensiai.db"), "Does not leak internal filesystem DB path");

    console.log("\n========================================================");
    console.log(`  CHAT TESTS COMPLETE: ${passedTests} / ${totalTests} PASSED`);
    console.log("========================================================\n");
  } catch (err) {
    console.error("❌ Chat Test Execution Error:", err.message);
    process.exit(1);
  }
}

runChatTests();
