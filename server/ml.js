// ForensiAI — Threat Analysis Engine with XGBoost ML Integration & Deterministic Fallback
// Strict data-driven policy: zero random/fabricated threat scores or synthetic alerts.

const THREAT_SIGNATURES = [
  { pattern: /brute.?force|failed.login|auth.fail|password.attempt/i, category: "Brute Force Attack", risk: "High", score: 85 },
  { pattern: /exfil|data.transfer|large.upload|outbound.spike/i, category: "Data Exfiltration", risk: "High", score: 90 },
  { pattern: /malware|trojan|ransomware|virus|payload/i, category: "Malware Activity", risk: "High", score: 92 },
  { pattern: /ddos|flood|syn.flood|udp.flood|amplification/i, category: "DDoS / Flood", risk: "High", score: 88 },
  { pattern: /lateral|pivot|internal.scan|smb|pass.the.hash/i, category: "Lateral Movement", risk: "High", score: 82 },
  { pattern: /sql.inject|xss|rce|command.inject|exploit/i, category: "Web Exploit Attempt", risk: "High", score: 90 },
  { pattern: /scan|probe|nmap|sweep/i, category: "Port Scan", risk: "Medium", score: 62 },
  { pattern: /phish|spoof|impersonat|social.engineer/i, category: "Phishing / Spoofing", risk: "Medium", score: 65 },
  { pattern: /recon|fingerprint|banner.grab|os.detect/i, category: "Reconnaissance", risk: "Medium", score: 55 },
  { pattern: /dns.tunnel|covert.channel|steganograph|encoded/i, category: "Covert Channel", risk: "Medium", score: 68 },
  { pattern: /benign|normal|allow|permit|established|accept/i, category: "Normal Traffic", risk: "Low", score: 0 },
];

/**
 * Extracts the source / ground-truth dataset label from a packet object.
 */
export const extractSourceLabel = (packet) => {
  if (!packet || typeof packet !== "object") return null;
  const direct =
    packet.Label ??
    packet.label ??
    packet.LABEL ??
    packet.category ??
    packet.Category ??
    packet.threat_category ??
    packet.threatCategory ??
    packet.attack ??
    packet.Attack ??
    packet.class ??
    packet.Class ??
    packet.target ??
    packet.Target;
  if (direct !== undefined && direct !== null && String(direct).trim() !== "") {
    return String(direct).trim();
  }
  const keys = Object.keys(packet);
  for (const key of keys) {
    const k = key.toLowerCase().trim().replace(/[-_\s]/g, "");
    if (
      k === "label" ||
      k === "category" ||
      k === "threatcategory" ||
      k === "attack" ||
      k === "class" ||
      k === "target"
    ) {
      const val = packet[key];
      if (val !== undefined && val !== null && String(val).trim() !== "") {
        return String(val).trim();
      }
    }
  }
  return null;
};

/**
 * Extracts the model-predicted attack subtype if present on the packet.
 */
export const extractPredictedAttackType = (packet) => {
  if (!packet || typeof packet !== "object") return null;
  const direct =
    packet.mlAttackType ?? packet.ml_attack_type ?? packet.attackType ?? packet.attack_type;
  if (direct !== undefined && direct !== null && String(direct).trim() !== "") {
    return String(direct).trim();
  }
  return null;
};

/**
 * Classifies a packet strictly from actual ML inference outputs (preferred)
 * or explicit deterministic signature labels when ML inference is unavailable.
 * Never introduces random noise or fabricated threat events.
 */
export const analyzePacket = (packet) => {
  const sourceLabel = extractSourceLabel(packet);
  const predictedAttackType = extractPredictedAttackType(packet);
  const mlPrediction = packet?.mlPrediction || packet?.ml_prediction || packet?.prediction_label;

  // 1. Primary Path: Real ML inference results produced by the Python ML bridge
  if (typeof packet?.mlAttackProbability === "number" && Number.isFinite(packet.mlAttackProbability)) {
    const mlScore = packet.mlAttackProbability * 100;
    let riskLevel = "Low";
    let action = "Logged";
    const isAttackPred = String(mlPrediction || "").toUpperCase() === "ATTACK";
    const isAnomaly = Boolean(packet.mlAnomaly);

    if (packet.mlRiskLevel) {
      const rlUpper = String(packet.mlRiskLevel).toUpperCase();
      if (rlUpper === "HIGH") {
        riskLevel = "High";
        action = "Mitigation Active";
      } else if (rlUpper === "MEDIUM") {
        riskLevel = "Medium";
        action = "Monitoring Escalated";
      } else {
        riskLevel = "Low";
        action = "Logged";
      }
    } else if (packet.mlAttackProbability >= 0.80 || (isAttackPred && isAnomaly)) {
      riskLevel = "High";
      action = "Mitigation Active";
    } else if (packet.mlAttackProbability >= 0.50 || isAnomaly) {
      riskLevel = "Medium";
      action = "Monitoring Escalated";
    }

    const isThreat = riskLevel === "High" || riskLevel === "Medium" || isAttackPred || isAnomaly;

    let category = sourceLabel || (isThreat ? "Anomaly Traffic" : "Normal Traffic");
    if (predictedAttackType && String(predictedAttackType).toUpperCase() !== "BENIGN") {
      category = predictedAttackType;
    } else if (
      category.toUpperCase() === "BENIGN" ||
      category.toUpperCase() === "NORMAL" ||
      category.toUpperCase() === "NORMAL TRAFFIC"
    ) {
      category = isThreat ? "Anomaly Traffic" : "Normal Traffic";
    }

    return {
      category,
      sourceLabel,
      riskLevel,
      action,
      threatScore: parseFloat(mlScore.toFixed(2)),
      anomaly: isAnomaly,
      anomalyLabel: packet.mlAnomalyLabel || (isAnomaly ? "YES" : "NO"),
      model: packet.mlModel || "Combined XGBoost + Isolation Forest",
      attackType: predictedAttackType || (isAttackPred ? "Unknown Attack" : "BENIGN"),
      isThreat,
      mlClassified: true,
    };
  }

  // 2. Deterministic Fallback Path (no Math.random, no fabricated noise)
  //    Only classifies as a threat if explicit attack indicators exist in the record.
  const textToScan = [sourceLabel, packet?.action, packet?.details, packet?.description]
    .filter(Boolean)
    .join(" ");

  for (const sig of THREAT_SIGNATURES) {
    if (sig.pattern.test(textToScan)) {
      const isThreat = sig.risk === "High" || sig.risk === "Medium";
      return {
        category: sig.category,
        sourceLabel,
        riskLevel: sig.risk,
        action: sig.risk === "High" ? "Mitigation Active" : sig.risk === "Medium" ? "Monitoring Escalated" : "Logged",
        threatScore: sig.score,
        anomaly: false,
        anomalyLabel: "NO",
        model: "Deterministic Signature Fallback (ML Unavailable)",
        attackType: isThreat ? sig.category : "BENIGN",
        isThreat,
        mlClassified: false,
      };
    }
  }

  // Unclassified / benign without ML output: NEVER fabricate a threat
  return {
    category: sourceLabel || "Normal Traffic",
    sourceLabel,
    riskLevel: "Low",
    action: "Logged",
    threatScore: 0,
    anomaly: false,
    anomalyLabel: "NO",
    model: "Unclassified (No ML Output)",
    attackType: "BENIGN",
    isThreat: false,
    mlClassified: false,
  };
};
