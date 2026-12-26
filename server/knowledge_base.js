const knowledgeBase = {
  phishing: {
    technique: "Phishing",
    description: "Suspicious communication designed to trick users into revealing information or opening malicious content.",
    mitigation: [
      "Verify the sender and source of the communication.",
      "Avoid opening suspicious links or attachments.",
      "Enable multi-factor authentication.",
      "Report suspected phishing activity to the security team."
    ]
  },

  malware: {
    technique: "Malware",
    description: "Malicious software detected or suspected on a system.",
    mitigation: [
      "Isolate the affected system.",
      "Run an approved security scan.",
      "Preserve relevant evidence and logs.",
      "Remove the malware after investigation."
    ]
  },

  ransomware: {
    technique: "Ransomware",
    description: "Malicious activity involving encryption or attempted encryption of files for extortion.",
    mitigation: [
      "Isolate affected systems from the network.",
      "Preserve forensic evidence.",
      "Identify the initial entry point.",
      "Restore systems from known-good backups after investigation."
    ]
  },

  credential: {
    technique: "Credential Attack",
    description: "Activity involving suspected theft, misuse, or attempted compromise of user credentials.",
    mitigation: [
      "Reset affected credentials.",
      "Enable multi-factor authentication.",
      "Review authentication logs.",
      "Check for unauthorized access."
    ]
  },

  network: {
    technique: "Network Intrusion",
    description: "Suspicious activity indicating possible unauthorized access or movement across a network.",
    mitigation: [
      "Review network and firewall logs.",
      "Isolate suspicious systems.",
      "Block confirmed malicious connections.",
      "Investigate affected accounts and devices."
    ]
  },

  dos: {
    technique: "Denial of Service (DoS / DDoS)",
    description: "High-volume packet flood targeting network perimeter or service availability.",
    mitigation: [
      "Deploy border router rate-limiting on incoming flood traffic.",
      "Engage upstream cloud scrubbing and CDN anti-DDoS protections.",
      "Implement ephemeral SYN-cookies and connection drop filters.",
      "Blackhole confirmed volumetric amplification source IPs at edge."
    ]
  },

  web_attack: {
    technique: "Exploit Public-Facing Application",
    description: "Malicious payloads targeting web application vulnerabilities or web-facing APIs.",
    mitigation: [
      "Deploy web application firewall (WAF) filtering rules.",
      "Sanitize inputs and enforce parameterized queries.",
      "Review web server access and error logs for injection payloads.",
      "Patch vulnerable web endpoints and update libraries."
    ]
  },

  baseline: {
    technique: "Benign Network Telemetry",
    description: "Standard operational traffic within baseline behavioral norms.",
    mitigation: [
      "Preserve baseline telemetry for normal traffic profiling.",
      "Maintain continuous passive monitoring of communication sockets.",
      "Verify system health and baseline traffic patterns regularly.",
      "No remediation action required for validated benign telemetry."
    ]
  },

  default: {
    technique: "General Security Incident",
    description: "Security incident requiring further investigation and analysis.",
    mitigation: [
      "Preserve relevant logs and evidence.",
      "Identify affected systems and accounts.",
      "Review the incident timeline.",
      "Follow standard SOC incident-response procedures."
    ]
  }
};

export function getKnowledgeForIncident(category = "", message = "") {
  const text = `${category} ${message}`.toLowerCase();

  if (text.includes("benign") || text.includes("normal")) {
    return knowledgeBase.baseline;
  }

  if (
    text.includes("port_scan") ||
    text.includes("scan") ||
    text.includes("probe") ||
    text.includes("recon")
  ) {
    return knowledgeBase.network;
  }

  if (
    text.includes("brute") ||
    text.includes("credential") ||
    text.includes("password") ||
    text.includes("login")
  ) {
    return knowledgeBase.credential;
  }

  if (
    text.includes("web") ||
    text.includes("sqli") ||
    text.includes("xss") ||
    text.includes("injection")
  ) {
    return knowledgeBase.web_attack;
  }

  if (
    text.includes("dos") ||
    text.includes("ddos") ||
    text.includes("flood") ||
    text.includes("denial")
  ) {
    return knowledgeBase.dos;
  }

  if (text.includes("phish")) {
    return knowledgeBase.phishing;
  }

  if (text.includes("ransom")) {
    return knowledgeBase.ransomware;
  }

  if (text.includes("malware") || text.includes("virus") || text.includes("trojan")) {
    return knowledgeBase.malware;
  }

  if (
    text.includes("network") ||
    text.includes("intrusion")
  ) {
    return knowledgeBase.network;
  }

  return knowledgeBase.default;
}

const mitreKnowledgeMap = [
  { keywords: ["port_scan", "port scan", "portscan"], id: "T1046", name: "Network Service Discovery" },
  { keywords: ["dos_simulation", "dos", "denial of service", "ddos"], id: "T1498", name: "Network Denial of Service" },
  { keywords: ["brute_force", "brute force", "bruteforce"], id: "T1110", name: "Brute Force" },
  { keywords: ["web_attack_simulation", "web attack", "web_attack", "sqli", "xss", "sql injection"], id: "T1190", name: "Exploit Public-Facing Application" },
  { keywords: ["phish", "phishing"], id: "T1566", name: "Phishing" },
  { keywords: ["ransomware", "ransom"], id: "T1486", name: "Data Encrypted for Impact" },
  { keywords: ["malware", "virus", "trojan"], id: "T1204", name: "User Execution" }
];


export function getMitreForIncident(category = "", message = "", riskLevel = "") {
  const normRisk = String(riskLevel || "").toLowerCase();
  const text = `${category} ${message}`.toLowerCase();

  if (
    normRisk === "low" ||
    normRisk === "benign" ||
    text.includes("benign") ||
    text.includes("normal")
  ) {
    return null;
  }

  for (const entry of mitreKnowledgeMap) {
    if (entry.keywords.some(kw => text.includes(kw))) {
      return { id: entry.id, name: entry.name };
    }
  }

  return null;
}