import React from "react";
import { useNavigate } from "react-router-dom";
import {
  FiShield,
  FiActivity,
  FiHardDrive,
  FiCpu,
  FiFileText,
  FiMessageSquare,
  FiArrowRight,
  FiClock,
  FiCheckCircle,
  FiLayers,
  FiSearch,
  FiHelpCircle,
  FiTerminal,
  FiTrendingUp
} from "react-icons/fi";

export default function WelcomePage() {
  const navigate = useNavigate();

  const corePillars = [
    {
      title: "What is ForensiAI?",
      desc: "ForensiAI is an intelligent cyber forensics lab designed to help security analysts, incident responders, and students examine network communications. It turns raw, complex network logs into clear, actionable security insights.",
      icon: FiShield,
      highlight: "AI-Assisted Triage"
    },
    {
      title: "Why Network Forensics?",
      desc: "Whenever devices communicate across networks, they generate flow telemetry—records of source, destination, packet counts, and timings. ForensiAI analyzes these flows to spot hidden attacks and abnormal behaviors.",
      icon: FiSearch,
      highlight: "Flow Telemetry"
    },
    {
      title: "How Does AI Help?",
      desc: "Instead of manually reading thousands of lines of logs, ForensiAI pairs XGBoost classification with Isolation Forest anomaly detection to automatically surface high-risk events and explain why they are anomalous.",
      icon: FiCpu,
      highlight: "Dual-Engine ML"
    }
  ];

  const workflowCards = [
    {
      step: "01",
      title: "Data Ingestion",
      summary: "Upload raw network flow CSV files or explore loaded benchmark datasets.",
      detail: "Validates headers, scans for corrupt records, and calculates streaming statistics before storing securely.",
      route: "/ingest",
      icon: FiHardDrive,
      action: "Explore Ingestion"
    },
    {
      step: "02",
      title: "Threat Events & Triage",
      summary: "View automated threat labels, risk levels, and suspicious connection flags.",
      detail: "Categorizes network traffic into Benign, DDoS, PortScan, Brute Force, and other attack vectors with confidence metrics.",
      route: "/incidents",
      icon: FiActivity,
      action: "View Threat Events"
    },
    {
      step: "03",
      title: "Incident Investigation & Timeline",
      summary: "Reconstruct the attack timeline and inspect feature attributions.",
      detail: "Understand the sequence of events and see which flow metrics (like packet burst rates or flag patterns) triggered the AI alert.",
      route: "/investigation",
      icon: FiClock,
      action: "Inspect Timeline"
    },
    {
      step: "04",
      title: "Interactive AI Analyst",
      summary: "Chat with a local security analyst assistant powered by Ollama.",
      detail: "Ask questions about suspicious IPs, attack terminology, recommended firewall rules, or incident response steps.",
      route: "/chatbot",
      icon: FiMessageSquare,
      action: "Chat with AI Analyst"
    },
    {
      step: "05",
      title: "Forensic Audit Reports",
      summary: "Generate tamper-evident, comprehensive PDF incident reports.",
      detail: "Export structured case dossiers with executive summaries, technical IOCs, provenance metadata, and forensic evidence tables.",
      route: "/reports",
      icon: FiFileText,
      action: "Generate Reports"
    }
  ];

  const glossaryItems = [
    {
      term: "Network Flow",
      definition: "A summary of communication between two computers (source IP and destination IP) over a specific protocol and port during a given time period."
    },
    {
      term: "Isolation Forest Score",
      definition: "An anomaly detection metric measuring how abnormal a flow looks compared to baseline normal behavior. Scores close to 1.0 indicate high deviation."
    },
    {
      term: "XGBoost Classification",
      definition: "A gradient-boosted decision tree algorithm trained on forensic features to predict specific threat categories like DDoS, Infiltration, or Botnet."
    },
    {
      term: "Explainability (SHAP)",
      definition: "Attribution values that show which individual network parameters pushed the machine learning model toward its prediction."
    }
  ];

  return (
    <div className="space-y-8 animate-fade-in pb-16">
      {/* Hero Welcome Banner */}
      <div className="soc-card p-6 md:p-8 border-l-4 border-l-primary bg-surface relative overflow-hidden">
        <div className="max-w-3xl space-y-3">
          <div className="flex items-center gap-2">
            <span className="badge badge-success">ForensiAI v1.0</span>
            <span className="text-xs font-mono text-text-secondary">Beginner-Friendly SOC & Forensics Portal</span>
          </div>
          <h1 className="text-3xl font-bold tracking-tight text-text-primary">
            Welcome to ForensiAI
          </h1>
          <p className="text-sm md:text-base text-text-secondary leading-relaxed">
            Your interactive command center for investigating network security incidents using explainable AI.
            Whether you are evaluating benchmark datasets, conducting forensic triage, or learning how security telemetry works,
            ForensiAI guides you through every step of the investigation pipeline.
          </p>

          <div className="pt-3 flex flex-wrap gap-3">
            <button
              onClick={() => navigate("/dashboard")}
              className="btn-primary flex items-center gap-2 text-xs py-2.5 px-4"
            >
              <FiTrendingUp size={15} />
              <span>Open Live Dashboard</span>
            </button>
            <button
              onClick={() => navigate("/ingest")}
              className="btn-outline flex items-center gap-2 text-xs py-2.5 px-4"
            >
              <FiHardDrive size={15} />
              <span>Data Ingestion</span>
            </button>
            <button
              onClick={() => navigate("/incidents")}
              className="btn-outline flex items-center gap-2 text-xs py-2.5 px-4"
            >
              <FiActivity size={15} />
              <span>Review Threats</span>
            </button>
          </div>
        </div>
      </div>

      {/* 3 Core Conceptual Pillars */}
      <div>
        <div className="mb-3">
          <h2 className="text-base font-bold text-text-primary">Understanding the Basics</h2>
          <p className="text-xs text-text-secondary">Key concepts that make ForensiAI intuitive and reliable</p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {corePillars.map((pillar, idx) => {
            const Icon = pillar.icon;
            return (
              <div key={idx} className="soc-card p-5 flex flex-col justify-between hover:border-primary/40 transition-all">
                <div>
                  <div className="flex justify-between items-start mb-3">
                    <div className="p-2.5 rounded bg-elevated text-primary">
                      <Icon size={20} />
                    </div>
                    <span className="label-mono text-primary bg-primary/10 px-2 py-0.5 rounded">
                      {pillar.highlight}
                    </span>
                  </div>
                  <h3 className="text-sm font-bold text-text-primary mb-2">
                    {pillar.title}
                  </h3>
                  <p className="text-xs text-text-secondary leading-relaxed">
                    {pillar.desc}
                  </p>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Guided 5-Step Workflow Section */}
      <div>
        <div className="flex justify-between items-end mb-3">
          <div>
            <h2 className="text-base font-bold text-text-primary">Investigation Pipeline Guide</h2>
            <p className="text-xs text-text-secondary">
              Step-by-step walkthrough of how data moves through ForensiAI
            </p>
          </div>
          <span className="text-xs font-mono text-text-muted hidden sm:inline">5-Stage System</span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {workflowCards.map((card) => {
            const Icon = card.icon;
            return (
              <div
                key={card.step}
                className="soc-card p-5 flex flex-col justify-between hover:border-primary/50 hover:shadow-sm transition-all group"
              >
                <div>
                  <div className="flex items-center justify-between mb-3">
                    <span className="font-mono text-xs font-bold text-primary px-2 py-0.5 rounded bg-primary/10">
                      Step {card.step}
                    </span>
                    <Icon size={18} className="text-text-muted group-hover:text-primary transition-colors" />
                  </div>
                  <h3 className="text-sm font-bold text-text-primary mb-1 group-hover:text-primary transition-colors">
                    {card.title}
                  </h3>
                  <p className="text-xs font-medium text-text-primary mb-2">
                    {card.summary}
                  </p>
                  <p className="text-xs text-text-secondary leading-relaxed">
                    {card.detail}
                  </p>
                </div>

                <div className="mt-4 pt-3 border-t border-divider flex items-center justify-between">
                  <button
                    onClick={() => navigate(card.route)}
                    className="text-xs font-mono font-semibold text-primary group-hover:underline flex items-center gap-1.5"
                  >
                    <span>{card.action}</span>
                    <FiArrowRight size={13} className="group-hover:translate-x-1 transition-transform" />
                  </button>
                </div>
              </div>
            );
          })}

          {/* Quick Start Card */}
          <div className="soc-card p-5 bg-elevated/50 border-dashed flex flex-col justify-between">
            <div>
              <div className="flex items-center gap-2 mb-3">
                <FiHelpCircle className="text-primary" size={18} />
                <span className="label-mono text-primary">Need Help Starting?</span>
              </div>
              <h3 className="text-sm font-bold text-text-primary mb-2">First Time User Tip</h3>
              <p className="text-xs text-text-secondary leading-relaxed">
                If you are just getting started, open the <strong className="text-text-primary">Data Ingestion</strong> tab to verify that flows are loaded into the database, or head directly to the <strong className="text-text-primary">Live Dashboard</strong> to view current telemetry statistics and charts.
              </p>
            </div>
            <div className="mt-4 pt-3 border-t border-divider">
              <button
                onClick={() => navigate("/dashboard")}
                className="btn-primary w-full text-xs py-2 text-center justify-center flex items-center gap-2"
              >
                <span>Jump to Live Dashboard</span>
                <FiArrowRight size={14} />
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* Quick Reference Glossary */}
      <div className="soc-card p-6">
        <div className="flex items-center gap-2 mb-4">
          <FiTerminal className="text-primary" size={18} />
          <h2 className="text-sm font-bold text-text-primary uppercase tracking-wider font-mono">
            Forensic Glossary & Common Terms
          </h2>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {glossaryItems.map((item, idx) => (
            <div key={idx} className="p-3.5 rounded bg-elevated border border-divider">
              <div className="text-xs font-bold text-text-primary font-mono mb-1">
                {item.term}
              </div>
              <div className="text-xs text-text-secondary leading-relaxed">
                {item.definition}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Transparent Model Disclaimer */}
      <div className="soc-card p-4 bg-elevated/70 border-l-4 border-l-amber-500 border border-divider flex flex-col md:flex-row items-start md:items-center justify-between gap-4 text-xs text-text-secondary">
        <div className="flex items-start gap-3">
          <FiShield size={20} className="text-amber-600 shrink-0 mt-0.5" />
          <div>
            <span className="font-semibold text-text-primary">Academic & Benchmark Telemetry Disclosure: </span>
            All database telemetry and classifications shown in ForensiAI originate from offline academic research datasets (e.g., CSE-CIC-IDS2018, UNSW-NB15) or synthetic test captures. Classifications and anomaly scores reflect automated machine learning model inferences designed for educational and forensic demonstration workflows—not confirmed live production breaches.
          </div>
        </div>
      </div>
    </div>
  );
}
