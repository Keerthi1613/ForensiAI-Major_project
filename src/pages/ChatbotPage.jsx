import React, { useState, useRef, useEffect } from "react";
import { FiSend, FiCpu, FiUser, FiZap } from "react-icons/fi";
import { chatWithAI } from "../services/api.js";

export default function ChatbotPage() {
  const [messages, setMessages] = useState([
    { id: 1, role: "assistant", content: "System Online. I am the ForensiAI Incident Analyst. How can I assist with your investigation today?" }
  ]);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const endRef = useRef(null);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages]);

  const handleSend = async (e) => {
    e.preventDefault();
    if (!input.trim() || loading) return;

    const userMsg = { id: Date.now(), role: "user", content: input };
    setMessages(prev => [...prev, userMsg]);
    setInput("");
    setLoading(true);

    try {
      const data = await chatWithAI(input);
      setMessages(prev => [...prev, {
        id: Date.now() + 1,
        role: "assistant",
        content: data.response,
        source: data.source,
        model: data.model
      }]);
    } catch (err) {
      setMessages(prev => [...prev, { id: Date.now() + 1, role: "assistant", content: "Error: Investigation assistant link interrupted. Please check SOC connectivity." }]);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="h-[calc(100vh-140px)] flex flex-col max-w-5xl mx-auto animate-fade-in">
      <div className="flex items-center justify-between mb-6">
        <div>
          <h1 className="text-2xl font-bold text-text-primary tracking-tight">AI Analyst</h1>
          <p className="text-xs text-text-secondary mt-1">AI-assisted threat correlation powered by Local Ollama Llama 3.2 with rule fallback.</p>
        </div>
        <div className="flex items-center gap-2 text-xs font-mono font-bold text-primary uppercase tracking-wider bg-primary/10 px-3 py-1.5 rounded-sm border border-primary/20">
          <FiZap /> Ollama Llama 3.2 (Local)
        </div>
      </div>

      {/* Chat Container */}
      <div className="flex-1 soc-card mb-6 overflow-hidden flex flex-col p-0 bg-surface">
        <div className="flex-1 overflow-y-auto p-6 space-y-5">
          {messages.map((msg) => (
            <div key={msg.id} className={`flex ${msg.role === 'user' ? 'justify-end' : 'justify-start'}`}>
              <div className={`flex gap-3 max-w-[85%] ${msg.role === 'user' ? 'flex-row-reverse' : ''}`}>
                <div className={`h-9 w-9 rounded-sm shrink-0 flex items-center justify-center border ${
                  msg.role === 'assistant' ? 'bg-primary/10 border-primary/20 text-primary' : 'bg-elevated border-divider text-text-secondary'
                }`}>
                  {msg.role === 'assistant' ? <FiCpu size={18} /> : <FiUser size={18} />}
                </div>
                <div className={`p-4 rounded-lg text-sm leading-relaxed ${
                  msg.role === 'assistant' 
                    ? 'bg-elevated border border-divider text-text-primary shadow-xs rounded-tl-none whitespace-pre-line' 
                    : 'bg-primary text-white rounded-tr-none shadow-xs whitespace-pre-line'
                }`}>
                  {msg.content}
                  {msg.source === "ollama" && (
                    <div className="mt-2.5 pt-2 border-t border-divider/60 text-[0.7rem] text-emerald-600 font-mono flex items-center gap-1.5 font-semibold">
                      <span className="h-1.5 w-1.5 rounded-full bg-emerald-600"></span>
                      Local Ollama Model ({msg.model || "llama3.2:1b"})
                    </div>
                  )}
                  {msg.source === "rule_engine" && (
                    <div className="mt-2.5 pt-2 border-t border-divider/60 text-[0.7rem] text-text-muted font-mono flex items-center gap-1.5">
                      Deterministic SOC Fallback Playbook
                    </div>
                  )}
                </div>
              </div>
            </div>
          ))}
          {loading && (
            <div className="flex justify-start">
              <div className="flex gap-3 max-w-[80%]">
                <div className="h-9 w-9 rounded-sm bg-primary/10 border border-primary/20 text-primary flex items-center justify-center">
                  <FiCpu size={18} className="animate-spin" />
                </div>
                <div className="p-3 bg-elevated border border-divider text-text-secondary rounded-lg rounded-tl-none italic text-xs font-mono uppercase tracking-wider">
                  Analyzing Telemetry Buffer...
                </div>
              </div>
            </div>
          )}
          <div ref={endRef} />
        </div>

        {/* Input Bar */}
        <form onSubmit={handleSend} className="p-4 bg-surface border-t border-divider">
          <div className="relative flex items-center">
            <input
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Query the AI Analyst (e.g. 'Summarize findings', 'Show high risk events')..."
              className="w-full bg-elevated/70 border border-divider rounded-sm pl-4 pr-14 py-3 text-sm text-text-primary placeholder:text-text-muted outline-none focus:border-primary focus:bg-surface transition-all"
              disabled={loading}
            />
            <button
              type="submit"
              disabled={!input.trim() || loading}
              className="absolute right-2 h-9 w-9 bg-primary text-white rounded-sm flex items-center justify-center hover:bg-primary-hover transition-all disabled:opacity-40"
            >
              <FiSend size={16} />
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
