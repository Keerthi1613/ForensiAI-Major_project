import React, { useState, useRef, useEffect } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import {
  FiMessageSquare,
  FiX,
  FiMinus,
  FiSend,
  FiCpu,
  FiUser,
  FiZap,
  FiExternalLink,
  FiMaximize2
} from "react-icons/fi";
import { chatWithAI } from "../services/api.js";

const QUICK_PROMPTS = [
  "Summarize findings",
  "Show high risk events",
  "Recommend mitigation steps"
];

export default function FloatingChatbot() {
  const location = useLocation();
  const navigate = useNavigate();

  const [isOpen, setIsOpen] = useState(false);
  const [isMinimized, setIsMinimized] = useState(false);
  const [messages, setMessages] = useState([
    {
      id: 1,
      role: "assistant",
      content: "System Online. I am the ForensiAI Incident Analyst. How can I assist with your investigation today?"
    }
  ]);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  const messagesEndRef = useRef(null);
  const inputRef = useRef(null);

  // Automatically hide floating launcher on the dedicated full-screen /chatbot page to avoid duplicate widgets
  const isOnChatbotPage = location.pathname === "/chatbot";

  useEffect(() => {
    if (isOpen && !isMinimized) {
      messagesEndRef.current?.scrollIntoView({ behavior: "smooth" });
    }
  }, [messages, isOpen, isMinimized, loading]);

  useEffect(() => {
    if (isOpen && !isMinimized && inputRef.current) {
      inputRef.current.focus();
    }
  }, [isOpen, isMinimized]);

  if (isOnChatbotPage) {
    return null;
  }

  const handleSend = async (messageText) => {
    const textToSend = typeof messageText === "string" ? messageText : input;
    const trimmed = textToSend.trim();
    if (!trimmed || loading) return;

    const userMessage = {
      id: Date.now(),
      role: "user",
      content: trimmed
    };

    setMessages((prev) => [...prev, userMessage]);
    setInput("");
    setError(null);
    setLoading(true);

    try {
      const data = await chatWithAI(trimmed);
      const assistantMessage = {
        id: Date.now() + 1,
        role: "assistant",
        content: data.response || "Investigation stream completed with empty response.",
        source: data.source,
        model: data.model
      };
      setMessages((prev) => [...prev, assistantMessage]);
    } catch (err) {
      console.error("Chatbot request failed:", err);
      setError("Investigation assistant link interrupted. Please check SOC connectivity or local Ollama status.");
      setMessages((prev) => [
        ...prev,
        {
          id: Date.now() + 1,
          role: "assistant",
          content: "⚠️ Investigation assistant link interrupted. Failed to reach the AI Analyst service. Please check local connectivity and retry.",
          isError: true
        }
      ]);
    } finally {
      setLoading(false);
    }
  };

  const handleKeyDown = (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      handleSend();
    }
  };

  const handleOpenFullPage = () => {
    setIsOpen(false);
    navigate("/chatbot");
  };

  return (
    <aside
      className="fixed bottom-6 right-6 z-50 pointer-events-auto"
      aria-label="ForensiAI Floating Assistant"
    >
      {/* 1. Closed Launcher Button */}
      {!isOpen && (
        <button
          onClick={() => {
            setIsOpen(true);
            setIsMinimized(false);
          }}
          className="group flex items-center gap-2.5 px-4 py-3 bg-primary hover:bg-primary/90 text-white rounded-DEFAULT shadow-lg transition-all transform hover:-translate-y-0.5 active:translate-y-0 focus:outline-none focus:ring-2 focus:ring-primary focus:ring-offset-2"
          aria-expanded={false}
          aria-label="Open ForensiAI Analyst Chatbot"
        >
          <div className="relative">
            <FiCpu size={18} className="animate-pulse" />
            <span className="absolute -top-1 -right-1 h-2 w-2 rounded-full bg-emerald-400 ring-1 ring-white" />
          </div>
          <span className="font-mono text-xs font-bold uppercase tracking-wider">
            AI Analyst
          </span>
        </button>
      )}

      {/* 2. Minimized Header Badge */}
      {isOpen && isMinimized && (
        <div className="flex items-center gap-2 px-4 py-2.5 bg-surface border border-divider rounded-DEFAULT shadow-lg">
          <div className="flex items-center gap-2">
            <span className="h-2 w-2 rounded-full bg-emerald-500 animate-pulse" />
            <span className="font-mono text-xs font-bold text-text-primary uppercase tracking-wider">
              AI Analyst
            </span>
          </div>
          <div className="flex items-center gap-1 border-l border-divider pl-2 ml-1">
            <button
              onClick={() => setIsMinimized(false)}
              className="p-1 hover:bg-elevated text-text-secondary hover:text-text-primary rounded-sm transition-colors"
              title="Restore chat window"
              aria-label="Restore chat window"
            >
              <FiMaximize2 size={13} />
            </button>
            <button
              onClick={() => setIsOpen(false)}
              className="p-1 hover:bg-elevated text-text-secondary hover:text-danger rounded-sm transition-colors"
              title="Close chat"
              aria-label="Close chat"
            >
              <FiX size={13} />
            </button>
          </div>
        </div>
      )}

      {/* 3. Expanded Chat Window */}
      {isOpen && !isMinimized && (
        <div
          role="dialog"
          aria-label="AI Analyst Conversation Panel"
          className="w-[92vw] sm:w-[410px] max-w-[430px] h-[520px] max-h-[82vh] flex flex-col rounded-DEFAULT border border-divider bg-surface shadow-2xl overflow-hidden animate-fade-in"
        >
          {/* Header */}
          <div className="h-[48px] px-4 bg-elevated border-b border-divider flex items-center justify-between shrink-0 select-none">
            <div className="flex items-center gap-2.5 overflow-hidden">
              <div className="p-1.5 rounded-sm bg-primary/10 text-primary shrink-0 border border-primary/20">
                <FiCpu size={15} />
              </div>
              <div className="truncate">
                <div className="text-xs font-bold text-text-primary tracking-tight font-mono flex items-center gap-1.5">
                  <span>AI ANALYST</span>
                  <span className="h-1.5 w-1.5 rounded-full bg-success" />
                </div>
                <div className="text-[0.62rem] text-text-muted truncate">
                  Ollama Llama 3.2 • Deterministic Fallback
                </div>
              </div>
            </div>

            <div className="flex items-center gap-1 text-text-secondary">
              <button
                onClick={handleOpenFullPage}
                className="p-1.5 hover:bg-surface hover:text-primary rounded-sm transition-colors"
                title="Open full-page AI Analyst"
                aria-label="Open full-page AI Analyst"
              >
                <FiExternalLink size={13} />
              </button>
              <button
                onClick={() => setIsMinimized(true)}
                className="p-1.5 hover:bg-surface hover:text-text-primary rounded-sm transition-colors"
                title="Minimize chat"
                aria-label="Minimize chat window"
              >
                <FiMinus size={14} />
              </button>
              <button
                onClick={() => setIsOpen(false)}
                className="p-1.5 hover:bg-surface hover:text-danger rounded-sm transition-colors"
                title="Close chat"
                aria-label="Close chat window"
              >
                <FiX size={14} />
              </button>
            </div>
          </div>

          {/* Quick Prompt Chips */}
          <div className="px-3 py-2 bg-background border-b border-divider/60 flex items-center gap-1.5 overflow-x-auto no-scrollbar shrink-0">
            {QUICK_PROMPTS.map((prompt, idx) => (
              <button
                key={idx}
                onClick={() => handleSend(prompt)}
                disabled={loading}
                className="whitespace-nowrap px-2.5 py-1 text-[0.65rem] font-mono font-medium rounded-sm bg-surface border border-divider hover:border-primary hover:text-primary transition-all disabled:opacity-50"
              >
                {prompt}
              </button>
            ))}
          </div>

          {/* Messages Area */}
          <div className="flex-1 overflow-y-auto p-4 space-y-3.5 bg-surface/50">
            {messages.map((msg) => {
              const isUser = msg.role === "user";
              return (
                <div
                  key={msg.id}
                  className={`flex ${isUser ? "justify-end" : "justify-start"}`}
                >
                  <div
                    className={`flex gap-2.5 max-w-[88%] ${
                      isUser ? "flex-row-reverse" : "flex-row"
                    }`}
                  >
                    <div
                      className={`h-7 w-7 rounded-sm shrink-0 flex items-center justify-center border text-xs ${
                        isUser
                          ? "bg-elevated border-divider text-text-secondary"
                          : msg.isError
                          ? "bg-danger/10 border-danger/20 text-danger"
                          : "bg-primary/10 border-primary/20 text-primary"
                      }`}
                    >
                      {isUser ? <FiUser size={13} /> : <FiCpu size={13} />}
                    </div>

                    <div
                      className={`p-3 rounded-DEFAULT text-xs leading-relaxed ${
                        isUser
                          ? "bg-primary text-white rounded-tr-none shadow-xs whitespace-pre-line"
                          : msg.isError
                          ? "bg-danger/5 border border-danger/20 text-danger rounded-tl-none whitespace-pre-line"
                          : "bg-elevated border border-divider text-text-primary rounded-tl-none shadow-xs whitespace-pre-line"
                      }`}
                    >
                      <div>{msg.content}</div>

                      {/* Source attribution transparency */}
                      {msg.source === "ollama" && (
                        <div className="mt-2 pt-1.5 border-t border-divider/50 text-[0.62rem] text-success font-mono flex items-center gap-1 font-semibold">
                          <span className="h-1.5 w-1.5 rounded-full bg-success" />
                          Local Ollama ({msg.model || "llama3.2:1b"})
                        </div>
                      )}
                      {msg.source === "rule_engine" && (
                        <div className="mt-2 pt-1.5 border-t border-divider/50 text-[0.62rem] text-text-muted font-mono flex items-center gap-1">
                          Deterministic SOC Fallback Playbook
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              );
            })}

            {/* Loading Indicator */}
            {loading && (
              <div className="flex justify-start">
                <div className="flex gap-2.5 max-w-[85%]">
                  <div className="h-7 w-7 rounded-sm bg-primary/10 border border-primary/20 text-primary flex items-center justify-center shrink-0">
                    <FiCpu size={13} className="animate-spin" />
                  </div>
                  <div className="p-2.5 bg-elevated border border-divider text-text-secondary rounded-DEFAULT rounded-tl-none text-[0.7rem] font-mono uppercase tracking-wider flex items-center gap-2">
                    <span className="h-1.5 w-1.5 rounded-full bg-primary animate-ping" />
                    <span>Analyzing Telemetry Context...</span>
                  </div>
                </div>
              </div>
            )}

            <div ref={messagesEndRef} />
          </div>

          {/* Input Bar */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              handleSend();
            }}
            className="p-3 bg-surface border-t border-divider flex items-center gap-2"
          >
            <div className="relative flex-1">
              <textarea
                ref={inputRef}
                rows={1}
                value={input}
                onChange={(e) => setInput(e.target.value)}
                onKeyDown={handleKeyDown}
                placeholder="Ask analyst (Enter to send, Shift+Enter newline)..."
                disabled={loading}
                className="w-full bg-elevated/70 border border-divider rounded-sm pl-3 pr-2 py-2 text-xs text-text-primary placeholder:text-text-muted outline-none focus:border-primary focus:bg-surface transition-all resize-none max-h-24"
              />
            </div>
            <button
              type="submit"
              disabled={!input.trim() || loading}
              className="h-8 w-8 bg-primary text-white rounded-sm flex items-center justify-center hover:bg-primary-hover transition-all disabled:opacity-40 disabled:cursor-not-allowed shrink-0"
              title="Send message"
              aria-label="Send message to AI Analyst"
            >
              <FiSend size={13} />
            </button>
          </form>

          {/* Footer Link to Full-Page AI Analyst */}
          <div className="px-3.5 py-1.5 bg-background border-t border-divider/60 flex items-center justify-between text-[0.68rem] select-none">
            <span className="text-text-muted font-mono">ForensiAI SOC Link</span>
            <button
              type="button"
              onClick={handleOpenFullPage}
              className="inline-flex items-center gap-1 font-medium text-primary hover:text-primary/80 transition-colors"
            >
              <span>Open full-page AI Analyst</span>
              <FiExternalLink size={11} />
            </button>
          </div>
        </div>
      )}
    </aside>
  );
}
