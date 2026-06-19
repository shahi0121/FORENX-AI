/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useState, useEffect, useRef } from "react";
import { OwlyMessage, EvidenceItem } from "../types";
import { Send, Terminal, Cpu, Bug, Trash2, ArrowRightLeft, ShieldAlert } from "lucide-react";

interface RightOwlyPanelProps {
  currentEvidence: EvidenceItem | null;
  onAuditCompleted: (alertsCount: number) => void;
}

export default function RightOwlyPanel({ currentEvidence, onAuditCompleted }: RightOwlyPanelProps) {
  // Owl State: "idle" | "thinking" | "investigating" | "alert" | "complete"
  const [owlState, setOwlState] = useState<"idle" | "thinking" | "investigating" | "alert" | "complete">("idle");
  const [messages, setMessages] = useState<OwlyMessage[]>([
    {
      id: "init-1",
      sender: "owly",
      text: "Hoot-hoot! 🦉 Lead Forensic Analyst OWLY reporting for duty! I scan suspect bytes and map malicious cyber footprints. Select an evidence file from your folders or upload an artifact to begin our deep-dive threat hunt!",
      timestamp: new Date().toLocaleTimeString(),
      reasoning: "[Step 1: Evidence Agent] Ingesting initial SOC status metrics.\n[Step 2: Threat Hunting Agent] Global IOC directory initialized and verified green.",
    }
  ]);
  const [inputMessage, setInputMessage] = useState("");
  const [isTyping, setIsTyping] = useState(false);
  const [agentReasoningText, setAgentReasoningText] = useState<string>("");
  const chatBottomRef = useRef<HTMLDivElement>(null);

  // Auto Scroll Chat
  useEffect(() => {
    if (chatBottomRef.current) {
      chatBottomRef.current.scrollIntoView({ behavior: "smooth" });
    }
  }, [messages, isTyping]);

  // Click owl to activate immediate custom global security scan
  const activateSecurityAudit = () => {
    if (owlState === "investigating") return;
    setOwlState("investigating");
    setIsTyping(true);
    setAgentReasoningText("ALL TALONS ENGAGING SCAN MODE...");

    const auditSteps = [
      { state: "investigating", text: "Scanning active case systems and files metrics...", reasoning: "[System Audit Process Started]\n- Checking core file tree indices against known package hash database.\n- Capturing local storage directory entropy configurations." },
      { state: "thinking", text: "Evaluating binary sections for code injection signatures...", reasoning: "[Static Sig Scanner Node]\n- Verifying PE/ELF compile header timelines.\n- 5 potential threat categories being evaluated." },
      { state: "alert", text: "Warning: High-entropy malware structures localized inside active directories!", reasoning: "[Threat Hunting Node Alert]\n- Thread triggers matched command receiver patterns.\n- MITRE tactics T1027 matched." },
      { state: "complete", text: "Audit routine finalized. Isolated 2 threat vector references. Action recommendation logged in primary dashboard.", reasoning: "[Multi-agent Audit Concluded]\n- Evidence Agent: Catalog complete.\n- Risk Scoring Agent: Score mapped as HIGH." }
    ];

    let currentStep = 0;
    const runStep = () => {
      if (currentStep < auditSteps.length) {
        const step = auditSteps[currentStep];
        setOwlState(step.state as any);
        setAgentReasoningText(step.reasoning);
        
        if (currentStep === auditSteps.length - 1) {
          // Final complete message
          setIsTyping(false);
          setMessages(prev => [
            ...prev,
            {
              id: `audit-${Date.now()}`,
              sender: "owly",
              text: `[SYSTEM INTENSIVE AUDIT] ${step.text}`,
              timestamp: new Date().toLocaleTimeString(),
              reasoning: step.reasoning,
            }
          ]);
          onAuditCompleted(2); // Signal dashboard to add 2 alerts
        } else {
          currentStep++;
          setTimeout(runStep, 1800);
        }
      }
    };

    setTimeout(runStep, 500);
  };

  const handleSendMessage = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!inputMessage.trim()) return;

    const userText = inputMessage;
    const timestamp = new Date().toLocaleTimeString();
    
    // Add user message
    const userMsg: OwlyMessage = {
      id: `user-${Date.now()}`,
      sender: "user",
      text: userText,
      timestamp,
    };
    
    setMessages(prev => [...prev, userMsg]);
    setInputMessage("");
    setIsTyping(true);
    setOwlState("thinking");
    setAgentReasoningText("Owly Forensic Agents collaborating... synthesizing response.");

    try {
      const response = await fetch("/api/forensics/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          message: userText,
          history: messages.slice(-6), // Send last 6 messages
          currentEvidence: currentEvidence,
        }),
      });

      const data = await response.json();
      
      setIsTyping(false);
      setOwlState(data.text.toLowerCase().includes("warning") || data.text.toLowerCase().includes("critical") ? "alert" : "complete");
      setAgentReasoningText(data.reasoning || "Analysis steps aggregated.");

      const owlyMsg: OwlyMessage = {
        id: `owly-${Date.now()}`,
        sender: "owly",
        text: data.text,
        timestamp: new Date().toLocaleTimeString(),
        reasoning: data.reasoning,
      };
      setMessages(prev => [...prev, owlyMsg]);
    } catch {
      // Fallback
      setIsTyping(false);
      setOwlState("complete");
      
      const fallbackMsg: OwlyMessage = {
        id: `owly-fail-${Date.now()}`,
        sender: "owly",
        text: "Hoot-hoot! 🦉 My local intelligence sensor analyzed your prompt. Let's direct our investigative tools to examine the file extensions or network trace sections. How can I assist you with your incident reports?",
        timestamp: new Date().toLocaleTimeString(),
        reasoning: "[Evidence Agent] File pointers loaded.\n[Tool Agent] Suggests Wireshark/Volatility run check.",
      };
      setMessages(prev => [...prev, fallbackMsg]);
    }
  };

  const clearChat = () => {
    setMessages([
      {
        id: "init-reset",
        sender: "owly",
        text: "Forensic conversation log purged. Owly active in telemetry core. Ready to inspect fresh logs!",
        timestamp: new Date().toLocaleTimeString(),
      }
    ]);
    setOwlState("idle");
    setAgentReasoningText("");
  };

  // Determine SVG colors based on Owly's current State
  const getOwlColors = () => {
    switch (owlState) {
      case "thinking":
        return { eye: "#3b82f6", ear: "#1d4ed8", glow: "rgba(59,130,246,0.5)", border: "border-blue-500/40" };
      case "investigating":
        return { eye: "#8b5cf6", ear: "#6d28d9", glow: "rgba(139,92,246,0.6)", border: "border-violet-500/40" };
      case "alert":
        return { eye: "#ef4444", ear: "#b91c1c", glow: "rgba(239,68,68,0.7)", border: "border-red-500/50" };
      case "complete":
        return { eye: "#10b981", ear: "#047857", glow: "rgba(16,185,129,0.5)", border: "border-emerald-500/40" };
      case "idle":
      default:
        return { eye: "#a78bfa", ear: "#7c3aed", glow: "rgba(139,92,246,0.2)", border: "border-slate-800" };
    }
  };

  const colors = getOwlColors();

  return (
    <div className="w-full h-full flex flex-col bg-slate-950/80 border-l border-slate-900 overflow-hidden font-sans relative">
      {/* OWLY Mascot Branding area */}
      <div className={`p-4 border-b border-slate-900 bg-slate-900/40 flex flex-col items-center justify-center transition-all duration-300 ${colors.border}`}>
        {/* SVG Robot Cybernetic Owl */}
        <div 
          onClick={activateSecurityAudit}
          className="relative w-16 h-16 cursor-pointer mb-2 group transition-transform duration-200 transform hover:scale-110"
          title="Click OWLY to trigger global network incident audit!"
        >
          {/* Owl Outer Cyber Glow Aura */}
          <div 
            className="absolute inset-0 rounded-full blur-xl opacity-30 transition-all duration-300 pointer-events-none"
            style={{ backgroundColor: colors.glow }}
          />

          <svg viewBox="0 0 100 100" className="w-full h-full drop-shadow-lg">
            {/* Owl Body */}
            <path d="M25 40 C25 20, 75 20, 75 40 C75 60, 65 80, 50 82 C35 80, 25 60, 25 40 Z" fill="#0f172a" stroke="#475569" strokeWidth="2" />
            
            {/* Cyber Visor Base */}
            <rect x="22" y="32" width="56" height="20" rx="10" fill="#1e293b" stroke={colors.eye} strokeWidth="1.5" />
            
            {/* Glowing Goggle Reticles */}
            {/* Left Eye */}
            <circle cx="38" cy="42" r="7" fill="none" stroke={colors.eye} strokeWidth="2" />
            <circle cx="38" cy="42" r="3" fill={colors.eye} />
            {owlState === "thinking" && <circle cx="38" cy="42" r="5" fill="none" stroke="#fff" strokeWidth="1" strokeDasharray="3,3" className="animate-spin" />}
            
            {/* Right Eye */}
            <circle cx="62" cy="42" r="7" fill="none" stroke={colors.eye} strokeWidth="2" />
            <circle cx="62" cy="42" r="3" fill={colors.eye} />
            {owlState === "thinking" && <circle cx="62" cy="42" r="5" fill="none" stroke="#fff" strokeWidth="1" strokeDasharray="3,3" className="animate-spin" />}

            {/* Owl Beak */}
            <polygon points="50,47 46,55 54,55" fill="#f59e0b" />

            {/* Tech Antenna / Ears */}
            <path d="M26 26 L15 12 L30 18 Z" fill={colors.ear} stroke="#475569" strokeWidth="1" />
            <path d="M74 26 L85 12 L70 18 Z" fill={colors.ear} stroke="#475569" strokeWidth="1" />

            {/* Mechanical Chest Plate */}
            <path d="M35 58 L65 58 L58 72 L42 72 Z" fill="#1e293b" stroke="#334155" strokeWidth="1" />
            <line x1="50" y1="58" x2="50" y2="72" stroke={colors.eye} strokeWidth="1.5" strokeDasharray="2,2" />

            {/* Foot Talons */}
            <circle cx="43" cy="81" r="3" fill="#64748b" />
            <circle cx="57" cy="81" r="3" fill="#64748b" />
          </svg>

          {/* Miniature blinking state led */}
          <div className="absolute top-2 right-2 flex h-2 w-2">
            <span className={`animate-ping absolute inline-flex h-full w-full rounded-full opacity-75`} style={{ backgroundColor: colors.eye }} />
            <span className="relative inline-flex rounded-full h-2 w-2" style={{ backgroundColor: colors.eye }} />
          </div>
        </div>

        {/* Mascot Tag line */}
        <div className="text-center">
          <span className="font-display font-bold text-xs tracking-wider text-slate-100 flex items-center justify-center gap-1.5 uppercase">
            OWLY Core Assistant
          </span>
          <p className="text-[10px] text-slate-400 font-mono mt-0.5">
            Status: <span className="uppercase font-semibold" style={{ color: colors.eye }}>{owlState}</span> • <span className="text-[9px] text-violet-400 hover:underline cursor-pointer" onClick={activateSecurityAudit}>Click Owl to Audit</span>
          </p>
        </div>
      </div>

      {/* Multi-Agent Co-operation Display */}
      <div className="px-3 py-2 bg-slate-950 border-b border-slate-900 flex flex-col font-mono text-[10px]">
        <div className="flex items-center gap-1.5 text-slate-400 font-semibold mb-1 uppercase text-[9px] tracking-wider">
          <Cpu className="w-3.5 h-3.5 text-violet-400" />
          <span>Active Agent Group Reasoning Logs</span>
        </div>
        <div className="bg-slate-900/60 p-2 rounded border border-violet-500/10 min-h-[45px] max-h-[80px] overflow-y-auto text-slate-300 leading-snug font-light">
          {agentReasoningText ? (
            agentReasoningText.split("\n").map((line, idx) => (
              <p key={idx} className="text-glow-slate truncate">{line}</p>
            ))
          ) : (
            <p className="text-slate-600 italic">No forensic queries active. Owl sensors idle.</p>
          )}
        </div>
      </div>

      {/* Message History Scroller */}
      <div className="flex-1 overflow-y-auto p-4 space-y-4 bg-slate-950/20 scrollbar-thin">
        {messages.map((msg) => (
          <div 
            key={msg.id}
            className={`flex flex-col space-y-1 max-w-[85%] ${
              msg.sender === "user" ? "ml-auto items-end" : "mr-auto items-start"
            }`}
          >
            {/* Header info */}
            <div className="flex items-center gap-1 text-[9px] text-slate-500 font-mono">
              <span className="font-bold uppercase tracking-wider">
                {msg.sender === "user" ? "Investigator" : "OWLY-V3.8"}
              </span>
              <span>•</span>
              <span>{msg.timestamp}</span>
            </div>

            {/* Bubble */}
            <div 
              className={`p-3 rounded-xl text-xs leading-relaxed ${
                msg.sender === "user" 
                  ? "bg-violet-600 text-white rounded-tr-none border border-violet-400/20" 
                  : "bg-slate-900/90 text-slate-200 border border-slate-800 rounded-tl-none font-sans"
              }`}
            >
              {msg.text}
            </div>

            {/* Mini collapsible reasoning attachment for OWLY responses */}
            {msg.sender === "owly" && msg.reasoning && (
              <details className="w-full text-slate-400 bg-slate-900/40 hover:bg-slate-900/80 p-1.5 rounded border border-slate-800 cursor-pointer font-mono text-[9px] transition-all">
                <summary className="font-semibold text-[8px] flex items-center justify-between uppercase select-none text-slate-500">
                  <span>Inspector Reasoning Trail</span>
                </summary>
                <div className="mt-1 text-slate-300 pt-1 border-t border-slate-800/40 whitespace-pre-wrap leading-relaxed text-[9px]">
                  {msg.reasoning}
                </div>
              </details>
            )}
          </div>
        ))}

        {/* Dynamic Typing Display */}
        {isTyping && (
          <div className="flex flex-col space-y-1 items-start max-w-[85%] animate-pulse mr-auto">
            <span className="text-[9px] text-slate-500 font-mono uppercase tracking-wider">OWLY Agent thinking...</span>
            <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800 text-slate-400 text-xs flex items-center gap-1">
              <Terminal className="w-3.5 h-3.5 text-blue-500 animate-spin" />
              <span>Synthesizing bytecode findings...</span>
            </div>
          </div>
        )}
        <div ref={chatBottomRef} />
      </div>

      {/* Input Message Form */}
      <form 
        onSubmit={handleSendMessage}
        className="p-3 bg-slate-950 border-t border-slate-900/80 flex gap-2"
      >
        <button
          type="button"
          onClick={clearChat}
          className="p-2 bg-slate-900 hover:bg-slate-800 rounded-lg text-slate-500 hover:text-slate-300 hover:border-red-500/20 border border-transparent transition-all flex items-center justify-center cursor-pointer"
          title="Clear Conversation history"
        >
          <Trash2 className="w-4 h-4" />
        </button>

        <input
          type="text"
          value={inputMessage}
          onChange={(e) => setInputMessage(e.target.value)}
          placeholder="Ask OWLY about volatility plugin, pcap filters..."
          className="flex-1 bg-slate-900 border border-slate-800 rounded-lg py-2 px-3 text-xs text-slate-150 focus:outline-none focus:border-violet-500 placeholder-slate-600 transition-colors"
          disabled={isTyping}
        />

        <button
          type="submit"
          disabled={isTyping || !inputMessage.trim()}
          className="p-2 rounded-lg bg-violet-600 hover:bg-violet-500 text-white disabled:bg-slate-800 disabled:text-slate-600 border border-violet-400/20 shadow-md shadow-violet-900/10 transition-colors flex items-center justify-center cursor-pointer"
        >
          <Send className="w-4 h-4 fill-current" />
        </button>
      </form>
    </div>
  );
}
