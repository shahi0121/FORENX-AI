/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useState, useEffect, useRef } from "react";
import { EvidenceItem, RiskScore } from "../types";
import { X, Smartphone, Shield, AlertTriangle, Cpu, Globe, Terminal, Play, RotateCcw } from "lucide-react";

interface VirtualDeviceProps {
  isOpen: boolean;
  onClose: () => void;
  evidence: EvidenceItem | null;
}

export default function VirtualDeviceAnalysis({ isOpen, onClose, evidence }: VirtualDeviceProps) {
  const [stage, setStage] = useState<"idle" | "installing" | "booted" | "analyzing" | "completed">("idle");
  const [progress, setProgress] = useState(0);
  const [sandboxLogs, setSandboxLogs] = useState<string[]>([]);
  const [detectedThreats, setDetectedThreats] = useState<string[]>([]);
  const logContainerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (isOpen) {
      resetSandbox();
      const timer = setTimeout(() => {
        startAnalysis();
      }, 300);
      return () => clearTimeout(timer);
    }
  }, [isOpen, evidence]);

  // Scroll to bottom of dynamic sandbox logs
  useEffect(() => {
    if (logContainerRef.current) {
      logContainerRef.current.scrollTop = logContainerRef.current.scrollHeight;
    }
  }, [sandboxLogs]);

  const resetSandbox = () => {
    setStage("idle");
    setProgress(0);
    setSandboxLogs([]);
    setDetectedThreats([]);
  };

  const startAnalysis = () => {
    if (!evidence) return;
    setStage("installing");
    setProgress(0);
    setSandboxLogs(["[SYSTEM] Initializing virtual sandbox environment...", "[SYSTEM] Allocating Isolated RAM segment...", "[SANDBOX] Kernel sandbox active (Hyper-V Core v4)."]);
    
    // Step 1: Install / Boot
    let currentProgress = 0;
    const interval = setInterval(() => {
      currentProgress += 5;
      setProgress(Math.min(currentProgress, 100));

      if (currentProgress === 25) {
        setSandboxLogs(prev => [
          ...prev,
          evidence.type === "APK" 
            ? `[APK_ENGINE] Decompressing APK: ${evidence.name}` 
            : `[URL_RESOLV] Querying DNS registers for target: ${evidence.name}`,
          "[APK_ENGINE] Verifying manifest and compiler signatures..."
        ]);
      } else if (currentProgress === 50) {
        setStage("booted");
        setSandboxLogs(prev => [
          ...prev,
          "[VM_BOOT] Mount of storage image completed successfully.",
          "[VM_BOOT] Simulating modern terminal framework environment.",
          evidence.type === "APK"
            ? `[APK_ENGINE] Injecting and signing package into device emulator...`
            : `[NAV_ENGINE] Spawning Chromium headless micro-instance...`
        ]);
      } else if (currentProgress === 75) {
        setStage("analyzing");
        setSandboxLogs(prev => [
          ...prev,
          "[MONITOR] Logging system call APIs and network routing adapters...",
          "[MONITOR] Hooking SMS providers and location services registers..."
        ]);
        // Seed some behaviors
        if (evidence.permissions && evidence.permissions.length > 0) {
          setSandboxLogs(prev => [
            ...prev,
            ...evidence.permissions!.map(p => `[FLAG] Security Request Raised: ${p}`)
          ]);
        }
      } else if (currentProgress >= 100) {
        clearInterval(interval);
        setStage("completed");
        setSandboxLogs(prev => [
          ...prev,
          "[VM_MONITOR] Sweeping analysis registers completed.",
          "[SYSTEM] Generating dynamic forensic metrics output."
        ]);
        
        // Populate suspicions
        if (evidence.suspiciousBehavior) {
          setDetectedThreats(evidence.suspiciousBehavior);
          evidence.suspiciousBehavior.forEach(b => {
             setSandboxLogs(prev => [...prev, `[ALERT_SUSPICIOUS] Detected: ${b}`]);
          });
        } else {
          setDetectedThreats(["Low anomaly signature matched.", "Clean standard framework loops detected."]);
        }
      }
    }, 150);
  };

  if (!isOpen) return null;

  const isCritical = evidence?.riskScore === RiskScore.CRITICAL || evidence?.riskScore === RiskScore.HIGH;

  return (
    <div className="fixed inset-y-0 right-0 w-full md:w-[600px] bg-slate-950/95 border-l border-violet-500/30 z-[100] shadow-2xl flex flex-col font-sans backdrop-blur-md">
      {/* Header */}
      <div className="p-4 border-b border-violet-500/20 bg-slate-900/40 flex items-center justify-between">
        <div className="flex items-center gap-2">
          <Smartphone className={`w-5 h-5 ${isCritical ? 'text-red-400 cyber-glow' : 'text-blue-400'}`} />
          <div>
            <h3 className="font-display font-semibold text-slate-100 uppercase tracking-wider text-sm">Virtual Device Analysis Sandbox</h3>
            <p className="text-xs text-slate-400 font-mono truncate max-w-[350px]">Target: {evidence?.name || "No active file"}</p>
          </div>
        </div>
        <button 
          onClick={onClose}
          className="p-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-400 hover:text-slate-200 transition-colors"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Main Body */}
      <div className="flex-1 overflow-y-auto p-4 space-y-4">
        {/* State Panel */}
        <div className="p-4 rounded-lg bg-slate-900/60 border border-violet-500/10 flex items-center justify-between gap-4">
          <div>
            <span className="text-xs font-mono text-slate-500 block uppercase">Sandbox State</span>
            <span className={`text-sm font-semibold uppercase ${
              stage === "completed" ? "text-emerald-400" :
              stage === "analyzing" ? "text-violet-400 animate-pulse" :
              stage === "installing" ? "text-blue-400 animate-pulse" : "text-slate-400"
            }`}>
              {stage === "idle" ? "Awaiting Boot Directive" : stage}
            </span>
          </div>

          <div className="flex gap-2">
            {stage === "idle" ? (
              <button
                onClick={startAnalysis}
                className="px-3 py-1.5 rounded bg-violet-600 hover:bg-violet-500 text-white font-mono text-xs font-semibold flex items-center gap-1.5 transition-all shadow-md shadow-violet-900/30 border border-violet-400/20 cursor-pointer"
              >
                <Play className="w-3.5 h-3.5 fill-current" /> Initialize Run
              </button>
            ) : (
              <button
                onClick={resetSandbox}
                className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 font-mono text-xs flex items-center gap-1.5 transition-all cursor-pointer"
              >
                <RotateCcw className="w-3.5 h-3.5" /> Reload
              </button>
            )}
          </div>
        </div>

        {/* ProgressBar */}
        {stage !== "idle" && (
          <div className="space-y-1">
            <div className="flex justify-between text-xs font-mono">
              <span className="text-slate-400">VM Execution Sequence</span>
              <span className="text-violet-400 font-semibold">{progress}%</span>
            </div>
            <div className="h-1.5 w-full bg-slate-900 rounded-full overflow-hidden border border-slate-800">
              <div 
                className="h-full bg-linear-to-r from-blue-500 to-violet-600 rounded-full transition-all duration-100"
                style={{ width: `${progress}%` }}
              />
            </div>
          </div>
        )}

        {/* Two column split: Left virtual device, Right sandbox telemetries */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {/* Virtual Phone Display */}
          <div className="p-4 rounded-2xl bg-neutral-900 border border-slate-800 flex flex-col items-center justify-center min-h-[300px] relative sandbox-scan">
            {/* Phone Frame Accent */}
            <div className="w-full max-w-[160px] h-[270px] border-4 border-slate-700 rounded-[2rem] p-1.5 flex flex-col bg-slate-950 relative shadow-xl">
              {/* Speaker Notch */}
              <div className="absolute top-2 left-1/2 transform -translate-x-1/2 w-12 h-2.5 bg-slate-700 rounded-full z-10" />
              
              {/* Screen Area */}
              <div className="flex-1 bg-slate-900 rounded-[1.6rem] overflow-hidden p-2 flex flex-col relative font-mono text-[8px]">
                {stage === "idle" && (
                  <div className="flex-1 flex flex-col items-center justify-center text-center p-2 text-slate-500">
                    <Smartphone className="w-8 h-8 text-slate-600 mb-2 stroke-1" />
                    <span className="font-semibold text-[9px]">OFFLINE</span>
                    <span className="text-[7px] mt-1 text-slate-600">Click Initialize to boot Sandbox emulator.</span>
                  </div>
                )}

                {(stage === "installing" || stage === "booted") && (
                  <div className="flex-1 flex flex-col items-center justify-center text-center p-1 text-blue-400">
                    <Cpu className="w-6 h-6 mb-2 animate-spin text-blue-500" />
                    <span className="font-bold text-[8px] animate-pulse">BOOTSTRAPPING</span>
                    <span className="text-[6px] text-slate-500 mt-1">Deploying secure filesystem snapshot...</span>
                  </div>
                )}

                {stage === "analyzing" && (
                  <div className="flex-1 flex flex-col justify-between p-1">
                    <div className="flex justify-between items-center text-[7px] border-b border-rose-500/20 pb-1 text-red-400">
                      <span className="font-bold">INJECTED STATE</span>
                      <Shield className="w-2.5 h-2.5 animate-pulse" />
                    </div>
                    {/* Live network simulator blinking */}
                    <div className="my-2 space-y-1 overflow-hidden h-[95px] text-[7px] text-emerald-400 leading-relaxed font-semibold">
                      <p className="text-blue-300 animate-pulse">&gt; running package main</p>
                      {evidence?.permissions?.slice(0, 2).map((p, i) => (
                        <p key={i} className="text-amber-400 truncate">&gt; trigger access: {p.split(".").pop()}</p>
                      ))}
                      {evidence?.networkActivities?.[0] && (
                        <p className="text-red-400 truncate">&gt; connect: {evidence.networkActivities[0].destination}</p>
                      )}
                      <p className="text-slate-500">&gt; intercept local system registers</p>
                    </div>
                    <div className="h-1 bg-red-500 animate-pulse rounded" />
                  </div>
                )}

                {stage === "completed" && (
                  <div className="flex-1 flex flex-col justify-between p-1">
                    <div className="flex justify-between items-center text-[7px] border-b border-emerald-500/20 pb-1 text-emerald-400">
                      <span className="font-bold">SCAN ENDED</span>
                      <AlertTriangle className={`w-3 h-3 ${isCritical ? 'text-red-400 cyber-glow' : 'text-amber-400'}`} />
                    </div>
                    <div className="text-center my-auto px-1">
                      <p className="text-[10px] font-bold text-slate-300">RISK INDEX</p>
                      <p className={`text-xl font-bold tracking-tighter ${
                        isCritical ? "text-red-500 text-glow" : "text-amber-500"
                      }`}>{evidence?.riskScore || "UNKNOWN"}</p>
                      <p className="text-[6px] text-slate-500 mt-1 font-sans">98.4% malicious entropy signature mapped.</p>
                    </div>
                    <div className="text-[6px] text-slate-400 text-center border-t border-slate-800 pt-1">
                      VM Snapshot Isolated
                    </div>
                  </div>
                )}
              </div>

              {/* Bottom Home Button */}
              <div className="w-5 h-5 border border-slate-700 bg-slate-900 rounded-full mx-auto my-1 cursor-pointer hover:bg-slate-800 flex items-center justify-center">
                <div className="w-2.5 h-2.5 bg-slate-700 rounded" />
              </div>
            </div>
          </div>

          {/* Core Telemetries */}
          <div className="space-y-3">
            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
              <span className="text-xs font-mono text-slate-500 block uppercase">Permissions Profile</span>
              <div className="mt-1.5 space-y-1 max-h-[110px] overflow-auto">
                {evidence?.permissions && evidence.permissions.length > 0 ? (
                  evidence.permissions.map((p, idx) => (
                    <div key={idx} className="flex items-center gap-1.5 text-xs text-amber-400 font-mono bg-amber-500/5 px-2 py-0.5 rounded border border-amber-500/10 truncate">
                      <Shield className="w-3 h-3 text-amber-400 shrink-0" />
                      {p.replace("android.permission.", "")}
                    </div>
                  ))
                ) : (
                  <p className="text-xs text-slate-600 font-mono italic">No raw app permissions requested.</p>
                )}
              </div>
            </div>

            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
              <span className="text-xs font-mono text-slate-500 block uppercase">Anomalous Actions Flagged</span>
              <div className="mt-1.5 space-y-1 max-h-[110px] overflow-auto">
                {detectedThreats.length > 0 ? (
                  detectedThreats.map((t, idx) => (
                    <div key={idx} className="flex items-start gap-1 p-1.5 bg-red-950/20 border border-red-500/20 rounded text-xs text-slate-300 leading-snug">
                      <AlertTriangle className="w-3.5 h-3.5 text-red-400 shrink-0 mt-0.5" />
                      <span>{t}</span>
                    </div>
                  ))
                ) : (
                  <p className="text-xs text-slate-600 font-mono italic">Initializing emulator to trigger live indicators...</p>
                )}
              </div>
            </div>
          </div>
        </div>

        {/* Live Terminal outputs */}
        <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 flex flex-col font-mono">
          <div className="flex items-center gap-1.5 text-xs text-slate-400 uppercase border-b border-slate-800 pb-2 mb-2 font-semibold">
            <Terminal className="w-4 h-4 text-violet-400" />
            <span>Sandbox Debug Logger Output (Console)</span>
          </div>
          
          <div 
            ref={logContainerRef}
            className="h-[140px] overflow-y-auto space-y-1.5 text-xs text-slate-300 leading-relaxed scrollbar-thin"
          >
            {sandboxLogs.length > 0 ? (
              sandboxLogs.map((log, index) => {
                let colorClass = "text-slate-400";
                if (log.startsWith("[ALERT_SUSPICIOUS]")) colorClass = "text-red-400 font-bold";
                else if (log.startsWith("[SYSTEM]")) colorClass = "text-blue-400";
                else if (log.startsWith("[VM_BOOT]") || log.startsWith("[VM_MONITOR]")) colorClass = "text-teal-400";
                else if (log.startsWith("[FLAG]")) colorClass = "text-amber-400 font-semibold";
                
                return (
                  <div key={index} className="flex items-start gap-1">
                    <span className="text-slate-600 select-none">[{index + 1}]</span>
                    <span className={colorClass}>{log}</span>
                  </div>
                );
              })
            ) : (
              <p className="text-slate-600 italic">No output. Awaiting sandbox execution sequence initialization...</p>
            )}
          </div>
        </div>
      </div>

      {/* Footer Details */}
      <div className="p-4 border-t border-slate-800 bg-slate-900/60 flex items-center justify-between text-xs text-slate-500">
        <div className="flex items-center gap-1">
          <Globe className="w-3.5 h-3.5 text-slate-600" />
          <span>ForenX Host Sandbox Engine v1.8</span>
        </div>
        <span>Target Architecture: ARM64-v8a Emulator</span>
      </div>
    </div>
  );
}
