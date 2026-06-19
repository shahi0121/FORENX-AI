/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useState, useEffect } from "react";
import { 
  ForensicCase, 
  EvidenceItem, 
  ThreatIntelIOC, 
  SystemNotification, 
  EvidenceType, 
  EvidenceCategory, 
  RiskScore, 
  UIState 
} from "./types";
import {
  initialCases,
  initialEvidence,
  initialIOCs,
  initialNotifications,
  mitreMatrix
} from "./data";
import {
  formatTimestamp,
  generateSHA256,
  downloadForensicReport
} from "./utils";
import {
  Shield,
  Activity,
  FolderOpen,
  UploadCloud,
  Terminal,
  Skull,
  FileText,
  Sliders,
  Folder,
  Plus,
  Play,
  CheckCircle2,
  AlertTriangle,
  RotateCcw,
  Search,
  Bell,
  Cpu,
  Download,
  Printer,
  ChevronRight,
  Sparkles,
  ClipboardList,
  Fingerprint,
  Menu,
  Clock,
  ExternalLink,
  Bot
} from "lucide-react";
import VirtualDeviceAnalysis from "./components/VirtualDeviceAnalysis";
import RightOwlyPanel from "./components/RightOwlyPanel";

export default function App() {
  // MASTER STATES
  const [cases, setCases] = useState<ForensicCase[]>(initialCases);
  const [evidence, setEvidence] = useState<EvidenceItem[]>(initialEvidence);
  const [threatIOCs, setThreatIOCs] = useState<ThreatIntelIOC[]>(initialIOCs);
  const [notifications, setNotifications] = useState<SystemNotification[]>(initialNotifications);
  
  // UI NAVIGATION
  const [uiState, setUiState] = useState<UIState>({
    currentTab: "dashboard",
    selectedCaseId: "CASE-2026-A99",
    selectedEvidenceId: "EV-001",
    sandboxDeviceOpen: false,
    sandboxTargetEvidenceId: null,
    sandboxIsRunning: false
  });

  // SUBSTATE CONTROLS
  const [alertsCount, setAlertsCount] = useState(3);
  const [searchQuery, setSearchQuery] = useState("");
  const [evidenceFilter, setEvidenceFilter] = useState<EvidenceType | "ALL">("ALL");
  
  // Case Forms
  const [newCaseTitle, setNewCaseTitle] = useState("");
  const [newCaseInvestigator, setNewCaseInvestigator] = useState("");
  const [newCaseDesc, setNewCaseDesc] = useState("");
  const [newCaseDate, setNewCaseDate] = useState("2026-06-19");
  
  // Custom case notes memo state
  const [caseNotesTemp, setCaseNotesTemp] = useState("");

  // Upload Simulation states
  const [uploadFileName, setUploadFileName] = useState("");
  const [uploadFileType, setUploadFileType] = useState<EvidenceType>(EvidenceType.APK);
  const [uploadFileMemo, setUploadFileMemo] = useState("");
  const [isUploading, setIsUploading] = useState(false);
  const [uploadStep, setUploadStep] = useState<"idle" | "evidence-detection" | "classification" | "tool-recommendation" | "risk-assessment" | "report-generation" | "completed">("idle");
  const [uploadProgress, setUploadProgress] = useState(0);

  // Dry run simulation states for specific toolkit center
  const [toolConsoleOutput, setToolConsoleOutput] = useState<string>("");
  const [activeToolRunning, setActiveToolRunning] = useState<string | null>(null);

  // Generated compiled report state
  const [compiledReport, setCompiledReport] = useState<string>("");
  const [isCompilingReport, setIsCompilingReport] = useState(false);

  // Real-time custom Clipboard & Paste simulation triggered globally or via live box inputs
  const triggerQuickPasteSimulation = (content: string, type: EvidenceType) => {
    // 1. Generate unique evidence item
    const newEvId = `EV-${Math.floor(100 + Math.random() * 900)}`;
    const isImage = type === EvidenceType.IMAGE;
    
    // Create Alert notification info
    const newNotification: SystemNotification = {
      id: `NT-PASTE-${Date.now()}`,
      title: isImage ? "Suspicious Picture Ingested" : "Suspicious URL Link Captured",
      message: isImage ? `Analyzed snapshot uploaded to sandbox emulator.` : `Captured clipboard link: ${content}. Redirecting...`,
      type: "success",
      timestamp: "Just Now",
      read: false
    };
    setNotifications(prev => [newNotification, ...prev]);

    let resolvedCategory = isImage ? EvidenceCategory.STEGANOGRAPHY : EvidenceCategory.SUSPICIOUS_PHISHING;
    let confidence = 95;
    let risk = RiskScore.HIGH;
    let suspBehaviors = isImage ? [
      "Hidden steganographic payloads mapped inside RGB lowest-bit channels.",
      "Anomalous script tag discovered under embedded comment headers.",
      "Metadata reveals compile tool signature mismatch."
    ] : [
      "Phishing login gateway clone suspicious heuristic trigger.",
      "Malicious script harvests active session OTP data.",
      "Hidden redirect payload attempts browser proxy hijack."
    ];

    const hostName = content.startsWith("http") 
      ? new URL(content.startsWith("http") ? content : `https://${content}`).hostname || content 
      : content;

    const newEvItem: EvidenceItem = {
      id: newEvId,
      caseId: uiState.selectedCaseId || "CASE-2026-A99",
      name: content,
      type: type,
      size: isImage ? "2.8 MB" : "1.4 KB",
      hash: generateSHA256(),
      category: resolvedCategory,
      confidenceScore: confidence,
      riskScore: risk,
      uploadedAt: new Date().toISOString(),
      investigator: "M. Vance",
      notes: isImage ? "Pasted via screen snapshot drop/paste." : `Clipboard redirect parsing: ${content}`,
      status: "Analyzed",
      permissions: isImage ? ["CAMERA", "WRITE_EXTERNAL_STORAGE"] : ["INTERNET", "ACCESS_NETWORK_STATE"],
      networkActivities: isImage ? [] : [{
        protocol: "HTTPS",
        destination: hostName,
        domain: hostName,
        reputation: "Malicious landing host",
        status: "blocked"
      }],
      suspiciousBehavior: suspBehaviors,
      recommendedTools: isImage ? [
        { name: "StegExpose", category: "Heuristic scan", action: "Verify byte entropy levels", description: "Detect abnormally structured graphics channels." },
        { name: "ExifTool", category: "Metadata parser", action: "Inspect header vector tags", description: "Validate compile times and creator flags." }
      ] : [
        { name: "PhishTank scanner", category: "URL Reputation", action: "Submit to safe client feed", description: "Assess and verify phishing landing pages lists." },
        { name: "Zeek Network Logger", category: "Packet capture", action: "Monitor client DNS triggers", description: "Trace real-time network routes." }
      ],
      iocDetected: isImage ? [] : [{
        type: "Domain",
        value: hostName,
        threatSeverity: risk,
        reputation: "Malicious redirection domain link",
        mitreMapping: "T1566.002"
      }],
      aiFindingsSummary: isImage 
        ? "AI identified digital data traces embedded in pixel patterns indicating a secret payload carrier." 
        : `AI verified fraudulent credential ingestion portals routing to unauthorized offshore databases.`,
      aiRiskAssessment: isImage
         ? "High risk indicator. The image contains hidden structural payload segments mimicking normal graphics raster code."
         : "Critical threat level. Immediate block recommended to prevent unauthorized user profile harvesting."
    };

    setEvidence(prev => [newEvItem, ...prev]);
    setCases(prev => prev.map(c => {
      if (c.id === (uiState.selectedCaseId || "CASE-2026-A99")) {
        return { ...c, evidenceIds: [...c.evidenceIds, newEvId] };
      }
      return c;
    }));

    // Launch virtual mobile phone interface
    setUiState(prev => ({
      ...prev,
      sandboxDeviceOpen: true,
      sandboxTargetEvidenceId: newEvId
    }));
  };

  useEffect(() => {
    const handleGlobalPaste = (e: ClipboardEvent) => {
      const activeEl = document.activeElement;
      if (activeEl && (activeEl.tagName === "INPUT" || activeEl.tagName === "TEXTAREA")) {
        return;
      }
      
      const pastedText = e.clipboardData?.getData("text");
      if (pastedText && (pastedText.startsWith("http://") || pastedText.startsWith("https://") || (pastedText.includes(".") && pastedText.length < 150))) {
        e.preventDefault();
        triggerQuickPasteSimulation(pastedText, EvidenceType.URL);
      } else {
        const items = e.clipboardData?.items;
        if (items) {
          for (let i = 0; i < items.length; i++) {
            if (items[i].type.indexOf("image") !== -1) {
              e.preventDefault();
              triggerQuickPasteSimulation("pasted_screenshot_evidence.png", EvidenceType.IMAGE);
              break;
            }
          }
        }
      }
    };

    window.addEventListener("paste", handleGlobalPaste);
    return () => window.removeEventListener("paste", handleGlobalPaste);
  }, [cases, uiState.selectedCaseId]);

  // Sync edit notes temporary store when selectedCaseId changes
  useEffect(() => {
    const activeCase = cases.find(c => c.id === uiState.selectedCaseId);
    if (activeCase) {
      setCaseNotesTemp(activeCase.notes);
    }
  }, [uiState.selectedCaseId, cases]);

  // Handle auto-clearing alerts on tab visit
  const handleTabChange = (tab: UIState["currentTab"]) => {
    setUiState(prev => ({ ...prev, currentTab: tab }));
    if (tab === "dashboard") {
      setNotifications(prev => prev.map(n => ({ ...n, read: true })));
    }
  };

  // Auto-detect newly run audits from Owly panel
  const handleOwlyAuditSignal = (extraAlerts: number) => {
    setAlertsCount(prev => prev + extraAlerts);
    const newNotif: SystemNotification = {
      id: `NT-${Date.now()}`,
      title: "Intensive Intrusion Audit Triggered",
      message: `Owly agent analyzed network assets. ${extraAlerts} malicious markers discovered in system indices`,
      type: "alert",
      timestamp: "Just Now",
      read: false
    };
    setNotifications(prev => [newNotif, ...prev]);
  };

  // Dynamic Case Creation
  const handleCreateCaseSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newCaseTitle.trim()) return;

    const newId = `CASE-2026-${Math.floor(100 + Math.random() * 900)}`;
    const newCase: ForensicCase = {
      id: newId,
      name: newCaseTitle,
      investigator: newCaseInvestigator || "M. Vance",
      incidentDate: newCaseDate,
      status: "Active",
      notes: newCaseDesc || "Initial case boundaries deployed.",
      evidenceIds: [],
      createdAt: new Date().toISOString()
    };

    setCases(prev => [newCase, ...prev]);
    setUiState(prev => ({ ...prev, selectedCaseId: newId, currentTab: "cases" }));
    
    // Create audit notification
    const newNotification: SystemNotification = {
      id: `NT-CASE-${Date.now()}`,
      title: "New Investigation Case Mounted",
      message: `Operational docket '${newCaseTitle}' generated with ID reference: ${newId}.`,
      type: "success",
      timestamp: "Just Now",
      read: false
    };
    setNotifications(prev => [newNotification, ...prev]);

    // Reset Form
    setNewCaseTitle("");
    setNewCaseDesc("");
    setNewCaseInvestigator("");
  };

  // Update notes
  const saveCaseNotes = () => {
    setCases(prev => prev.map(c => {
      if (c.id === uiState.selectedCaseId) {
        return { ...c, notes: caseNotesTemp };
      }
      return c;
    }));
    
    const notif: SystemNotification = {
      id: `NT-NOTE-${Date.now()}`,
      title: "Investigator Log Verified",
      message: `Case notes ledger updated for active docket: ${uiState.selectedCaseId}.`,
      type: "info",
      timestamp: "Just Now",
      read: false
    };
    setNotifications(prev => [notif, ...prev]);
  };

  // Real-time Evidence Upload and Classification Workflow
  const handleEvidenceUploadStart = (e: React.FormEvent) => {
    e.preventDefault();
    if (!uploadFileName.trim()) return;

    setIsUploading(true);
    setUploadProgress(10);
    setUploadStep("evidence-detection");

    const steps: Array<typeof uploadStep> = [
      "evidence-detection",
      "classification",
      "tool-recommendation",
      "risk-assessment",
      "report-generation",
      "completed"
    ];

    let currentStepIndex = 0;
    const process = setInterval(async () => {
      currentStepIndex++;
      const nextStep = steps[currentStepIndex];
      setUploadStep(nextStep);
      setUploadProgress(currentStepIndex * 20);

      if (nextStep === "completed") {
        clearInterval(process);
        
        // Let's call the actual JSON backend to analyze!
        try {
          const res = await fetch("/api/forensics/analyze", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              evidenceName: uploadFileName,
              evidenceType: uploadFileType,
              caseDescription: uploadFileMemo
            })
          });

          const aiData = await res.json();
          
          const newEvId = `EV-${Math.floor(100 + Math.random() * 900)}`;
          const newEvItem: EvidenceItem = {
            id: newEvId,
            caseId: uiState.selectedCaseId || "CASE-2026-A99",
            name: uploadFileName,
            type: uploadFileType,
            size: `${(Math.random() * 20 + 2).toFixed(1)} MB`,
            hash: generateSHA256(),
            category: aiData.category as EvidenceCategory || EvidenceCategory.UNKNOWN,
            confidenceScore: aiData.confidenceScore || 90,
            riskScore: aiData.riskScore as RiskScore || RiskScore.LOW,
            uploadedAt: new Date().toISOString(),
            investigator: cases.find(c => c.id === uiState.selectedCaseId)?.investigator || "S. Thorne",
            notes: uploadFileMemo || "Uploaded via interactive upload center.",
            status: "Analyzed",
            permissions: aiData.permissions || [],
            networkActivities: aiData.networkActivities || [],
            suspiciousBehavior: aiData.suspiciousBehavior || [],
            recommendedTools: aiData.recommendedTools || [],
            iocDetected: aiData.iocDetected || [],
            aiFindingsSummary: aiData.aiFindingsSummary,
            aiRiskAssessment: aiData.aiRiskAssessment
          };

          // Append to state lists
          setEvidence(prev => [newEvItem, ...prev]);
          
          // Link to current case evidence list
          setCases(prev => prev.map(c => {
            if (c.id === (uiState.selectedCaseId || "CASE-2026-A99")) {
              return { ...c, evidenceIds: [...c.evidenceIds, newEvId] };
            }
            return c;
          }));

          // Link new IOCs to threat feeds if critical/high
          if (newEvItem.iocDetected && newEvItem.iocDetected.length > 0) {
            newEvItem.iocDetected.forEach((ioc) => {
              const newIocItem: ThreatIntelIOC = {
                id: `IOC-${Math.floor(100 + Math.random() * 900)}`,
                type: ioc.type,
                value: ioc.value,
                threatSeverity: ioc.threatSeverity,
                description: ioc.reputation || "Identified during automatic forensic verification cycle",
                mitreMapping: ioc.mitreMapping || "T1059",
                observedDate: new Date().toISOString().split("T")[0],
                source: "ForenX Live Sandbox Parser"
              };
              setThreatIOCs(prev => [newIocItem, ...prev]);
            });
          }

          // Trigger System Notification
          const addedNotif: SystemNotification = {
            id: `NT-EV-${Date.now()}`,
            title: "Dynamic Evidence Scan Complete",
            message: `Artifact '${uploadFileName}' parsed. Classified as ${newEvItem.category} with risk index ${newEvItem.riskScore}.`,
            type: "success",
            timestamp: "Just Now",
            read: false
          };
          setNotifications(prev => [addedNotif, ...prev]);
          if (newEvItem.riskScore === "CRITICAL" || newEvItem.riskScore === "HIGH") {
            setAlertsCount(prev => prev + 1);
          }

          // Navigate and select evidence
          setUiState(prev => ({
            ...prev,
            selectedEvidenceId: newEvId,
            currentTab: "cases"
          }));

        } catch (err) {
          console.error("Analysis trigger failed, using basic representation:", err);
          setUiState(prev => ({ ...prev, currentTab: "cases" }));
        } finally {
          setIsUploading(false);
          setUploadFileName("");
          setUploadFileMemo("");
          setUploadStep("idle");
        }
      }
    }, 700);
  };

  // Dynamic Case Report Synthesizer calling server api
  const handleCompileCaseReport = async () => {
    const activeCase = cases.find(c => c.id === uiState.selectedCaseId);
    if (!activeCase) return;

    setIsCompilingReport(true);
    setUiState(prev => ({ ...prev, currentTab: "reports" }));

    const activeEvidence = evidence.filter(e => e.caseId === activeCase.id);

    try {
      const res = await fetch("/api/forensics/report", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          caseData: activeCase,
          evidenceItems: activeEvidence
        })
      });
      const data = await res.json();
      setCompiledReport(data.report || "No text compiled by generator.");
    } catch {
      setCompiledReport("Compilation error communicating with ForenX synthesis servers.");
    } finally {
      setIsCompilingReport(false);
    }
  };

  // Run dry run inside toolkit center
  const triggerToolDryRun = (toolName: string) => {
    setActiveToolRunning(toolName);
    setToolConsoleOutput(`Initializing local dynamic payload loop for: ${toolName}...\nLoading targets...`);
    
    setTimeout(() => {
      setToolConsoleOutput(prev => prev + `\nMapping standard forensic files index...`);
    }, 300);

    setTimeout(() => {
      let output = `\n================================================================================`;
      output += `\nDYNAMIC FORENSIC SNAPSHOT REPORT FOR: ${toolName}`;
      output += `\nLedger Hash Verification Checksum: SHA-256 Verified.`;
      output += `\nStatus: SCAN FINISHED WITHOUT CRASH METRICS`;
      output += `\nFamily signature profile mapped: Security indicators normal.`;
      output += `\n================================================================================`;
      
      setToolConsoleOutput(prev => prev + output);
      setActiveToolRunning(null);

      // Notify
      const not: SystemNotification = {
        id: `NT-TOOL-${Date.now()}`,
        title: `Toolkit execution sweep complete`,
        message: `Local routine run of '${toolName}' completed. Metrics logged to trace terminal.`,
        type: "info",
        timestamp: "Just Now",
        read: false
      };
      setNotifications(prev => [not, ...prev]);
    }, 1200);
  };

  // General Filtered Variables
  const activeCase = cases.find(c => c.id === uiState.selectedCaseId) || cases[0];
  const activeEvidenceItem = evidence.find(e => e.id === uiState.selectedEvidenceId) || evidence[0];

  const filteredEvidence = evidence.filter((item) => {
    const matchesSearch = item.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
                          item.category.toLowerCase().includes(searchQuery.toLowerCase());
    const matchesFilter = evidenceFilter === "ALL" || item.type === evidenceFilter;
    return matchesSearch && matchesFilter;
  });

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-slate-950 text-slate-100 font-sans border-t border-slate-900 select-none">
      
      {/* 1. LEFT SIDEBAR NAVIGATION */}
      <aside className="w-[230px] border-r border-slate-900 bg-slate-950 flex flex-col justify-between select-none shrink-0">
        <div>
          {/* Logo Brand Title */}
          <div className="p-5 border-b border-slate-900 flex items-center gap-3">
            <div className="w-8 h-8 rounded-lg bg-linear-to-br from-violet-600 to-blue-600 flex items-center justify-center border border-violet-400/30 shadow-md shadow-violet-950 cyber-glow">
              <Shield className="w-5 h-5 text-white stroke-2" />
            </div>
            <div>
              <h1 className="font-display font-black text-sm tracking-wider text-white uppercase text-glow">ForenX AI</h1>
              <p className="text-[10px] text-violet-400 font-mono tracking-widest leading-none mt-1">SOC WORKSPACE</p>
            </div>
          </div>

          {/* Nav Categories */}
          <nav className="p-3 space-y-1">
            <span className="px-3 py-1 text-[9px] font-bold text-slate-600 uppercase tracking-widest block mb-1">Operational</span>
            
            <button 
              onClick={() => handleTabChange("dashboard")}
              className={`w-full flex items-center justify-between px-3 py-2 rounded-lg text-xs font-medium font-mono uppercase transition-all duration-200 cursor-pointer ${
                uiState.currentTab === "dashboard" 
                  ? "bg-violet-600/15 text-violet-400 border border-violet-500/20 shadow-inner" 
                  : "text-slate-400 hover:text-slate-150 hover:bg-slate-900/40 border border-transparent"
              }`}
            >
              <div className="flex items-center gap-2.5">
                <Activity className="w-4 h-4 text-slate-400" />
                <span>Dashboard</span>
              </div>
              {notifications.some(n => !n.read) && (
                <span className="flex h-1.5 w-1.5 rounded-full bg-red-500 animate-pulse" />
              )}
            </button>

            <button 
              onClick={() => handleTabChange("new-investigation")}
              className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-xs font-medium font-mono uppercase transition-all duration-200 cursor-pointer ${
                uiState.currentTab === "new-investigation" 
                  ? "bg-violet-600/15 text-violet-400 border border-violet-500/20" 
                  : "text-slate-400 hover:text-slate-150 hover:bg-slate-900/40 border border-transparent"
              }`}
            >
              <Plus className="w-4 h-4 text-slate-400" />
              <span>New Investigation</span>
            </button>

            <button 
              onClick={() => handleTabChange("upload")}
              className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-xs font-medium font-mono uppercase transition-all duration-200 cursor-pointer ${
                uiState.currentTab === "upload" 
                  ? "bg-violet-600/15 text-violet-400 border border-violet-500/20" 
                  : "text-slate-400 hover:text-slate-150 hover:bg-slate-900/40 border border-transparent"
              }`}
            >
              <UploadCloud className="w-4 h-4 text-slate-400" />
              <span>Upload Evidence</span>
            </button>

            <span className="px-3 py-1 text-[9px] font-bold text-slate-600 uppercase tracking-widest block pt-4 mb-1">Investigations</span>

            <button 
              onClick={() => handleTabChange("cases")}
              className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-xs font-medium font-mono uppercase transition-all duration-200 cursor-pointer ${
                uiState.currentTab === "cases" 
                  ? "bg-violet-600/15 text-violet-400 border border-violet-500/20" 
                  : "text-slate-400 hover:text-slate-150 hover:bg-slate-900/40 border border-transparent"
              }`}
            >
              <FolderOpen className="w-4 h-4 text-slate-400" />
              <span>Case Manager</span>
            </button>

            <button 
              onClick={() => handleTabChange("tools")}
              className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-xs font-medium font-mono uppercase transition-all duration-200 cursor-pointer ${
                uiState.currentTab === "tools" 
                  ? "bg-violet-600/15 text-violet-400 border border-violet-500/20" 
                  : "text-slate-400 hover:text-slate-150 hover:bg-slate-900/40 border border-transparent"
              }`}
            >
              <Terminal className="w-4 h-4 text-slate-400" />
              <span>Toolkit Core</span>
            </button>

            <button 
              onClick={() => handleTabChange("intel")}
              className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-xs font-medium font-mono uppercase transition-all duration-200 cursor-pointer ${
                uiState.currentTab === "intel" 
                  ? "bg-violet-600/15 text-violet-400 border border-violet-500/20" 
                  : "text-slate-400 hover:text-slate-150 hover:bg-slate-900/40 border border-transparent"
              }`}
            >
              <Skull className="w-4 h-4 text-slate-400" />
              <span>Threat Intel</span>
            </button>

            <button 
              onClick={() => handleTabChange("reports")}
              className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-xs font-medium font-mono uppercase transition-all duration-200 cursor-pointer ${
                uiState.currentTab === "reports" 
                  ? "bg-violet-600/15 text-violet-400 border border-violet-500/20" 
                  : "text-slate-400 hover:text-slate-150 hover:bg-slate-900/40 border border-transparent"
              }`}
            >
              <FileText className="w-4 h-4 text-slate-400" />
              <span>Cert Reports</span>
            </button>

            <span className="px-3 py-1 text-[9px] font-bold text-slate-600 uppercase tracking-widest block pt-4 mb-1">Configuration</span>

            <button 
              onClick={() => handleTabChange("settings")}
              className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-xs font-medium font-mono uppercase transition-all duration-200 cursor-pointer ${
                uiState.currentTab === "settings" 
                  ? "bg-violet-600/15 text-violet-400 border border-violet-500/20" 
                  : "text-slate-400 hover:text-slate-150 hover:bg-slate-900/40 border border-transparent"
              }`}
            >
              <Sliders className="w-4 h-4 text-slate-400" />
              <span>Admin Settings</span>
            </button>
          </nav>
        </div>

        {/* User Workspace Info Footbar */}
        <div className="p-4 border-t border-slate-900 bg-slate-900/20">
          <div className="flex items-center gap-2">
            <div className="w-6 h-6 rounded-full bg-slate-800 flex items-center justify-center text-[10px] font-bold text-slate-300">
              MV
            </div>
            <div className="overflow-hidden">
              <p className="text-[11px] font-semibold text-slate-200 truncate">Investigator Vance</p>
              <p className="text-[9px] text-slate-500 font-mono">DOCKET_AUTH_ON</p>
            </div>
          </div>
        </div>
      </aside>

      {/* 2. CENTER INVESTIGATION WORKSPACE */}
      <main className="flex-1 flex flex-col min-w-0 bg-slate-950 relative overflow-hidden">
        
        {/* Workspace Top Action Bar / Tickers */}
        <header className="h-14 border-b border-slate-900/90 bg-slate-950/60 px-6 flex items-center justify-between shrink-0">
          <div className="flex items-center gap-2">
            <span className="text-[10px] font-mono text-slate-500 uppercase tracking-wider">Current Sector &gt;</span>
            <span className="text-xs font-mono font-bold uppercase text-slate-150 tracking-widest">{uiState.currentTab}</span>
          </div>

          <div className="flex items-center gap-4">
            {/* Blinking Live System Marker */}
            <div className="hidden md:flex items-center gap-2 bg-slate-900/40 px-3 py-1 rounded border border-slate-800 font-mono text-[9px] text-slate-400 select-none">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-500 animate-pulse shrink-0" />
              <span>TELEMETRY OUTFLOW: ONLINE</span>
            </div>

            {/* Notification Alert center */}
            <div className="relative">
              <button 
                onClick={() => handleTabChange("dashboard")}
                className="p-1.5 rounded bg-slate-900 hover:bg-slate-850 text-slate-400 hover:text-slate-150 transition-colors cursor-pointer"
              >
                <Bell className="w-4 h-4" />
                {notifications.some(n => !n.read) && (
                  <span className="absolute -top-0.5 -right-0.5 h-2 w-2 rounded-full bg-red-400 animate-ping" />
                )}
              </button>
            </div>
          </div>
        </header>

        {/* Content Tabs Renderer Panel */}
        <div className="flex-1 overflow-y-auto p-6 space-y-6 scrollbar-thin">
          
          {/* TAB 1: DASHBOARD */}
          {uiState.currentTab === "dashboard" && (
            <div className="space-y-6">
              {/* QUICK CLIPBOARD PASTE & IMAGE DROP ADAPTER */}
              <div className="p-4 rounded-xl bg-violet-950/10 border border-violet-500/20 shadow-md">
                <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
                  <div className="space-y-1">
                    <h4 className="text-xs font-mono font-bold text-violet-400 uppercase tracking-widest flex items-center gap-2">
                      <Sparkles className="w-3.5 h-3.5 animate-pulse" />
                      <span>Instant Sandbox Auto-Launch (Link / Image)</span>
                    </h4>
                    <p className="text-[11px] text-slate-450">
                      Paste a suspicious URL link or drop/paste any suspect picture anywhere on ForenX. We immediately pop up the side mobile device and run forensic detection tools on it!
                    </p>
                  </div>
                  <div className="flex items-center gap-2 max-w-md w-full">
                    <div className="relative flex-1">
                      <input 
                        type="text"
                        placeholder="Paste link or type suspicious URL (e.g. secure-bank.ru)..."
                        onKeyDown={(e) => {
                          if (e.key === "Enter") {
                            const val = (e.target as HTMLInputElement).value;
                            if (val.trim()) {
                              triggerQuickPasteSimulation(val, EvidenceType.URL);
                              (e.target as HTMLInputElement).value = "";
                            }
                          }
                        }}
                        className="w-full bg-slate-950/80 border border-slate-800 rounded-lg py-2 pl-3 pr-20 text-[11px] text-slate-200 focus:outline-none focus:border-violet-500 font-mono"
                      />
                      <span className="absolute right-2.5 top-1.5 px-1.5 py-0.5 bg-slate-900 border border-slate-800 text-[9px] text-slate-500 font-mono rounded">
                        Press Enter
                      </span>
                    </div>
                    {/* Simulated File Trigger Buttons for picture / link */}
                    <button 
                      onClick={() => {
                        const randomUrls = [
                          "https://verification-paypal-update.online/secure",
                          "http://update-system-patch-2026.com/malware-payload",
                          "https://drive.google.com-sharing-download.cloud/login"
                        ];
                        const chosen = randomUrls[Math.floor(Math.random() * randomUrls.length)];
                        triggerQuickPasteSimulation(chosen, EvidenceType.URL);
                      }}
                      className="px-2.5 py-2 bg-slate-900 hover:bg-slate-850 rounded-lg text-[10px] font-mono border border-slate-850 hover:border-violet-500/40 text-slate-300 transition-all shrink-0 cursor-pointer"
                      title="Simulate pasting a phishing link"
                    >
                      🔗 Paste Link
                    </button>
                    <button 
                      onClick={() => {
                        triggerQuickPasteSimulation("malicious-stego-payload.jpg", EvidenceType.IMAGE);
                      }}
                      className="px-2.5 py-2 bg-slate-900 hover:bg-slate-850 rounded-lg text-[10px] font-mono border border-slate-850 hover:border-violet-500/40 text-slate-300 transition-all shrink-0 cursor-pointer"
                      title="Simulate pasting a malicious picture"
                    >
                      🖼️ Paste Pic
                    </button>
                  </div>
                </div>
              </div>

              {/* Dashboard Bento Metric Grid */}
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                
                {/* Active Cases card */}
                <div 
                  onClick={() => handleTabChange("cases")}
                  className="p-4 rounded-xl glass-panel relative cursor-pointer group hover:border-violet-500/30 transition-all duration-300"
                >
                  <div className="absolute top-3 right-3 text-violet-500 group-hover:scale-110 transition-transform">
                    <Folder className="w-5 h-5" />
                  </div>
                  <span className="text-[10px] font-mono font-bold text-slate-500 uppercase tracking-wider block">Investigation Portfolio</span>
                  <span className="text-3xl font-display font-black text-slate-100 block mt-1.5">
                    {cases.length}
                  </span>
                  <p className="text-[10px] text-slate-400 font-mono mt-1.5 flex items-center gap-1">
                    <span>Active Cases: {cases.filter(c => c.status === "Active").length}</span>
                    <span className="text-slate-600">|</span>
                    <span className="text-violet-400 hover:underline">Manage &gt;</span>
                  </p>
                </div>

                {/* Alerts ticker card */}
                <div className="p-4 rounded-xl glass-panel relative">
                  <div className="absolute top-3 right-3 text-red-500">
                    <AlertTriangle className="w-5 h-5 animate-bounce" />
                  </div>
                  <span className="text-[10px] font-mono font-bold text-slate-500 uppercase tracking-wider block">Isolated Threat Indicators</span>
                  <span className="text-3xl font-display font-black text-red-400 block mt-1.5 text-glow-red">
                    {alertsCount}
                  </span>
                  <p className="text-[10px] text-slate-400 font-mono mt-1.5">
                    <span className="text-red-400 animate-pulse">● CRITICAL BREACH PATTERY ALIGNED</span>
                  </p>
                </div>

                {/* Evidence count card */}
                <div 
                  onClick={() => handleTabChange("cases")}
                  className="p-4 rounded-xl glass-panel relative cursor-pointer group hover:border-violet-500/30 transition-all duration-300"
                >
                  <div className="absolute top-3 right-3 text-blue-500 group-hover:scale-110 transition-transform">
                    <Fingerprint className="w-5 h-5" />
                  </div>
                  <span className="text-[10px] font-mono font-bold text-slate-500 uppercase tracking-wider block">Acquired Digital Artifacts</span>
                  <span className="text-3xl font-display font-black text-slate-100 block mt-1.5">
                    {evidence.length}
                  </span>
                  <p className="text-[10px] text-slate-400 font-mono mt-1.5 flex items-center gap-1">
                    <span>Analyzed: {evidence.filter(e => e.status === "Analyzed").length}</span>
                    <span className="text-slate-600">|</span>
                    <span className="text-blue-400">View Dossier</span>
                  </p>
                </div>

                {/* Threat index gauge card */}
                <div className="p-4 rounded-xl glass-panel relative">
                  <div className="absolute top-3 right-3 text-indigo-500 animate-pulse">
                    <Sliders className="w-5 h-5" />
                  </div>
                  <span className="text-[10px] font-mono font-bold text-slate-500 uppercase tracking-wider block">Host Risk Assessment</span>
                  <span className="text-3xl font-display font-black text-violet-400 block mt-1.5">
                    CRITICAL
                  </span>
                  <p className="text-[10px] text-slate-400 font-mono mt-1.5">
                    Mean threat index: <span className="text-amber-400 font-bold">8.42 / 10.0</span>
                  </p>
                </div>

              </div>

              {/* AUTOMATED AI FORENSIC WORKFLOW TIMELINE */}
              <div className="p-6 rounded-2xl bg-slate-900/30 border border-slate-900 flex flex-col space-y-4">
                <div>
                  <h3 className="font-display font-bold text-sm uppercase tracking-wider text-slate-100 flex items-center gap-2">
                    <Sparkles className="w-4 h-4 text-violet-400 animate-pulse" />
                    <span>Owly Decision Engine Pipeline</span>
                  </h3>
                  <p className="text-xs text-slate-500 font-mono mt-1">Staged sequence executed automatically during evidence capture and analysis cycle.</p>
                </div>

                {/* 5-Step visual timeline widget layout */}
                <div className="grid grid-cols-1 md:grid-cols-5 gap-4 relative">
                  
                  {/* Step 1 */}
                  <div className="p-3.5 rounded-lg bg-slate-950 border border-violet-500/10 relative overflow-hidden group hover:border-violet-500/30 transition-all">
                    <div className="absolute top-1 right-2 font-mono text-[24px] font-black text-slate-800 select-none">1</div>
                    <span className="text-[10px] font-sans text-violet-400 font-semibold block uppercase">Evidence Detection</span>
                    <p className="text-[11px] text-slate-300 font-mono mt-1.5">MD5 metadata matches filesystem rules.</p>
                    <div className="h-1 bg-violet-600 mt-3 rounded-full" />
                  </div>

                  {/* Step 2 */}
                  <div className="p-3.5 rounded-lg bg-slate-950 border border-violet-500/10 relative overflow-hidden group hover:border-violet-500/30 transition-all">
                    <div className="absolute top-1 right-2 font-mono text-[24px] font-black text-slate-800 select-none">2</div>
                    <span className="text-[10px] font-sans text-violet-400 font-semibold block uppercase">Classification</span>
                    <p className="text-[11px] text-slate-300 font-mono mt-1.5">Category isolated & verified via heuristics.</p>
                    <div className="h-1 bg-violet-600 mt-3 rounded-full" />
                  </div>

                  {/* Step 3 */}
                  <div className="p-3.5 rounded-lg bg-slate-950 border border-violet-500/10 relative overflow-hidden group hover:border-violet-500/30 transition-all">
                    <div className="absolute top-1 right-2 font-mono text-[24px] font-black text-slate-800 select-none">3</div>
                    <span className="text-[10px] font-sans text-violet-400 font-semibold block uppercase">Tool Selection</span>
                    <p className="text-[11px] text-slate-300 font-mono mt-1.5">Volatility / MobSF triggers loaded.</p>
                    <div className="h-1 bg-violet-600 mt-3 rounded-full" />
                  </div>

                  {/* Step 4 */}
                  <div className="p-3.5 rounded-lg bg-slate-950 border border-violet-500/10 relative overflow-hidden group hover:border-violet-500/30 transition-all">
                    <div className="absolute top-1 right-2 font-mono text-[24px] font-black text-slate-800 select-none">4</div>
                    <span className="text-[10px] font-sans text-violet-400 font-semibold block uppercase">Risk Assessment</span>
                    <p className="text-[11px] text-slate-300 font-mono mt-1.5">MITRE vectors and threat index scaled.</p>
                    <div className="h-1 bg-violet-600 mt-3 rounded-full" />
                  </div>

                  {/* Step 5 */}
                  <div className="p-3.5 rounded-lg bg-slate-950 border border-violet-500/10 relative overflow-hidden group hover:border-violet-500/30 transition-all">
                    <div className="absolute top-1 right-2 font-mono text-[24px] font-black text-slate-800 select-none">5</div>
                    <span className="text-[10px] font-sans text-violet-400 font-semibold block uppercase">Report Generation</span>
                    <p className="text-[11px] text-slate-300 font-mono mt-1.5">Incident dossiers synthesized and compiled.</p>
                    <div className="h-1 bg-emerald-500 mt-3 rounded-full" />
                  </div>

                </div>
              </div>

              {/* Two Column Grid overview */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                
                {/* Cases Portfolio Table */}
                <div className="p-5 rounded-2xl bg-slate-950 border border-slate-900 flex flex-col justify-between">
                  <div>
                    <h3 className="font-display font-medium text-xs text-slate-400 uppercase tracking-wider mb-4 flex items-center gap-1.5">
                      <Folder className="w-4 h-4 text-violet-400" />
                      <span>Incidents Directory Tracker</span>
                    </h3>
                    <div className="overflow-x-auto">
                      <table className="w-full text-left font-mono text-xs">
                        <thead>
                          <tr className="border-b border-slate-900 text-slate-500">
                            <th className="py-2.5">CASE ID</th>
                            <th className="py-2.5">TITLE</th>
                            <th className="py-2.5">LEAD</th>
                            <th className="py-2.5">STATUS</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-900/50">
                          {cases.map((c) => (
                            <tr 
                              key={c.id} 
                              onClick={() => {
                                setUiState(prev => ({ ...prev, selectedCaseId: c.id }));
                                handleTabChange("cases");
                              }}
                              className="hover:bg-slate-900/30 cursor-pointer group text-slate-300"
                            >
                              <td className="py-3 font-semibold text-violet-400 group-hover:underline">{c.id}</td>
                              <td className="py-3 max-w-[150px] truncate">{c.name}</td>
                              <td className="py-3">{c.investigator}</td>
                              <td className="py-3">
                                <span className={`px-1.5 py-0.5 rounded text-[9px] font-black uppercase ${
                                  c.status === "Active" ? "bg-violet-950/40 text-violet-400 border border-violet-500/10" : "bg-slate-900 text-slate-500"
                                }`}>
                                  {c.status}
                                </span>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </div>

                {/* Recent Activities feed log */}
                <div className="p-5 rounded-2xl bg-slate-950 border border-slate-900 flex flex-col justify-between">
                  <div>
                    <h3 className="font-display font-medium text-xs text-slate-400 uppercase tracking-wider mb-4 flex items-center gap-1.5">
                      <Terminal className="w-4 h-4 text-blue-400" />
                      <span>Security Workspace System Logs</span>
                    </h3>
                    <div className="space-y-3 max-h-[220px] overflow-auto scrollbar-thin">
                      {notifications.map((notif) => (
                        <div key={notif.id} className="flex gap-2.5 items-start p-2 bg-slate-900/30 rounded border border-slate-800/40 text-xs">
                          <div className={`mt-0.5 p-1 rounded ${
                            notif.type === "alert" ? "bg-red-950 text-red-400" :
                            notif.type === "success" ? "bg-emerald-950 text-emerald-400" : "bg-slate-800 text-slate-300"
                          }`}>
                            {notif.type === "alert" ? <AlertTriangle className="w-3.5 h-3.5" /> : <CheckCircle2 className="w-3.5 h-3.5" />}
                          </div>
                          <div>
                            <p className="font-semibold text-slate-200">{notif.title}</p>
                            <p className="text-[11px] text-slate-450 mt-0.5">{notif.message}</p>
                            <span className="text-[9px] text-slate-650 font-mono block mt-1">{notif.timestamp}</span>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>

              </div>

            </div>
          )}

          {/* TAB 2: NEW INVESTIGATION (CASE FORM) */}
          {uiState.currentTab === "new-investigation" && (
            <div className="max-w-2xl mx-auto p-6 rounded-2xl bg-slate-950 border border-slate-900 shadow-xl space-y-6">
              <div className="border-b border-slate-900 pb-4">
                <h2 className="text-xl font-display font-bold text-white uppercase tracking-wider flex items-center gap-2">
                  <Folder className="w-5 h-5 text-violet-400" />
                  <span>Mount New Forensic Case Docket</span>
                </h2>
                <p className="text-xs text-slate-500 font-mono mt-1">Specify investigation scope, parameters, and credentials to establish a chain of custody.</p>
              </div>

              <form onSubmit={handleCreateCaseSubmit} className="space-y-4 text-xs">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <div className="space-y-1.5">
                    <label className="text-slate-400 font-mono uppercase tracking-wider block">Case Operation Title</label>
                    <input 
                      type="text" 
                      required
                      placeholder="e.g. Operation Cobalt Shadow"
                      value={newCaseTitle}
                      onChange={(e) => setNewCaseTitle(e.target.value)}
                      className="w-full bg-slate-900 border border-slate-800 rounded-lg p-2.5 text-slate-200 focus:outline-none focus:border-violet-500 font-mono text-xs"
                    />
                  </div>

                  <div className="space-y-1.5">
                    <label className="text-slate-400 font-mono uppercase tracking-wider block">Supervising Lead Investigator</label>
                    <input 
                      type="text" 
                      placeholder="e.g. Investigator Vance"
                      value={newCaseInvestigator}
                      onChange={(e) => setNewCaseInvestigator(e.target.value)}
                      className="w-full bg-slate-900 border border-slate-800 rounded-lg p-2.5 text-slate-200 focus:outline-none focus:border-violet-500 font-mono text-xs"
                    />
                  </div>
                </div>

                <div className="space-y-1.5">
                  <label className="text-slate-400 font-mono uppercase tracking-wider block">Incident Seeding Date</label>
                  <input 
                    type="date" 
                    value={newCaseDate}
                    onChange={(e) => setNewCaseDate(e.target.value)}
                    className="w-full bg-slate-900 border border-slate-800 rounded-lg p-2.5 text-slate-200 focus:outline-none focus:border-violet-500 font-mono text-xs"
                  />
                </div>

                <div className="space-y-1.5">
                  <label className="text-slate-400 font-mono uppercase tracking-wider block">Case Scope Description & Objectives</label>
                  <textarea 
                    rows={4}
                    placeholder="Describe specific threat parameters, suspicious outbound IP clusters, or hijacked workstation nodes."
                    value={newCaseDesc}
                    onChange={(e) => setNewCaseDesc(e.target.value)}
                    className="w-full bg-slate-900 border border-slate-800 rounded-lg p-2.5 text-slate-200 focus:outline-none focus:border-violet-500 font-mono text-xs"
                  />
                </div>

                <button 
                  type="submit"
                  className="w-full py-2.5 rounded-lg bg-violet-600 hover:bg-violet-500 text-white font-mono font-bold uppercase transition-all shadow-md shadow-violet-900/30 border border-violet-400/20 cursor-pointer"
                >
                  Allocate Case Ledger Storage
                </button>
              </form>
            </div>
          )}

          {/* TAB 3: UPLOAD EVIDENCE & AUTOMATIC CLASSIFICATION SCREEN */}
          {uiState.currentTab === "upload" && (
            <div className="max-w-2xl mx-auto p-6 rounded-2xl bg-slate-950 border border-slate-900 shadow-xl space-y-6">
              <div className="border-b border-slate-900 pb-4">
                <h2 className="text-xl font-display font-bold text-white uppercase tracking-wider flex items-center gap-2">
                  <UploadCloud className="w-5 h-5 text-violet-400" />
                  <span>Evidence Upload & AI Processing Hub</span>
                </h2>
                <p className="text-xs text-slate-500 font-mono mt-1">Submit forensic packages or malicious URLs. Our automated multi-agent framework immediately executes static, dynamic and reputation sweeps.</p>
              </div>

              {!isUploading ? (
                <form onSubmit={handleEvidenceUploadStart} className="space-y-5 text-xs">
                  
                  {/* Real-looking drag drop wrapper container */}
                  <div className="p-8 rounded-xl border-2 border-dashed border-slate-800 bg-slate-900/10 hover:bg-slate-900/20 text-center space-y-3 cursor-pointer group hover:border-violet-500/40 transition-all">
                    <UploadCloud className="w-10 h-10 text-slate-500 mx-auto group-hover:text-violet-400 group-hover:scale-115 transition-all" />
                    <div>
                      <p className="font-display font-semibold text-slate-300">Drag & Drop Forensic Artifact File Here</p>
                      <p className="text-[10px] text-slate-500 font-mono mt-1">Supports APK, IMAGE, MEMORY DUMP, DISK IMAGE, PCAP, LOG, PDF, URL</p>
                    </div>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    <div className="space-y-1.5">
                      <label className="text-slate-400 font-mono uppercase tracking-wider block">Evidence Item Name</label>
                      <input 
                        type="text" 
                        required
                        placeholder="e.g. keylogger-payload.apk"
                        value={uploadFileName}
                        onChange={(e) => setUploadFileName(e.target.value)}
                        className="w-full bg-slate-900 border border-slate-800 rounded-lg p-2.5 text-slate-200 focus:outline-none focus:border-violet-500 font-mono text-xs"
                      />
                    </div>

                    <div className="space-y-1.5">
                      <label className="text-slate-400 font-mono uppercase tracking-wider block">Select Artifact Format Spec</label>
                      <select 
                        placeholder="Artifact format format"
                        value={uploadFileType}
                        onChange={(e) => setUploadFileType(e.target.value as EvidenceType)}
                        className="w-full bg-slate-900 border border-slate-800 rounded-lg p-2.5 text-slate-300 focus:outline-none focus:border-violet-500 font-mono text-xs cursor-pointer select-none"
                      >
                        <option value={EvidenceType.APK}>APK File (Android Package)</option>
                        <option value={EvidenceType.PCAP}>PCAP Packet Capture File</option>
                        <option value={EvidenceType.MEMORY_DUMP}>RAM Volatile Memory Image</option>
                        <option value={EvidenceType.DISK_IMAGE}>Disk Image (E01/DD/RAW)</option>
                        <option value={EvidenceType.IMAGE}>JPEG/PNG Image File (Stego scan)</option>
                        <option value={EvidenceType.URL}>Phishing URL Landing Address</option>
                        <option value={EvidenceType.PDF}>PDF Document Vector Payload</option>
                        <option value={EvidenceType.LOG}>System syslog / Audit Text LOG</option>
                      </select>
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <label className="text-slate-400 font-mono uppercase tracking-wider block">Investigative Context / Retrieval Memo</label>
                    <textarea 
                      rows={3}
                      placeholder="e.g. Acquired from target DNS gateway server during peak exfiltration activity."
                      value={uploadFileMemo}
                      onChange={(e) => setUploadFileMemo(e.target.value)}
                      className="w-full bg-slate-900 border border-slate-800 rounded-lg p-2.5 text-slate-200 focus:outline-none focus:border-violet-500 font-mono text-xs"
                    />
                  </div>

                  <div className="p-3 bg-slate-900/50 rounded border border-slate-850 font-mono text-[10px] text-slate-400">
                    <span className="font-bold text-violet-400 block mb-1">AUTOMATED WORKFLOW DISCOVERY:</span>
                     Based on file format selections, our agents will execute relevant engines: Wireshark + Zeek for PCAPs, Volatility3 for RAM, MobSF for APK packages, ExifTool for metadata, and VirusTotal reputation queries for URLs.
                  </div>

                  <button 
                    type="submit"
                    className="w-full py-2.5 rounded-lg bg-violet-600 hover:bg-violet-500 text-white font-mono font-bold uppercase transition-all shadow-md shadow-violet-900/30 border border-violet-400/20 cursor-pointer"
                  >
                    Ingest & Classify with AI Engine
                  </button>
                </form>
              ) : (
                /* Dynamic Processing Animation screen representing automatic classification decision timeline */
                <div className="p-10 rounded-xl bg-slate-950 border border-slate-900 flex flex-col items-center justify-center space-y-6 text-center">
                  <div className="relative w-20 h-20 flex items-center justify-center">
                    <div className="absolute inset-0 rounded-full border-4 border-slate-900" />
                    <div 
                      className="absolute inset-0 rounded-full border-4 border-violet-500 border-t-transparent animate-spin"
                      style={{ animationDuration: "1s" }}
                    />
                    <Cpu className="w-8 h-8 text-violet-400 animate-pulse" />
                  </div>

                  <div className="space-y-2">
                    <h3 className="font-display font-medium text-slate-200">ForenX Investigation Core Engaged</h3>
                    <p className="text-xs text-slate-400 font-mono">Dynamic uploading and modeling file buffers... {uploadProgress}%</p>
                  </div>

                  {/* Staged vertical loop metrics list */}
                  <div className="w-full max-w-sm bg-slate-900/40 p-4 rounded-lg text-left font-mono text-[11px] leading-relaxed space-y-2 border border-slate-900/80">
                    <div className="flex items-center justify-between">
                      <span className={uploadStep !== "idle" ? "text-violet-400 font-semibold" : "text-slate-650"}>Step 1: Evidence Ingest</span>
                      <span className={uploadStep !== "idle" ? "text-emerald-400" : "text-slate-600"}>[RUNNING]</span>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className={uploadProgress >= 40 ? "text-violet-400 font-semibold" : "text-slate-650"}>Step 2: Format Classification</span>
                      <span className={uploadProgress >= 40 ? "text-emerald-400" : "text-slate-600"}>{uploadProgress >= 40 ? "[SECURED]" : "[WAITING]"}</span>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className={uploadProgress >= 60 ? "text-violet-400 font-semibold" : "text-slate-650"}>Step 3: Toolset Allocation</span>
                      <span className={uploadProgress >= 60 ? "text-emerald-400" : "text-slate-600"}>{uploadProgress >= 60 ? "[RESOLVED]" : "[WAITING]"}</span>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className={uploadProgress >= 80 ? "text-violet-400 font-semibold" : "text-slate-650"}>Step 4: Threat Intelligence Sweep</span>
                      <span className={uploadProgress >= 80 ? "text-emerald-400" : "text-slate-600"}>{uploadProgress >= 80 ? "[FINISHED]" : "[WAITING]"}</span>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className={uploadProgress >= 100 ? "text-violet-400 font-semibold" : "text-slate-650"}>Step 5: Incident Dossier Storage</span>
                      <span className={uploadProgress >= 100 ? "text-emerald-400" : "text-slate-600"}>{uploadProgress >= 100 ? "[FINALIZING]" : "[WAITING]"}</span>
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* TAB 4: CASES & EXTENDED DOSSIER MANAGEMENT PANEL */}
          {uiState.currentTab === "cases" && (
            <div className="grid grid-cols-1 md:grid-cols-[240px_1fr] gap-6">
              
              {/* Evidence Picker List column */}
              <div className="space-y-4">
                <div className="flex items-center justify-between text-xs font-mono border-b border-slate-900 pb-2">
                  <span className="text-slate-500 uppercase tracking-wider">Targets Directory ({filteredEvidence.length})</span>
                </div>

                {/* Filters */}
                <select 
                  placeholder="Filter format"
                  value={evidenceFilter}
                  onChange={(e) => setEvidenceFilter(e.target.value as any)}
                  className="w-full bg-slate-900 border border-slate-800 rounded px-2 py-1 text-[11px] font-mono text-slate-300 focus:outline-none focus:border-violet-500"
                >
                  <option value="ALL">Format: All Artifacts</option>
                  <option value={EvidenceType.APK}>Format: APK Files</option>
                  <option value={EvidenceType.PCAP}>Format: PCAP Files</option>
                  <option value={EvidenceType.MEMORY_DUMP}>Format: RAM Memory</option>
                  <option value={EvidenceType.IMAGE}>Format: Images</option>
                  <option value={EvidenceType.URL}>Format: URLs</option>
                </select>

                <div className="space-y-2 max-h-[350px] overflow-auto scrollbar-thin">
                  {filteredEvidence.map((ev) => {
                    const isSelected = ev.id === uiState.selectedEvidenceId;
                    return (
                      <div 
                        key={ev.id}
                        onClick={() => setUiState(prev => ({ ...prev, selectedEvidenceId: ev.id }))}
                        className={`p-3 rounded-lg border text-left cursor-pointer transition-all duration-200 ${
                          isSelected 
                            ? "bg-violet-600/10 border-violet-500/40 shadow-inner" 
                            : "bg-slate-900/40 hover:bg-slate-900/80 border-slate-900"
                        }`}
                      >
                        <p className="text-xs font-semibold font-mono text-slate-100 truncate">{ev.name}</p>
                        <div className="flex justify-between items-center mt-2 text-[10px] font-mono text-slate-500">
                          <span>{ev.type}</span>
                          <span className={`px-1 rounded text-[8px] font-black uppercase ${
                            ev.riskScore === RiskScore.CRITICAL ? "text-red-400 bg-red-950/40" :
                            ev.riskScore === RiskScore.HIGH ? "text-amber-400 bg-amber-950/40" : "text-slate-400 bg-slate-800"
                          }`}>{ev.riskScore}</span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Advanced Deep-dive Forensic Workspace (for currently selected Evidence Item) */}
              <div className="p-6 rounded-2xl bg-slate-950 border border-slate-950 shadow-xl space-y-6">
                
                {activeEvidenceItem ? (
                  <div className="space-y-6">
                    {/* Diagnostic evidence banner */}
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-900 pb-4">
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="text-[10px] font-mono bg-violet-600/20 text-violet-400 border border-violet-500/10 px-1.5 py-0.5 rounded uppercase font-black tracking-wider">
                            {activeEvidenceItem.id}
                          </span>
                          <h2 className="text-lg font-display font-bold text-white uppercase tracking-wider truncate max-w-[400px]">
                            {activeEvidenceItem.name}
                          </h2>
                        </div>
                        <p className="text-xs text-slate-500 font-mono mt-1">Ingested on {formatTimestamp(activeEvidenceItem.uploadedAt)} • MD5 Checksum verified</p>
                      </div>

                      {/* Launch sandbox drawer button */}
                      <button 
                        onClick={() => setUiState(prev => ({ ...prev, sandboxDeviceOpen: true, sandboxTargetEvidenceId: activeEvidenceItem.id }))}
                        className="px-3.5 py-1.5 rounded-lg bg-linear-to-r from-blue-600 to-violet-600 hover:from-blue-500 hover:to-violet-500 text-white font-mono text-xs font-bold uppercase transition-all shadow-md shadow-violet-950/30 border border-violet-400/20 cursor-pointer flex items-center gap-1.5 animate-pulse"
                      >
                        <Play className="w-3.5 h-3.5 fill-current" />
                        <span>Launch Sandbox Simulator</span>
                      </button>
                    </div>

                    {/* Metadata indicators bento row */}
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                      <div className="p-3 rounded-lg bg-slate-900/40 border border-slate-900/80">
                        <span className="text-[10px] font-mono text-slate-500 block uppercase">Threat Category</span>
                        <span className="text-xs font-semibold text-slate-200 block mt-1">{activeEvidenceItem.category}</span>
                      </div>
                      <div className="p-3 rounded-lg bg-slate-900/40 border border-slate-900/80">
                        <span className="text-[10px] font-mono text-slate-500 block uppercase">Confidence Index</span>
                        <span className="text-xs font-semibold text-emerald-400 mt-1 block">{activeEvidenceItem.confidenceScore}% (Validated)</span>
                      </div>
                      <div className="p-3 rounded-lg bg-slate-900/40 border border-slate-900/80">
                        <span className="text-[10px] font-mono text-slate-500 block uppercase font-bold text-red-400">Threat Level Scale</span>
                        <span className={`text-xs font-black uppercase mt-1 block ${
                          activeEvidenceItem.riskScore === "CRITICAL" ? "text-red-500 text-glow-red" : "text-amber-500"
                        }`}>{activeEvidenceItem.riskScore}</span>
                      </div>
                    </div>

                    {/* Left text summaries, Right cryptographic chain of custody audit ledger */}
                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                      
                      {/* Findings descriptions text */}
                      <div className="space-y-4">
                        <div className="p-4 rounded-xl bg-slate-900/20 border border-slate-90s/80 space-y-3">
                          <h4 className="font-display text-xs font-bold uppercase tracking-wider text-slate-300 flex items-center gap-1">
                            <Bot className="w-4 h-4 text-violet-400" />
                            <span>System Findings Summary (AI Generated)</span>
                          </h4>
                          <p className="text-xs text-slate-300 leading-relaxed font-light">{activeEvidenceItem.aiFindingsSummary || "Awaiting advanced sandbox scan routines to generate diagnostic logs."}</p>
                        </div>

                        <div className="p-4 rounded-xl bg-slate-900/20 border border-slate-900/80 space-y-3">
                          <h4 className="font-display text-xs font-bold uppercase tracking-wider text-slate-300 flex items-center gap-1">
                            <Sliders className="w-4 h-4 text-violet-400" />
                            <span>Risk Vector Vulnerabilities Index</span>
                          </h4>
                          <p className="text-xs text-slate-400 leading-relaxed font-light">{activeEvidenceItem.aiRiskAssessment || "Analysis complete. System reports severe lateral reconnaissance threat."}</p>
                        </div>
                      </div>

                      {/* Cryptographic audit ledger */}
                      <div className="p-4 rounded-xl bg-slate-950 border border-slate-900 space-y-3">
                        <h4 className="font-display text-xs font-bold uppercase tracking-wider text-slate-450">Chain of Custody Legal Register</h4>
                        
                        <div className="space-y-2 font-mono text-[10px] text-slate-300">
                          <div className="flex justify-between py-1 border-b border-slate-900/50">
                            <span className="text-slate-500 uppercase">Verification System ID:</span>
                            <span className="font-semibold text-slate-200">{activeEvidenceItem.id}</span>
                          </div>
                          <div className="flex justify-between py-1 border-b border-slate-900/50">
                            <span className="text-slate-500 uppercase">Audit Time Stamp:</span>
                            <span className="text-slate-200">{formatTimestamp(activeEvidenceItem.uploadedAt)}</span>
                          </div>
                          <div className="flex justify-between py-1 border-b border-slate-900/50">
                            <span className="text-slate-500 uppercase">Acquiring Investigator:</span>
                            <span className="text-slate-200">{activeEvidenceItem.investigator}</span>
                          </div>
                          <div className="flex flex-col py-1 border-b border-slate-900/50">
                            <span className="text-slate-500 uppercase">SHA-256 Signature Checksum:</span>
                            <span className="text-violet-400 truncate mt-0.5" title={activeEvidenceItem.hash}>{activeEvidenceItem.hash}</span>
                          </div>
                          <div className="flex flex-col py-1">
                            <span className="text-slate-500 uppercase">Verification Trail Notes:</span>
                            <span className="text-slate-400 leading-relaxed font-sans mt-1">{activeEvidenceItem.notes || "Stored inside ForenX certified decentralized storage registries."}</span>
                          </div>
                        </div>

                      </div>

                    </div>

                    {/* Custom dynamic memo notes editor */}
                    <div className="p-4 rounded-xl bg-slate-900/20 border border-slate-900/80 space-y-3">
                      <h4 className="font-display text-xs font-bold uppercase tracking-wider text-slate-300">Case Memorandums & Notes Ledger</h4>
                      <div className="flex gap-2">
                        <input 
                          type="text"
                          value={caseNotesTemp}
                          onChange={(e) => setCaseNotesTemp(e.target.value)}
                          placeholder="Investigator Vance: local package sandbox confirms payload bypasses..."
                          className="flex-1 bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-xs focus:outline-none focus:border-violet-500"
                        />
                        <button 
                          onClick={saveCaseNotes}
                          className="px-3.5 py-1 rounded bg-violet-600 hover:bg-violet-500 text-white font-mono text-xs font-semibold cursor-pointer"
                        >
                          Append Log
                        </button>
                      </div>
                    </div>

                  </div>
                ) : (
                  <div className="py-20 text-center text-slate-500 space-y-2">
                    <Folder className="w-12 h-12 text-slate-700 mx-auto stroke-1" />
                    <p className="text-sm font-semibold">No evidence selected for inspect dockets</p>
                    <p className="text-xs">Create a case or mount an artifact file structure above.</p>
                  </div>
                )}

              </div>

            </div>
          )}

          {/* TAB 5: TOOLKIT CORE CENTER */}
          {uiState.currentTab === "tools" && (
            <div className="space-y-6">
              <div className="border-b border-slate-900 pb-4">
                <h2 className="text-xl font-display font-bold text-white uppercase tracking-wider flex items-center gap-2">
                  <Terminal className="w-5 h-5 text-violet-400" />
                  <span>Licensed Forensic Toolkit Center</span>
                </h2>
                <p className="text-xs text-slate-500 font-mono mt-1">Orchestrate and trigger live dry runs pointing to localized system files partitions.</p>
              </div>

              {/* Toolkit deck list */}
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-6">
                
                {/* MobSF */}
                <div className="p-4 rounded-xl bg-slate-950 border border-slate-900 space-y-3">
                  <div className="flex justify-between items-center">
                    <span className="font-display font-semibold text-slate-200">MobSF v4.1 (Static API)</span>
                    <span className="px-1.5 py-0.5 rounded text-[8px] bg-emerald-950/40 text-emerald-400 font-mono border border-emerald-500/10 uppercase">INTEGRATED</span>
                  </div>
                  <p className="text-xs text-slate-400">Processes mobile APK bundles, decrypting local Android manifests and validating static security flaws.</p>
                  <button 
                    onClick={() => triggerToolDryRun("MobSF Static Decrypter")}
                    disabled={activeToolRunning !== null}
                    className="w-full py-1.5 rounded bg-slate-900 hover:bg-slate-800 text-violet-400 border border-violet-500/10 hover:border-violet-500/20 font-mono text-xs cursor-pointer disabled:bg-slate-950"
                  >
                    {activeToolRunning === "MobSF Static Decrypter" ? "Scanning classes..." : "Run static classes sweep"}
                  </button>
                </div>

                {/* Volatility */}
                <div className="p-4 rounded-xl bg-slate-950 border border-slate-900 space-y-3">
                  <div className="flex justify-between items-center">
                    <span className="font-display font-semibold text-slate-200">Volatility3 Core framework</span>
                    <span className="px-1.5 py-0.5 rounded text-[8px] bg-emerald-950/40 text-emerald-400 font-mono border border-emerald-500/10 uppercase">INTEGRATED</span>
                  </div>
                  <p className="text-xs text-slate-400">Extracts process hierarchies, dll structures, TCP socket connections, and injected memory buffers from volatile RAM images.</p>
                  <button 
                    onClick={() => triggerToolDryRun("Volatility3 Mem-Query")}
                    disabled={activeToolRunning !== null}
                    className="w-full py-1.5 rounded bg-slate-900 hover:bg-slate-800 text-violet-400 border border-violet-500/10 hover:border-violet-500/20 font-mono text-xs cursor-pointer disabled:bg-slate-950"
                  >
                    {activeToolRunning === "Volatility3 Mem-Query" ? "Dumping pstree..." : "Extract pstree + malfind"}
                  </button>
                </div>

                {/* ExifTool */}
                <div className="p-4 rounded-xl bg-slate-950 border border-slate-900 space-y-3">
                  <div className="flex justify-between items-center">
                    <span className="font-display font-semibold text-slate-200">ExifTool Metadata Parser</span>
                    <span className="px-1.5 py-0.5 rounded text-[8px] bg-emerald-950/40 text-emerald-400 font-mono border border-emerald-500/10 uppercase">INTEGRATED</span>
                  </div>
                  <p className="text-xs text-slate-400">Extracts embedded tags, compiler timelines, focal scales, GPS indices, and author markers from static digital pictures.</p>
                  <button 
                    onClick={() => triggerToolDryRun("ExifTool Image Sweep")}
                    disabled={activeToolRunning !== null}
                    className="w-full py-1.5 rounded bg-slate-900 hover:bg-slate-800 text-violet-400 border border-violet-500/10 hover:border-violet-500/20 font-mono text-xs cursor-pointer disabled:bg-slate-950"
                  >
                    {activeToolRunning === "ExifTool Image Sweep" ? "Parsing headers..." : "Inspect metadata envelopes"}
                  </button>
                </div>

              </div>

              {/* Console display terminal showing dry-run logs */}
              {toolConsoleOutput && (
                <div className="p-4 rounded-xl bg-slate-950 border border-slate-900 flex flex-col font-mono text-xs text-slate-350">
                  <div className="flex items-center justify-between border-b border-slate-900 pb-2 mb-2 font-semibold text-slate-400">
                    <div className="flex items-center gap-1.5">
                      <Terminal className="w-4 h-4 text-violet-400" />
                      <span>Forenx Dynamic Toolkit Command Output Terminal</span>
                    </div>
                    <button 
                      onClick={() => setToolConsoleOutput("")}
                      className="text-slate-600 hover:text-slate-400"
                    >
                      CLEAR
                    </button>
                  </div>
                  <pre className="overflow-auto max-h-[180px] leading-relaxed whitespace-pre-wrap">{toolConsoleOutput}</pre>
                </div>
              )}

            </div>
          )}

          {/* TAB 6: THREAT INTELLIGENCE & ATT&CK MATRIX */}
          {uiState.currentTab === "intel" && (
            <div className="space-y-6">
              
              <div className="border-b border-slate-900 pb-4">
                <h2 className="text-xl font-display font-bold text-white uppercase tracking-wider flex items-center gap-2">
                  <Skull className="w-5 h-5 text-violet-400" />
                  <span>Interactive Threat Intelligence & Attack Matrix</span>
                </h2>
                <p className="text-xs text-slate-500 font-mono mt-1">Cross-correlate localized file signatures directly with global MITRE ATT&CK enterprise tactics and indicators of compromise feeds.</p>
              </div>

              {/* MITRE ATT&CK interactive dashboard grid */}
              <div className="p-5 rounded-2xl bg-slate-900/30 border border-slate-900 space-y-4">
                <div>
                  <h3 className="font-display font-bold text-xs uppercase text-slate-300">MITRE ATT&CK Matrix Mapping Tracker</h3>
                  <p className="text-[10px] text-slate-500 font-mono mt-0.5">Highlit cells indicate techniques identified during target analysis.</p>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-3 lg:grid-cols-6 gap-3">
                  {mitreMatrix.map((matrix) => {
                    // Check if outstanding dockets highlight this column
                    const highlight = uiState.selectedCaseId === "CASE-2026-A99" && (
                      matrix.id === "TA0001" || matrix.id === "TA0003" || matrix.id === "TA0005" || matrix.id === "TA0011"
                    );

                    return (
                      <div 
                        key={matrix.id}
                        className={`p-3 rounded-lg border text-left flex flex-col justify-between min-h-[140px] transition-all duration-300 ${
                          highlight 
                            ? "bg-violet-955/20 border-violet-500/30 shadow-md shadow-violet-950/20" 
                            : "bg-slate-950/60 border-slate-900"
                        }`}
                      >
                        <div>
                          <div className="flex justify-between items-center">
                            <span className="text-[9px] font-mono text-slate-500 uppercase">{matrix.id}</span>
                            {highlight && <span className="h-1.5 w-1.5 rounded-full bg-red-400 animate-pulse" />}
                          </div>
                          <span className={`text-[10px] font-bold block mt-1 uppercase ${
                            highlight ? "text-violet-400" : "text-slate-300"
                          }`}>{matrix.tactic}</span>
                        </div>

                        <div className="space-y-1.5 mt-3 border-t border-slate-900/50 pt-2 text-[9px] font-mono text-slate-450 leading-relaxed">
                          {matrix.techniques.slice(0, 2).map((tech, i) => (
                            <p key={i} className={highlight ? "text-slate-200" : "text-slate-500"}>• {tech.split("(")[0]}</p>
                          ))}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Threat Feed Indicators of Compromise table */}
              <div className="p-5 rounded-2xl bg-slate-950 border border-slate-900">
                <h3 className="font-display font-medium text-xs text-slate-400 uppercase tracking-wider mb-4">Reputable Intelligence Feeds List</h3>
                <div className="overflow-x-auto">
                  <table className="w-full text-left font-mono text-xs">
                    <thead>
                      <tr className="border-b border-slate-900 text-slate-500">
                        <th className="py-2.5">IOC TARGET</th>
                        <th className="py-2.5">TYPE</th>
                        <th className="py-2.5">SEVERITY</th>
                        <th className="py-2.5">DESCRIPTION</th>
                        <th className="py-2.5">MITRE KEY</th>
                        <th className="py-2.5">SOURCE FEED</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-900/40 text-slate-300">
                      {threatIOCs.map((ioc) => (
                        <tr key={ioc.id} className="hover:bg-slate-900/20 text-slate-300">
                          <td className="py-3 font-semibold text-slate-100 max-w-[150px] truncate">{ioc.value}</td>
                          <td className="py-3">{ioc.type}</td>
                          <td className="py-3">
                            <span className={`px-1.5 py-0.5 rounded text-[9px] font-black uppercase ${
                              ioc.threatSeverity === "CRITICAL" ? "text-red-400 bg-red-950/40" : "text-amber-400 bg-amber-955/30"
                            }`}>{ioc.threatSeverity}</span>
                          </td>
                          <td className="py-3 max-w-[200px] truncate" title={ioc.description}>{ioc.description}</td>
                          <td className="py-3 text-violet-400 font-bold">{ioc.mitreMapping}</td>
                          <td className="py-3 text-slate-500">{ioc.source}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

            </div>
          )}

          {/* TAB 7: AUTOMATED CERT REPORTS GENERATOR */}
          {uiState.currentTab === "reports" && (
            <div className="space-y-6">
              
              <div className="border-b border-slate-900 pb-4">
                <h2 className="text-xl font-display font-bold text-white uppercase tracking-wider flex items-center gap-2">
                  <FileText className="w-5 h-5 text-violet-400" />
                  <span>Incident Dossiers & Formal CERT Reports Generator</span>
                </h2>
                <p className="text-xs text-slate-500 font-mono mt-1">Generate legalistic, certified incident briefs summarizing files, actions, and forensic findings.</p>
              </div>

              {/* Case selector parameters */}
              <div className="p-4 rounded-xl bg-slate-950 border border-slate-900 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div className="flex items-center gap-3">
                  <div className="p-2 rounded bg-slate-900 border border-slate-800 text-violet-400">
                    <ClipboardList className="w-6 h-6" />
                  </div>
                  <div>
                    <span className="text-[10px] font-mono text-slate-500 block uppercase">Target Investigation Docket</span>
                    <select 
                      value={uiState.selectedCaseId || "CASE-2026-A99"}
                      onChange={(e) => setUiState(prev => ({ ...prev, selectedCaseId: e.target.value }))}
                      className="bg-transparent border-none text-slate-100 font-semibold cursor-pointer outline-none font-display text-sm uppercase"
                    >
                      {cases.map(c => (
                        <option key={c.id} value={c.id} className="bg-slate-950 text-slate-100">{c.name} ({c.id})</option>
                      ))}
                    </select>
                  </div>
                </div>

                <div className="flex gap-2">
                  <button 
                    onClick={handleCompileCaseReport}
                    disabled={isCompilingReport}
                    className="px-4 py-2 rounded-lg bg-violet-600 hover:bg-violet-500 text-white font-mono text-xs font-bold uppercase transition-all shadow-md shadow-violet-950/20 cursor-pointer disabled:bg-slate-800"
                  >
                    {isCompilingReport ? "Compiling Analysis..." : "Compile Cyber Dossier Report"}
                  </button>
                </div>
              </div>

              {/* Printable Compiled Report Core Console */}
              {compiledReport ? (
                <div className="p-6 rounded-2xl bg-neutral-950 border border-slate-900 space-y-4">
                  <div className="flex justify-between items-center border-b border-slate-900 pb-3">
                    <span className="text-xs font-mono text-slate-550 flex items-center gap-1.5">
                      <Clock className="w-4 h-4 text-violet-400" />
                      <span>Certified Forensic Output (Console text)</span>
                    </span>

                    <div className="flex gap-2 text-xs font-mono">
                      <button 
                        onClick={() => window.print()}
                        className="px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-850 text-slate-400 hover:text-slate-200 border border-slate-800 cursor-pointer flex items-center gap-1"
                      >
                        <Printer className="w-3.5 h-3.5" /> Print Page
                      </button>
                      <button 
                        onClick={() => downloadForensicReport(activeCase.name, activeCase.id, compiledReport, "pdf")}
                        className="px-2.5 py-1 rounded bg-violet-950/40 hover:bg-violet-900/50 text-violet-400 border border-violet-500/10 cursor-pointer flex items-center gap-1"
                      >
                        <Download className="w-3.5 h-3.5" /> PDF
                      </button>
                      <button 
                        onClick={() => downloadForensicReport(activeCase.name, activeCase.id, compiledReport, "docx")}
                        className="px-2.5 py-1 rounded bg-blue-950/40 hover:bg-blue-900/50 text-blue-400 border border-blue-500/10 cursor-pointer flex items-center gap-1"
                      >
                        <Download className="w-3.5 h-3.5" /> DOCX
                      </button>
                    </div>
                  </div>

                  <pre className="font-mono text-slate-300 text-xs text-left whitespace-pre-wrap leading-relaxed h-[360px] overflow-y-auto bg-slate-950/60 p-4 rounded-lg border border-slate-900 select-text">
                    {compiledReport || "Compilation generated clean logs."}
                  </pre>
                </div>
              ) : (
                <div className="py-20 text-center text-slate-550 bg-slate-950 border border-slate-900 rounded-2xl">
                  <FileText className="w-12 h-12 text-slate-800 mx-auto stroke-1 mb-2" />
                  <p className="text-sm font-semibold">Ready to generate incident briefings</p>
                  <p className="text-xs max-w-sm mx-auto mt-1">Select an active incident dossier folder references above, and click Compile to synth automated analysis outputs.</p>
                </div>
              )}

            </div>
          )}

          {/* TAB 8: ADMIN CONFIG SETTINGS PANEL */}
          {uiState.currentTab === "settings" && (
            <div className="max-w-2xl mx-auto p-6 rounded-2xl bg-slate-950 border border-slate-900 shadow-xl space-y-6">
              <div className="border-b border-slate-900 pb-4">
                <h2 className="text-xl font-display font-bold text-white uppercase tracking-wider flex items-center gap-2">
                  <Sliders className="w-5 h-5 text-violet-400" />
                  <span>Admin Workspace & Telemetries</span>
                </h2>
                <p className="text-xs text-slate-500 font-mono mt-1">Configure integrated simulation parameters, local SOC tokens, and inspect node variables.</p>
              </div>

              <div className="space-y-4 text-xs font-mono text-slate-400">
                <div className="p-4 rounded-lg bg-slate-900/40 border border-slate-900/80 space-y-3">
                  <span className="text-xs font-semibold text-slate-200 block uppercase font-display select-none">Active Dev Servers Ports Configurations</span>
                  <div className="grid grid-cols-2 gap-4 text-[11px] leading-relaxed">
                    <p>CONTAINER AGENT PORT: <span className="text-emerald-400">3000 (Proxy Active)</span></p>
                    <p>API TELEMETRY INGRESS: <span className="text-emerald-400">ACTIVE</span></p>
                    <p>GEMINI ENDPOINT RESOLVE: <span className="text-emerald-400">EXPRESS COMPLIANT</span></p>
                    <p>NODE RUNTIME FORMAT: <span className="text-emerald-400">TSX DEV ENG</span></p>
                  </div>
                </div>

                <div className="p-4 rounded-lg bg-slate-900/40 border border-slate-900/80 space-y-3 text-[11px]">
                  <span className="text-xs font-semibold text-slate-200 block uppercase font-display select-none">Global Decentralized Forensics Ledger Token</span>
                  <p className="text-slate-500">Authorized telemetry keys utilized for certifying legal evidence integrity hashes automatically.</p>
                  <div className="p-2 rounded bg-slate-950 border border-slate-900 text-violet-400 truncate select-all">
                    f0r3nx-ai-certified-ledger-ecdsa-v3.8-token-99adeb782bcfacb0fa
                  </div>
                </div>
              </div>
            </div>
          )}

        </div>

        {/* Dynamic Warning Notification Alerts ticker footer bar */}
        <footer className="h-6 bg-red-950/20 border-t border-slate-900/80 px-6 flex items-center justify-between text-[11px] font-mono font-medium text-slate-500 select-none shrink-0">
          <div className="flex items-center gap-1.5 text-red-500">
            <span className="h-1.5 w-1.5 rounded-full bg-red-500 shrink-0 select-none" />
            <span className="uppercase font-bold tracking-wider text-[10px]">THREAT OVERWATCH ACTIVE</span>
          </div>
          <span>UTC SERVER STABLE • PORT 3000 ACTIVE</span>
        </footer>

      </main>

      {/* 3. RIGHT OUTLINE: OWLY AI ASSISTANT PANEL */}
      <aside className="w-[340px] border-l border-slate-900 bg-slate-950 flex flex-col shrink-0">
        <RightOwlyPanel 
          currentEvidence={activeEvidenceItem} 
          onAuditCompleted={handleOwlyAuditSignal}
        />
      </aside>

      {/* 4. MODAL DRAWER OVERLAYS */}
      <VirtualDeviceAnalysis 
        isOpen={uiState.sandboxDeviceOpen}
        onClose={() => setUiState(prev => ({ ...prev, sandboxDeviceOpen: false, sandboxTargetEvidenceId: null }))}
        evidence={activeEvidenceItem}
      />

    </div>
  );
}

