/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

export enum EvidenceType {
  APK = "APK",
  IMAGE = "IMAGE",
  MEMORY_DUMP = "MEMORY_DUMP",
  DISK_IMAGE = "DISK_IMAGE",
  PCAP = "PCAP",
  LOG = "LOG",
  PDF = "PDF",
  URL = "URL"
}

export enum EvidenceCategory {
  MOBILE_MALWARE = "Mobile Malware (Android APK)",
  STEGANOGRAPHY = "Steganographic Payload (JPEG/PNG)",
  RAM_ACQUISITION = "Volatile Memory Dump (RAM)",
  DISK_ACQUISITION = "Forensic Disk Image (E01/DD)",
  NETWORK_TRAFFIC = "Network Packet Capture (PCAP)",
  SYSTEM_LOGS = "Audit Logs & Security Events",
  DOCUMENT_PAYLOAD = "Document Threat / Embedded PDF Vector",
  SUSPICIOUS_PHISHING = "Phishing / Suspicious Endpoint URL",
  UNKNOWN = "Unclassified Digital Artifact"
}

export enum RiskScore {
  LOW = "LOW",
  MEDIUM = "MEDIUM",
  HIGH = "HIGH",
  CRITICAL = "CRITICAL"
}

export interface RecommendedTool {
  name: string;
  category: string;
  action: string;
  description: string;
}

export interface ChainOfCustody {
  id: string;
  evidenceId: string;
  action: string;
  timestamp: string;
  investigator: string;
  sha256: string;
  notes: string;
}

export interface EvidenceItem {
  id: string;
  caseId: string;
  name: string;
  type: EvidenceType;
  size: string;
  hash: string;
  category: EvidenceCategory;
  confidenceScore: number; // 0-100
  riskScore: RiskScore;
  recommendedTools: RecommendedTool[];
  status: "Pending" | "Analyzing" | "Analyzed" | "Error";
  uploadedAt: string;
  investigator: string;
  notes?: string;

  // Analysis result fields populated by Gemini AI model or simulated sandbox
  aiRiskAssessment?: string;
  aiFindingsSummary?: string;
  permissions?: string[];
  networkActivities?: Array<{
    protocol: string;
    destination: string;
    domain: string;
    reputation: string;
    status: "blocked" | "flagged" | "allowed";
  }>;
  suspiciousBehavior?: string[];
  iocDetected?: Array<{
    type: "IP" | "Domain" | "Hash" | "Email";
    value: string;
    threatSeverity: RiskScore;
    mitreMapping?: string;
    reputation: string;
  }>;
}

export interface ForensicCase {
  id: string;
  name: string;
  investigator: string;
  incidentDate: string;
  status: "Active" | "Under Review" | "Completed" | "Archived";
  notes: string;
  evidenceIds: string[];
  createdAt: string;
}

export interface OwlyMessage {
  id: string;
  sender: "user" | "owly";
  text: string;
  timestamp: string;
  reasoning?: string; // OWLY reasoning display
  agentName?: string; // Evidence Agent, Threat Agent, etc.
}

export interface ThreatIntelIOC {
  id: string;
  type: "IP" | "Domain" | "Hash" | "Email";
  value: string;
  threatSeverity: RiskScore;
  description: string;
  mitreMapping: string;
  observedDate: string;
  source: string;
}

export interface UIState {
  currentTab: "dashboard" | "new-investigation" | "upload" | "ai-assistant" | "tools" | "intel" | "reports" | "cases" | "settings";
  selectedCaseId: string | null;
  selectedEvidenceId: string | null;
  sandboxDeviceOpen: boolean;
  sandboxTargetEvidenceId: string | null;
  sandboxIsRunning: boolean;
}

export interface SystemNotification {
  id: string;
  title: string;
  message: string;
  type: "info" | "warning" | "alert" | "success";
  timestamp: string;
  read: boolean;
}
