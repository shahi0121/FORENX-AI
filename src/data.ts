/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { ForensicCase, EvidenceItem, ThreatIntelIOC, SystemNotification, EvidenceType, EvidenceCategory, RiskScore } from "./types";

export const initialCases: ForensicCase[] = [
  {
    id: "CASE-2026-A99",
    name: "Operation Cobalt Shadow",
    investigator: "M. Vance",
    incidentDate: "2026-06-12",
    status: "Active",
    notes: "Assumed phishing delivery vector targeting executive credentials. Suspected Android spyware payload and secondary DNS beaconing.",
    evidenceIds: ["EV-001", "EV-002", "EV-003"],
    createdAt: "2026-06-12T04:15:00Z"
  },
  {
    id: "CASE-2026-B12",
    name: "Hyperion Finance Breach",
    investigator: "S. Thorne",
    incidentDate: "2026-05-30",
    status: "Under Review",
    notes: "Unexplained wire transfers detected. Volatile memory dumps acquired from internal ledger server during live attack activity.",
    evidenceIds: ["EV-004"],
    createdAt: "2026-05-31T08:30:00Z"
  },
  {
    id: "CASE-2026-C88",
    name: "Nexus-Grid Drone Hijack",
    investigator: "A. Kincaid",
    incidentDate: "2026-04-15",
    status: "Completed",
    notes: "Intrusion in drone control subnet. Isolated packet capture files analyzed for rogue replay frame orchestrations.",
    evidenceIds: [],
    createdAt: "2026-04-16T12:00:00Z"
  }
];

export const initialEvidence: EvidenceItem[] = [
  {
    id: "EV-001",
    caseId: "CASE-2026-A99",
    name: "bank_verification_system.apk",
    type: EvidenceType.APK,
    size: "18.4 MB",
    hash: "ec0f0c07fe818a7a9de564177d33d906e57a3e5c9b1bd1713d782782bcfacb0f",
    category: EvidenceCategory.MOBILE_MALWARE,
    confidenceScore: 98,
    riskScore: RiskScore.CRITICAL,
    uploadedAt: "2026-06-12T14:22:15Z",
    investigator: "M. Vance",
    notes: "Extracted from download directory of compromised corporate device model SM-G998B.",
    status: "Analyzed",
    permissions: [
      "android.permission.INTERNET",
      "android.permission.RECEIVE_SMS",
      "android.permission.READ_PHONE_STATE",
      "android.permission.SYSTEM_ALERT_WINDOW",
      "android.permission.WRITE_EXTERNAL_STORAGE"
    ],
    networkActivities: [
      { protocol: "HTTPS", destination: "185.220.101.44", domain: "dns-telemetry-server.xyz", reputation: "Known Malicious Tor Exit Node", status: "blocked" },
      { protocol: "HTTP", destination: "91.243.88.19", domain: "api-update-check.ru", reputation: "Flagged C2 Host", status: "flagged" },
      { protocol: "DNS", destination: "8.8.8.8", domain: "dns.google", reputation: "Safe", status: "allowed" }
    ],
    suspiciousBehavior: [
      "Spawns background listener targeting SMS arrival triggers.",
      "Integrates obfuscated APK payload within embedded asset file directories.",
      "Attempts to execute shellcommands calling local binary paths."
    ],
    recommendedTools: [
      { name: "MobSF", category: "Malware Static Analysis", action: "Run static scan", description: "Decrypts package structures and verifies code vulnerability rankings." },
      { name: "YARA", category: "Signature Matching", action: "Search ruleset matches", description: "Verifies matching malware family definitions via structural bytes checks." }
    ],
    iocDetected: [
      { type: "IP", value: "185.220.101.44", threatSeverity: RiskScore.CRITICAL, reputation: "Registered malicious TOR router node", mitreMapping: "T1090 (Proxy)" },
      { type: "Domain", value: "dns-telemetry-server.xyz", threatSeverity: RiskScore.CRITICAL, reputation: "Assigned phishing nexus host name", mitreMapping: "T1566 (Phishing)" }
    ],
    aiRiskAssessment: "Highly critical threat targeting automatic two-factor banking passcodes hijacking. Implements advanced defense evasion via binary packing. Actions indicate high likelihood of automated fraud operations.",
    aiFindingsSummary: "Dynamic sandbox traces verified that bank_verification_system.apk immediately binds interceptors to android.provider.Telephony.SMS_RECEIVED. It establishes an encrypted SSL channel with active command hosts."
  },
  {
    id: "EV-002",
    caseId: "CASE-2026-A99",
    name: "suspicious_image_steg.png",
    type: EvidenceType.IMAGE,
    size: "4.2 MB",
    hash: "a4f89d3170e53a99de564177d33d906e57a3e5c9b1bd1713d782782bcee8c48a",
    category: EvidenceCategory.STEGANOGRAPHY,
    confidenceScore: 85,
    riskScore: RiskScore.MEDIUM,
    uploadedAt: "2026-06-13T09:12:00Z",
    investigator: "M. Vance",
    notes: "Received as corporate mail attachment. High entropy detected in baseline scan.",
    status: "Analyzed",
    permissions: ["Standard Disk Read Scope"],
    networkActivities: [],
    suspiciousBehavior: [
      "Pixel color variation flags anomalous digital signatures.",
      "Appended metadata records trailing past visual file markers (extra trailing bytes).",
      "High entropy profile (7.98) indicating encrypted/obfuscated contents."
    ],
    recommendedTools: [
      { name: "ExifTool", category: "Metadata Inspection", action: "Extract meta headers", description: "Provides raw snapshot profiles, author notes, and compile times." }
    ],
    iocDetected: [
      { type: "Hash", value: "a4f89d3170e53a99de564177d33d906e57a3e5c9b1bd1713d782782bcee8c48a", threatSeverity: RiskScore.MEDIUM, reputation: "Anomalous section signature detected", mitreMapping: "T1027 (Obfuscated Files)" }
    ],
    aiRiskAssessment: "Medium severity risk of custom malware staging. The file structure contains valid image descriptors but appends 412 Kilobytes of raw command code blocks after the IEND PNG segment.",
    aiFindingsSummary: "Static forensic parsing isolated active appended payloads inside suspicious_image_steg.png. Exif headers reveal a simulated device firmware compiling date from 2011, contradicting file generation claims."
  },
  {
    id: "EV-003",
    caseId: "CASE-2026-A99",
    name: "network_diagnostics.pcap",
    type: EvidenceType.PCAP,
    size: "142.1 MB",
    hash: "ff3e0b2170e53a99de5774431d33d906e57a3e5c9b1bd1713d782782bc4eacde1",
    category: EvidenceCategory.NETWORK_TRAFFIC,
    confidenceScore: 90,
    riskScore: RiskScore.HIGH,
    uploadedAt: "2026-06-14T11:45:30Z",
    investigator: "M. Vance",
    notes: "Extracted from office router mirror port covering active attack duration.",
    status: "Analyzed",
    permissions: ["RAW Network Sniffing Capability"],
    networkActivities: [
      { protocol: "HTTP", destination: "194.88.54.10", domain: "download-payload-gateway.ru", reputation: "Active Blacklist Host", status: "blocked" },
      { protocol: "TCP-SYN", destination: "10.0.4.15", domain: "Internal Subnet Active Ports Scan", reputation: "Internal Traffic", status: "flagged" }
    ],
    suspiciousBehavior: [
      "Sub-second packet cyclic requests matching host enumeration actions.",
      "Cleartext transmission of base64 authorization variables inside simple HTTP segments.",
      "TLS connection attempts pointing to dynamic DNS hosting gateways."
    ],
    recommendedTools: [
      { name: "Wireshark", category: "Packet Inspection", action: "Decrypt streams", description: "Performs byte-to-protocol parsing of specific network segments." },
      { name: "Zeek", category: "Security Logging", action: "Filter active nodes", description: "Creates structural summaries of active endpoints, domains, and certificates." }
    ],
    iocDetected: [
      { type: "IP", value: "194.88.54.10", threatSeverity: RiskScore.HIGH, reputation: "Known phishing repository host", mitreMapping: "T1071 (Application Protocols)" }
    ],
    aiRiskAssessment: "High dynamic threats related to corporate intranet scanning. The packets establish rapid cycles targeting ports 445 (SMB) and 3389 (RDP) representing active lateral movement actions.",
    aiFindingsSummary: "Analyzing network_diagnostics.pcap verifies targeted brute forcing attacks. An internal hosts was logged attempting to retrieve payload headers from foreign nodes over plain TCP ports."
  },
  {
    id: "EV-004",
    caseId: "CASE-2026-B12",
    name: "system_ram_snap.raw",
    type: EvidenceType.MEMORY_DUMP,
    size: "4.0 GB",
    hash: "bc4f0e0fde818a7a9de564177d33d906e57a3e5c9b1bd1713d782782bcfa77a1",
    category: EvidenceCategory.RAM_ACQUISITION,
    confidenceScore: 95,
    riskScore: RiskScore.HIGH,
    uploadedAt: "2026-05-31T09:15:00Z",
    investigator: "S. Thorne",
    notes: "Acquired live using WinPmem tool before server shut down sequence.",
    status: "Analyzed",
    permissions: ["Kernel Memory Scope access"],
    networkActivities: [
      { protocol: "TCP", destination: "103.22.40.155", domain: "reverse-c2-channel.net", reputation: "Flagged reverse command shell site", status: "blocked" }
    ],
    suspiciousBehavior: [
      "Injected system threads mapping to anonymous memory sections.",
      "Active socket structures pointing directly to root CMD processes.",
      "Modified lsass.exe process handle pointers."
    ],
    recommendedTools: [
      { name: "Volatility3", category: "RAM Volatile Analysis", action: "Run pslist + pstree", description: "Dumps process lists, handles, network links, and malware shells directly from physical RAM dumps." }
    ],
    iocDetected: [
      { type: "IP", value: "103.22.40.155", threatSeverity: RiskScore.HIGH, reputation: "Active cyber threat server", mitreMapping: "T1059 (Command & Scripting Interpreter)" }
    ],
    aiRiskAssessment: "High danger trace involving terminal host injection. Compromised ledger server contains signs of loaded kernel driver bypasses to hide reverse active terminals.",
    aiFindingsSummary: "Memory sweep of system_ram_snap.raw isolates severe Process Handoff bypasses. Volatility3 patterns flag thread elements actively executing payload arrays inside lsass service parameters."
  }
];

export const initialIOCs: ThreatIntelIOC[] = [
  {
    id: "IOC-001",
    type: "IP",
    value: "185.220.101.44",
    threatSeverity: RiskScore.CRITICAL,
    description: "Known TOR node linked to Command & Control exfiltration channels.",
    mitreMapping: "T1090.003 (Multi-hop Proxy)",
    observedDate: "2026-06-18",
    source: "ForenX Global Threat Feeds"
  },
  {
    id: "IOC-002",
    type: "Domain",
    value: "dns-telemetry-server.xyz",
    threatSeverity: RiskScore.CRITICAL,
    description: "Phishing nexus host executing malware orchestrations and banking spoof vectors.",
    mitreMapping: "T1583.001 (Domains)",
    observedDate: "2026-06-17",
    source: "Microsoft Sentinel Integrations"
  },
  {
    id: "IOC-003",
    type: "IP",
    value: "194.88.54.10",
    threatSeverity: RiskScore.HIGH,
    description: "Ransomware campaign payload repository host based in eastern Europe.",
    mitreMapping: "T1584.004 (Server)",
    observedDate: "2026-06-15",
    source: "IBM QRadar Threat Feeds"
  },
  {
    id: "IOC-004",
    type: "Hash",
    value: "ec0f0c07fe818a7a9de564177d33d906e57a3e5c9b1bd1713d782782bcfacb0f",
    threatSeverity: RiskScore.CRITICAL,
    description: "SHA-256 signature for mobile trojan.intercept.sms overlay infection package.",
    mitreMapping: "T1027 (Obfuscated Files)",
    observedDate: "2026-06-12",
    source: "CrowdStrike Falcon Falcon Intel"
  },
  {
    id: "IOC-005",
    type: "IP",
    value: "45.89.20.12",
    threatSeverity: RiskScore.HIGH,
    description: "Malicious command terminal execution node initiating unauthorized network links.",
    mitreMapping: "T1059 (Command Interpret)",
    observedDate: "2026-06-10",
    source: "ForenX Embedded Honeypots"
  }
];

export const initialNotifications: SystemNotification[] = [
  {
    id: "NT-001",
    title: "New Forensic Assessment Complete",
    message: "Evidence item 'bank_verification_system.apk' classified with 98% confidence score.",
    type: "success",
    timestamp: "10 mins ago",
    read: false
  },
  {
    id: "NT-002",
    title: "High Reputation Threat Detected",
    message: "IOC matching IP '185.220.101.44' localized in target network diagnostics capture file.",
    type: "alert",
    timestamp: "45 mins ago",
    read: false
  },
  {
    id: "NT-003",
    title: "Case Assignment Updated",
    message: "ForenX case B12 assigned under supervision of Investigator S. Thorne.",
    type: "info",
    timestamp: "2 hours ago",
    read: true
  }
];

export const mitreMatrix = [
  { tactic: "Initial Access", id: "TA0001", description: "Delivery of phishing vectors and remote staging links.", techniques: ["Phishing: Spearphishing Link (T1566.002)", "Valid Accounts (T1078)", "External Remote Services (T1133)"] },
  { tactic: "Execution", id: "TA0002", description: "Launch of command strings and trojan binaries.", techniques: ["Command & Scripting Interpreter (T1059)", "Shared Modules execution (T1129)", "Dynamic Code Launching (T1584)"] },
  { tactic: "Persistence", id: "TA0003", description: "Maintaining a footprint inside target processes.", techniques: ["SMS Receiver Broadcasts registry (T1137)", "Registry Run Keys (T1547.001)", "System Service Installation (T1543.003)"] },
  { tactic: "Defense Evasion", id: "TA0005", description: "Bypassing static protection signature arrays.", techniques: ["Code Obfuscation & Packing (T1027)", "Masquerading (T1036)", "Process Injection (T1055)"] },
  { tactic: "Credential Access", id: "TA0006", description: "Exfiltrating private user logins and pins.", techniques: ["LSASS RAM Extraction (T1003.001)", "Overlay Layout spoofing (T1111)", "Input Capture Keylogging (T1056.001)"] },
  { tactic: "Command & Control", id: "TA0011", description: "Remote orchestration with host nodes.", techniques: ["Multi-hop Proxy TOR (T1090.003)", "Application Protocols (T1071.001)", "Dynamic DNS Hosting beacons (T1568.002)"] }
];
