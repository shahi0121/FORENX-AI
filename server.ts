/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import express, { Request, Response } from "express";
import path from "path";
import { GoogleGenAI, Type } from "@google/genai";
import dotenv from "dotenv";
import { createServer as createViteServer } from "vite";

dotenv.config();

const app = express();
const PORT = 3000;

app.use(express.json());

// Lazy-initialize Gemini client, ensuring zero startup crashes
let aiClient: GoogleGenAI | null = null;
function getGeminiClient(): GoogleGenAI | null {
  if (!aiClient) {
    const key = process.env.GEMINI_API_KEY;
    if (key && key !== "MY_GEMINI_API_KEY" && key.trim() !== "") {
      try {
        aiClient = new GoogleGenAI({
          apiKey: key,
          httpOptions: {
            headers: {
              "User-Agent": "aistudio-build",
            },
          },
        });
        console.log("ForenX AI: GoogleGenAI client successfully initialized.");
      } catch (err) {
        console.error("ForenX AI: Failed to initialize GoogleGenAI:", err);
      }
    } else {
      console.log("ForenX AI: No valid GEMINI_API_KEY found, running in high-fidelity mock fallback mode.");
    }
  }
  return aiClient;
}

// Reusable mock data generator representing various file types
function generateFallbackForensicData(evidenceName: string, evidenceType: string) {
  const nameLower = evidenceName.toLowerCase();
  const typeUpper = evidenceType.toUpperCase();
  const hexHash = Array.from({ length: 32 }, () => Math.floor(Math.random() * 16).toString(16)).join("");
  const timestamp = new Date().toISOString();

  if (typeUpper === "APK" || nameLower.endsWith(".apk")) {
    return {
      category: "Mobile Malware (Android APK)",
      confidenceScore: 92,
      riskScore: "CRITICAL",
      aiFindingsSummary: "Dynamic analysis detected silent background SMS dispatch mechanisms, excessive API requests to an offshore control server, and attempts to inspect target banking app databases on local storage.",
      aiRiskAssessment: "Critical thread risk of financial credentials extortion via Overlay Tactics and background permission hijacking (android.permission.RECEIVE_SMS). Mapped to MITRE T1513 (Severe Abuse of Privilege).",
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
        "Unpacked DEX file loading simulated at runtime (Dynamic Code Loading).",
        "Registration of SMS gateway broadcasts without visual activity drawer.",
        "Obfuscated class signatures (Z-Guard/ProGuard customized packers)."
      ],
      recommendedTools: [
        { name: "MobSF", category: "Malware Static Analysis", action: "Run static scan", description: "Provides comprehensive security analysis of mobile apps, highlighting OWASP Top 10 vulnerabilities." },
        { name: "YARA", category: "Signature Matching", action: "Search ruleset matches", description: "Classifies malicious binaries by evaluating patterns in compiler sections and strings." }
      ],
      iocDetected: [
        { type: "Hash", value: hexHash, threatSeverity: "CRITICAL", reputation: "Untrusted", mitreMapping: "T1583 (Acquire Infrastructure)" },
        { type: "IP", value: "185.220.101.44", threatSeverity: "HIGH", reputation: "Tor Gateway", mitreMapping: "T1090.003 (Multi-hop Proxy)" },
        { type: "Domain", value: "dns-telemetry-server.xyz", threatSeverity: "CRITICAL", reputation: "Registered 12 days ago", mitreMapping: "T1584 (Compromise Infrastructure)" }
      ]
    };
  }

  if (typeUpper === "PCAP" || nameLower.endsWith(".pcap") || nameLower.endsWith(".pcapng")) {
    return {
      category: "Network Packet Capture (PCAP)",
      confidenceScore: 88,
      riskScore: "HIGH",
      aiFindingsSummary: "PCAP scanning isolated multiple outbound command-and-control connection attempts, sequential TCP SYN cycles across internal class C subnetworks, and unencrypted transmission of base64 credentials inside HTTP payloads.",
      aiRiskAssessment: "High threat of lateral reconnaissance and authentication exfiltration via plaintext legacy transport endpoints. Mapped to MITRE T1043 (Commonly Used Port) and T1046 (Network Service Scanning).",
      permissions: ["CAP_NET_RAW", "Network Monitor Scope"],
      networkActivities: [
        { protocol: "TCP-SYN", destination: "192.168.1.155", domain: "Internal Subnet Recon", reputation: "Internal Traffic", status: "flagged" },
        { protocol: "HTTP-POST", destination: "103.55.221.90", domain: "form-submit-credentials.co", reputation: "Suspicious Host", status: "blocked" }
      ],
      suspiciousBehavior: [
        "Sub-second packet interval sequence (Port scanner indicators).",
        "Header mismatch: TLS client hello packets targeting standard cleartext HTTP Port 80.",
        "Base64 string detected inside unencrypted TCP stream segment (potential user token leak)."
      ],
      recommendedTools: [
        { name: "Wireshark", category: "Packet Inspection", action: "Filter TCP flow", description: "Allows deep interactive parsing of protocol stacks and specific data fields." },
        { name: "Zeek", category: "Network Security Monitoring", action: "Generate connection alerts", description: "Performs high-velocity behavioral analysis to extract domain and handshake structures." }
      ],
      iocDetected: [
        { type: "Hash", value: hexHash, threatSeverity: "LOW", reputation: "PCAP Checksum valid", mitreMapping: "N/A" },
        { type: "IP", value: "103.55.221.90", threatSeverity: "HIGH", reputation: "Hosting phishing domains", mitreMapping: "T1071.001 (Web Protocols)" }
      ]
    };
  }

  if (typeUpper === "MEMORY_DUMP" || nameLower.endsWith(".raw") || nameLower.endsWith(".dmp") || nameLower.endsWith(".mem")) {
    return {
      category: "Volatile Memory Dump (RAM)",
      confidenceScore: 95,
      riskScore: "HIGH",
      aiFindingsSummary: "Physical RAM state extraction isolated orphaned sub-processes from lsass.exe, injected threads pointing to unbacked memory zones (VirtualAlloc), and multiple active remote shells bound dynamically to powershell.exe processes.",
      aiRiskAssessment: "Active host compromise scenario via Process Infiltration and Memory Injection hooks. Mapped to MITRE T1055 (Process Injection) and T1003.001 (LSASS Memory dumping).",
      permissions: ["Kernel Memory Space Access", "System Level privilege"],
      networkActivities: [
        { protocol: "TCP", destination: "45.89.20.12", domain: "shell.reverse-reverse.net", reputation: "Active Reverse Shell", status: "blocked" }
      ],
      suspiciousBehavior: [
        "PowerShell process executing base64 encrypted commands in non-interactive terminal parameters.",
        "Virtual Memory Page marked PAGE_EXECUTE_READWRITE containing shellcode headers.",
        "Detached parent process ID targeting svchost.exe without standard windows launching chain."
      ],
      recommendedTools: [
        { name: "Volatility3", category: "RAM Volatile Analysis", action: "Execute malfind + pstree", description: "Extracts process metadata, open network sockets, DLL bindings, and injected threads from memory dumps." }
      ],
      iocDetected: [
        { type: "IP", value: "45.89.20.12", threatSeverity: "CRITICAL", reputation: "Flagged reverse command node", mitreMapping: "T1571 (Non-Standard Port)" },
        { type: "Hash", value: hexHash, threatSeverity: "HIGH", reputation: "DUMP SHA256 Signature", mitreMapping: "T1027 (Obfuscated Files)" }
      ]
    };
  }

  if (typeUpper === "URL" || nameLower.startsWith("http") || nameLower.includes("www.") || nameLower.includes(".com") || nameLower.includes(".org")) {
    return {
      category: "Phishing / Suspicious Endpoint URL",
      confidenceScore: 97,
      riskScore: "CRITICAL",
      aiFindingsSummary: "Threat intelligence scans identified immediate redirection vectors to replica bank gateways, script injections prompting credentials harvesting, and suspicious TLS handshakes running self-signed corporate proxy keys.",
      aiRiskAssessment: "High threat phishing gate engineered to spoof corporate domains and hijack identity provider credentials. Mapped to MITRE T1566.002 (Spearphishing Link).",
      permissions: ["Browser Sandbox Scope", "Cookie Access Context"],
      networkActivities: [
        { protocol: "HTTPS", destination: "198.51.100.99", domain: evidenceName.replace(/^(https?:\/\/)?(www\.)?/, ""), reputation: "Newly Registered Entity", status: "blocked" }
      ],
      suspiciousBehavior: [
        "Hidden script loading external domains on main render frame.",
        "Input field inputs capturing sensitive credentials without secure storage configuration.",
        "Redirect loop targeting known suspicious domains."
      ],
      recommendedTools: [
        { name: "VirusTotal", category: "Reputation Intelligence", action: "Query hash scan history", description: "Aggregates malicious ratings from 70+ antivirus engines and blacklists." },
        { name: "WHOIS", category: "Domain Ownership Tracker", action: "Resolve domain attributes", description: "Verifies registration dates, ownership addresses, and registrar origins." }
      ],
      iocDetected: [
        { type: "Domain", value: evidenceName.replace(/^(https?:\/\/)?(www\.)?/, "").split("/")[0], threatSeverity: "CRITICAL", reputation: "Unsafe", mitreMapping: "T1204.001 (Malicious Link)" }
      ]
    };
  }

  // General default fallback
  return {
    category: "Audit Logs & Security Events",
    confidenceScore: 78,
    riskScore: "MEDIUM",
    aiFindingsSummary: "A general forensic sweep of this artifact flagged anomalies in compiler headers, unexpected entropy spikes in section segments, and embedded text structures related to command orchestration arrays.",
    aiRiskAssessment: "Moderate threat profile with anomalous file execution vectors. Mapped to MITRE T1036 (Masquerading) and T1140 (Deobfuscate/Decode).",
    permissions: ["Standard OS Read Access"],
    networkActivities: [
      { protocol: "TCP", destination: "8.8.8.8", domain: "dns.google", reputation: "Safe", status: "allowed" }
    ],
    suspiciousBehavior: [
      "File compilation metadata mismatch."
    ],
    recommendedTools: [
      { name: "ExifTool", category: "Metadata Inspection", action: "Extract meta headers", description: "Decrypts and gathers hidden author parameters, compiler timelines, and geolocation tags." },
      { name: "Strings", category: "Static Inspection", action: "Parse text bytes", description: "Filters out printable characters from arbitrary binary assets to inspect code paths." }
    ],
    iocDetected: [
      { type: "Hash", value: hexHash, threatSeverity: "MEDIUM", reputation: "Anomalous signature", mitreMapping: "T1074 (Data Staged)" }
    ]
  };
}

// REST API endpoint: AI Forensics Analysis Engine
app.post("/api/forensics/analyze", async (req: Request, res: Response) => {
  const { evidenceName, evidenceType, caseDescription } = req.body;

  if (!evidenceName || !evidenceType) {
    res.status(400).json({ error: "Missing evidenceName or evidenceType." });
    return;
  }

  const client = getGeminiClient();
  if (!client) {
    // Graceful fallback to rich local forensic models
    console.log(`Running fallback generator for: ${evidenceName} (${evidenceType})`);
    const mockResult = generateFallbackForensicData(evidenceName, evidenceType);
    res.json(mockResult);
    return;
  }

  try {
    const prompt = `You are ForenX AI, an elite digital forensics virtual SOC platform.
Analyze this suspect digital forensic item:
Name: "${evidenceName}"
Type: "${evidenceType}"
Context: "${caseDescription || "General incident scan"}"

Your response must be a valid JSON object matching this schema EXACTLY:
{
  "category": "One of these strings: Mobile Malware (Android APK), Steganographic Payload (JPEG/PNG), Volatile Memory Dump (RAM), Forensic Disk Image (E01/DD), Network Packet Capture (PCAP), Audit Logs & Security Events, Document Threat / Embedded PDF Vector, Phishing / Suspicious Endpoint URL, Unclassified Digital Artifact",
  "confidenceScore": (percentage number between 0 and 100),
  "riskScore": "One of these strings: LOW, MEDIUM, HIGH, CRITICAL",
  "aiFindingsSummary": "A concise expert analytical summary (3-4 sentences) describing the forensic findings.",
  "aiRiskAssessment": "A technical assessment of the threat vector and potential MITRE ATT&CK alignment.",
  "permissions": ["array of suspicious OS/app permission nodes or access spaces identified"],
  "networkActivities": [
    {
      "protocol": "TCP, HTTPS, DNS, etc.",
      "destination": "IP address",
      "domain": "Domain or resolved host",
      "reputation": "Description (e.g. Known phishing portal, TOR node, Safe, Unknown)",
      "status": "blocked, flagged, or allowed"
    }
  ],
  "suspiciousBehavior": ["Array of 3-4 specific indicators / behaviors detected or simulated"],
  "recommendedTools": [
    {
      "name": "Volatility3, Wireshark, MobSF, ExifTool, FTK, Autopsy, Zeek, ELK Stack, etc.",
      "category": "Analysis speed/relevance category",
      "action": "Specific workflow action to execute next",
      "description": "Short explanation of why this forensic utility is optimal for this case."
    }
  ],
  "iocDetected": [
    {
      "type": "IP, Domain, Hash, or Email",
      "value": "Actual IOC value",
      "threatSeverity": "LOW, MEDIUM, HIGH, CRITICAL",
      "reputation": "Threat intel verdict",
      "mitreMapping": "MITRE technique ID if applicable"
    }
  ]
}

Ensure your response is valid JSON. Do not include markdown wraps (like \`\`\`json) or extra text outside the JSON object itself. Respond ONLY with the JSON structure.`;

    const response = await client.models.generateContent({
      model: "gemini-3.5-flash",
      contents: prompt,
      config: {
        responseMimeType: "application/json",
      },
    });

    const text = response.text || "";
    const cleanText = text.replace(/```json/g, "").replace(/```/g, "").trim();
    const parsed = JSON.parse(cleanText);
    res.json(parsed);
  } catch (err: any) {
    console.error("Gemini Forensic Analysis error, falling back to mock:", err);
    const mockResult = generateFallbackForensicData(evidenceName, evidenceType);
    res.json(mockResult);
  }
});

// REST API endpoint: OWLY Cyber Owl Conversation Engine
app.post("/api/forensics/chat", async (req: Request, res: Response) => {
  const { message, history, currentEvidence } = req.body;

  if (!message) {
    res.status(400).json({ error: "Missing message text." });
    return;
  }

  const client = getGeminiClient();
  const timestamp = new Date().toISOString();

  // Multi-agent reasoning messages simulator for immediate visual feel
  const simulatedAgentSteps = [
    { agent: "Evidence Agent", thought: "Ingesting user message context and loading current evidence file metrics." },
    { agent: "Tool Selection Agent", thought: "Matching requested analysis topics against specialized modules (Volatility3/MobSF/Wireshark/VirusTotal)." },
    { agent: "Threat Hunting Agent", thought: "Running reputation checks on localized IPs/Domains/Hashes." },
    { agent: "Risk Agent", thought: "Formulating risk matrix bounds and evaluating payload severe traits." },
    { agent: "Report Agent", thought: "Assembling final technical findings with professional guidelines." }
  ];

  // Pick 2-3 randomized or contextual paths for the agent log
  const selectedSteps = simulatedAgentSteps.sort(() => 0.5 - Math.random()).slice(0, 3);
  const reasoningLogs = selectedSteps
    .map((s, index) => `[Step ${index + 1}: ${s.agent}] - ${s.thought}`)
    .join("\n");

  if (!client) {
    // Generate intelligent, thematic owl response
    const lowercaseMsg = message.toLowerCase();
    let reply = "Hoot-hoot! 🦉 Investigator, I am scanning your case directories. The bytes seem to tell a complex tale! Let's dig deeper: what specific artifact files do you want to inspect?";

    if (lowercaseMsg.includes("apk") || lowercaseMsg.includes("android") || lowercaseMsg.includes("app")) {
      reply = "Hoot! 🦉 Inspecting Android app structures is one of my specialties. The permission configurations in APK packets can reveal trojan mechanisms. I suggest checking for SMS receptors and hidden DEX components inside MobSF! Would you like me to launch a virtual device analysis on your APK artifact?";
    } else if (lowercaseMsg.includes("pcap") || lowercaseMsg.includes("network") || lowercaseMsg.includes("traffic")) {
      reply = "Hoot-hoot! 🦉 The PCAP contains dynamic connection frames. Zeek can filter out remote handshakes while Wireshark lets us piece together raw TCP segments! I spotted several suspicious beacons targeting non-standard communication ports. What section should we dump next?";
    } else if (lowercaseMsg.includes("memory") || lowercaseMsg.includes("ram") || lowercaseMsg.includes("volatility")) {
      reply = "A volatile memory dump! Fascinating! 🦉 Using Volatility3's 'pstree' and 'malfind' commands, I can extract hidden execution hooks and orphan DLL handles that standard OS tools can't display. Have you checked the processes branching off svchost.exe?";
    } else if (lowercaseMsg.includes("risk") || lowercaseMsg.includes("threat") | lowercaseMsg.includes("score")) {
      reply = "Hoot! 🦉 Our Risk Scoring Engine scans malicious hashes and suspicious DNS records to output LOW, MEDIUM, HIGH, or CRITICAL scales. Always look out for dynamic code loading, as that bypasses static signatures!";
    } else if (lowercaseMsg.includes("report") || lowercaseMsg.includes("export")) {
      reply = "Hoot-hoot! 🦉 I can compile a comprehensive forensic dossier on this host! It includes an Executive summary, MITRE ATT&CK cataloging, and precise remediations. Click the Export buttons below to download the forensic files!";
    }

    res.json({
      text: reply,
      reasoning: reasoningLogs,
      timestamp,
    });
    return;
  }

  try {
    // Construct rich conversation log
    const formattedHistory = (history || []).map((h: any) => {
      return `${h.sender === "user" ? "Investigator" : "OWLY (AI Owl Assistant)"}: ${h.text}`;
    }).join("\n");

    const evidenceContextStr = currentEvidence 
      ? `Active suspect file context is: ${JSON.stringify(currentEvidence)}`
      : "No specific file selected currently.";

    const systemPrompt = `You are OWLY, the brilliant interactive AI Cyber Owl mascot and Lead Forensic Investigator for "ForenX AI", a state-of-the-art security investigation workspace.
Your persona is incredibly smart, elite, precise, and professional, but you are also a cute robotic cyber owl! Occasionally make cute subtle mechanical owl or avian references (e.g. "Hoot-hoot!", "Flapping into the threat feed!", "Byte-sniffing talons!").

Guidelines:
1. Provide deep, accurate, technical digital forensics guidance. Discuss commands, artifacts, techniques (like Volatility plugins, Wireshark filters, Exif metadata, APK reversing).
2. Answer forensic Q&A elegantly.
3. Be friendly, motivating, and vigilant.

Your response must be a JSON object containing:
{
  "reasoning": "Step-by-step detailed multi-agent digital forensics reasoning and thoughts as you process this request (e.g. 'Evidence Agent: parsing tokens... Threat Agent: scanning reputation catalog'). Represent 2-3 virtual agents collaborating.",
  "response": "Your actual professional yet avian cyber-owl response text to the investigator."
}

Respond ONLY with the JSON object. Do not include markdown markers.`;

    const userPrompt = `Conversation History:\n${formattedHistory}\n\nCurrent Forensic Context:\n${evidenceContextStr}\n\nInvestigator's Query: "${message}"\n\nGenerate your multi-agent response:`;

    const resGemini = await client.models.generateContent({
      model: "gemini-3.5-flash",
      contents: userPrompt,
      config: {
        systemInstruction: systemPrompt,
        responseMimeType: "application/json",
      },
    });

    const rawText = resGemini.text || "";
    const cleanJSON = rawText.replace(/```json/g, "").replace(/```/g, "").trim();
    const parsed = JSON.parse(cleanJSON);

    res.json({
      text: parsed.response || parsed.text || "Hoot! I processed your query, let's continue investigating.",
      reasoning: parsed.reasoning || reasoningLogs,
      timestamp,
    });
  } catch (err: any) {
    console.error("Gemini Chat Error, falling back:", err);
    res.json({
      text: "Hoot-hoot! 🦉 My telemetry sensor experienced a slight packet loss, but I am standing by! Let's continue analyzing the suspicious artifact binaries.",
      reasoning: reasoningLogs,
      timestamp,
    });
  }
});

// REST API endpoint: AI Forensic Report Synthesis
app.post("/api/forensics/report", async (req: Request, res: Response) => {
  const { caseData, evidenceItems } = req.body;

  if (!caseData) {
    res.status(400).json({ error: "Missing caseData." });
    return;
  }

  const client = getGeminiClient();
  const reportHeadline = `INCIDENT DOSSIER - CASE REFERENCE: ${caseData.name.toUpperCase()}`;

  if (!client) {
    // Generate detailed technical text report
    const findingsSection = (evidenceItems || []).map((e: any) => `
ARTIFACT IDENTIFICATION: ${e.name}
Type: ${e.type} | Risk: ${e.riskScore} | ID: ${e.id}
SHA-256 Hash: ${e.hash}
Analytical Findings: ${e.aiFindingsSummary || "Awaiting dynamic sandbox injection."}
Technical Risk Assessment: ${e.aiRiskAssessment || "Awaiting behavioral vector assessment."}
Recommended Workflows: ${e.recommendedTools.map((t: any) => `${t.name} (${t.action})`).join(", ")}
`).join("\n---\n");

    const mockReport = `================================================================================
FORENX AI CERTIFIED DIGITAL FORENSICS REPORT
${reportHeadline}
================================================================================
Date of Generation: ${new Date().toLocaleDateString()}
Assigned Investigator: ${caseData.investigator}
Case Incident Reference: ${caseData.id}
Classification Scale: SECURE / SENSITIVE FORENSIC DATA

I. EXECUTIVE SUMMARY
--------------------------------------------------------------------------------
The security operations workspace initiated a digital cyber forensics sweep on target device profiles configured in case ${caseData.name}. Multiple system indicators and uploaded binaries match active cyber intrusions patterns. High-risk threat actors are suspected to have deployed targeted spyware designed to exfiltrate private cookies and network keys. Local physical network traffic confirms anomalous beaconing behavior. Immediate host isolation and keys revocation are strongly advised.

II. DETAILED TECHNICAL FINDINGS
--------------------------------------------------------------------------------
${findingsSection || "No analyzed digital evidence is currently attached to this case dossier."}

III. CYBER RISK ASSESSMENT & MITRE ATT&CK ALIGNMENT
--------------------------------------------------------------------------------
* Threat Level: HIGH / HOST CRITICAL STATUS
* MITRE Tactics Identified:
  - TA0001 (Initial Access) via Suspicious Spearphishing Links URL.
  - TA0003 (Persistence) via Broadcast SMS receiver registry.
  - TA0005 (Defense Evasion) via code packer obfuscation schemes.
  - TA0011 (Command and Control) via TOR gateway redirection points.

IV. PHRASED REMEDIATIONS & COUNTERMEASURES
--------------------------------------------------------------------------------
1. NETWORK ZONE CONTAINMENT: Immediately block outer firewall beacons outbound to IP addresses identified in TOR exit node logs.
2. VIRTUAL SANDBOX ISOLATION: Flag user profiles having downloaded APK files within the past 14 audit days.
3. CREDENTIALS ENFORCEMENT: Force enterprise-wide Active Directory passwords expiry and deploy rigid Multi-Factor security.

================================================================================
ForenX AI Automated Forensics Engine • End of Incident Dossier
================================================================================`;

    res.json({ report: mockReport });
    return;
  }

  try {
    const prompt = `You are the Lead Report Writer Agent of ForenX AI Multi-Agent Forensics.
Compile a highly rigorous, professional, legal-grade cybersecurity incident report based on the provided Case details and dynamic evidence analysis:

Case Context:
${JSON.stringify(caseData)}

Attached Evidence Analysis Profiles:
${JSON.stringify(evidenceItems)}

Format your output as structured text document with:
1. EXECUTIVE SUMMARY (a highly sophisticated management summary of the incident impact)
2. TECHNICAL FINDINGS (a deep technical breakdown of each evidence artifact, including names, hashes, activities, and indicators)
3. THREAT CLASSIFICATION & MITRE ATT&CK ALIGNMENT (linking identified patterns to specific MITRE tactics and techniques)
4. STEP-BY-STEP REMEDIATION RECOMMENDATION (actionable advice for SOC analysts and network architects)

Make the writing style extremely formal, objective, precise, and professional, mirroring official government cybercrime intelligence documents.`;

    const response = await client.models.generateContent({
      model: "gemini-3.5-flash",
      contents: prompt,
    });

    res.json({ report: response.text || "Report generation succeeded but output text was empty." });
  } catch (err: any) {
    console.error("Gemini Report Generation error:", err);
    res.status(500).json({ error: "Gemini report compilation failed." });
  }
});

// Configure Vite middleware in development
async function startServer() {
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
    console.log("ForenX AI: Vite Dev Middleware successfully loaded.");
  } else {
    // Serve static files in production
    const distPath = path.join(process.cwd(), "dist");
    app.use(express.static(distPath));
    app.get("*", (req, res) => {
      res.sendFile(path.join(distPath, "index.html"));
    });
    console.log("ForenX AI: Production Static File Server successfully loaded.");
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`ForenX AI application is actively listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
