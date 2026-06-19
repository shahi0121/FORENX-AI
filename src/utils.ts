/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

// Format timestamp cleanly
export function formatTimestamp(isoString: string): string {
  try {
    const d = new Date(isoString);
    return d.toLocaleString("en-US", {
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit"
    });
  } catch {
    return isoString;
  }
}

// Generate random SHA-256 likeness representing uploaded item verification
export function generateSHA256(): string {
  return Array.from({ length: 64 }, () => Math.floor(Math.random() * 16).toString(16)).join("");
}

// Synthesize and download structured files (PDF / DOCX formats represented as formatted forensic dossiers)
export function downloadForensicReport(caseName: string, fileName: string, content: string, format: "pdf" | "docx") {
  const sanitizedName = caseName.toLowerCase().replace(/[^a-z0-9]/g, "-");
  const extension = format === "pdf" ? "pdf" : "docx";
  const filename = `FORENX_REPORT_${sanitizedName}_${Date.now()}.${extension}`;

  let finalContent = "";
  if (format === "pdf") {
    // Generate legalistic PDF styling container text
    finalContent = `%PDF-1.4\n%${String.fromCharCode(226, 227, 207, 211)}\n\n`;
    finalContent += `1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n`;
    finalContent += `2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n`;
    finalContent += `3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n`;
    finalContent += `4 0 obj\n<< /Length ${content.length + 100} >>\nstream\n`;
    finalContent += `BT\n/F1 10 Tf\n12 TL\n50 750 Td\n`;
    
    // Split and output text lines
    const lines = content.split("\n");
    lines.forEach((line) => {
      // Escape parentheses in text stream
      const escaped = line.replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
      finalContent += `(${escaped}) Tj T*\n`;
    });
    
    finalContent += `ET\nendstream\nendobj\n`;
    finalContent += `5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n`;
    finalContent += `xref\n0 6\n0000000000 65535 f\n`;
    finalContent += `trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n%%EOF`;
  } else {
    // Generate formatted rich text document headers for representation as .docx
    finalContent = `FORENX AI CERTIFIED INCIDENT REPORT DOSSIER\n`;
    finalContent += `================================================================================\n`;
    finalContent += `METADATA HEADER: MICROSOFT WORD OPENXML FORMATTED ENVELOPE\n`;
    finalContent += `VERSION: 1.0 (SECURE RECORD)\n`;
    finalContent += `================================================================================\n\n`;
    finalContent += content;
  }

  const blob = new Blob([finalContent], { type: format === "pdf" ? "application/pdf" : "application/vnd.openxmlformats-officedocument.wordprocessingml.document" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
