import { jsPDF } from "jspdf";

const SEVERITY_ORDER = ["critical", "high", "medium", "low"];

function pad2(n) {
  return String(n).padStart(2, "0");
}

function formatTimestamp(iso) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(
    d.getMinutes()
  )}:${pad2(d.getSeconds())}`;
}

function fileStamp(iso) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "report";
  return `${d.getFullYear()}${pad2(d.getMonth() + 1)}${pad2(d.getDate())}-${pad2(d.getHours())}${pad2(
    d.getMinutes()
  )}${pad2(d.getSeconds())}`;
}

function highestSeverityLabel(counts) {
  for (const sev of SEVERITY_ORDER) {
    if (counts[sev] > 0) return sev;
  }
  return null;
}

/**
 * @param {object} opts
 * @param {string} opts.generatedAt ISO timestamp
 * @param {{ critical: number, high: number, medium: number, low: number }} opts.counts
 * @param {Array<{ line: string, severity: string, category: string, explanation: string, recommended_action: string, mitre_technique?: string }>} opts.anomalies
 */
export function exportAnomalyReportPdf({ generatedAt, counts, anomalies }) {
  const mergedCounts = {
    critical: counts?.critical ?? 0,
    high: counts?.high ?? 0,
    medium: counts?.medium ?? 0,
    low: counts?.low ?? 0,
  };
  const doc = new jsPDF({ unit: "mm", format: "a4", orientation: "portrait" });
  const pageW = doc.internal.pageSize.getWidth();
  const pageH = doc.internal.pageSize.getHeight();
  const margin = 16;
  const contentW = pageW - margin * 2;
  let y = margin;

  const bodySize = 10;
  const smallSize = 9;
  const titleSize = 17;
  const sectionSize = 12;
  const lineH = 5.2;
  const sectionGap = 4;

  const ensureSpace = (neededMm) => {
    if (y + neededMm > pageH - margin) {
      doc.addPage();
      y = margin;
    }
  };

  const writeLines = (lines, size = bodySize, style = "normal") => {
    doc.setFont("helvetica", style);
    doc.setFontSize(size);
    doc.setTextColor(33, 37, 41);
    for (const line of lines) {
      ensureSpace(lineH);
      doc.text(line, margin, y);
      y += lineH;
    }
  };

  const writeWrapped = (label, text, opts = {}) => {
    const { size = bodySize, boldLabel = true } = opts;
    const raw = String(text ?? "").replace(/\r\n/g, "\n").trim() || "—";
    ensureSpace(lineH + 2);
    doc.setFont("helvetica", boldLabel ? "bold" : "normal");
    doc.setFontSize(size);
    doc.setTextColor(55, 65, 81);
    doc.text(label, margin, y);
    y += lineH;

    doc.setFont("helvetica", "normal");
    doc.setTextColor(33, 37, 41);
    const wrapped = doc.splitTextToSize(raw, contentW);
    for (const wline of wrapped) {
      ensureSpace(lineH);
      doc.text(wline, margin, y);
      y += lineH;
    }
    y += 1.5;
  };

  // Title block
  doc.setFillColor(15, 23, 42);
  doc.rect(0, 0, pageW, 34, "F");
  doc.setTextColor(255, 255, 255);
  doc.setFont("helvetica", "bold");
  doc.setFontSize(titleSize);
  doc.text("Log Anomaly Detector", margin, 16);
  doc.setFont("helvetica", "normal");
  doc.setFontSize(11);
  doc.text("Analysis report", margin, 24);
  doc.setFontSize(smallSize);
  doc.setTextColor(226, 232, 240);
  doc.text(`Generated (local): ${formatTimestamp(generatedAt)}`, margin, 30);
  y = 42;

  doc.setTextColor(33, 37, 41);

  // Summary
  doc.setFont("helvetica", "bold");
  doc.setFontSize(sectionSize);
  doc.text("Executive summary", margin, y);
  y += lineH + sectionGap;

  const total = anomalies.length;
  const hi = highestSeverityLabel(mergedCounts);
  const summaryLines = [
    `Total findings: ${total}`,
    `Severity distribution — Critical: ${mergedCounts.critical}, High: ${mergedCounts.high}, Medium: ${mergedCounts.medium}, Low: ${mergedCounts.low}`,
    `ISO timestamp: ${generatedAt}`,
  ];
  if (hi) {
    summaryLines.push(`Highest severity present in this run: ${hi}.`);
  }

  writeLines(summaryLines, bodySize, "normal");
  y += 2;

  doc.setDrawColor(200, 210, 220);
  doc.setLineWidth(0.35);
  ensureSpace(6);
  doc.line(margin, y, pageW - margin, y);
  y += 6;

  // Findings
  doc.setFont("helvetica", "bold");
  doc.setFontSize(sectionSize);
  doc.text("Anomaly findings (full list)", margin, y);
  y += lineH + sectionGap;

  anomalies.forEach((a, i) => {
    const n = i + 1;
    ensureSpace(16);
    const bandTop = y;
    doc.setFillColor(241, 245, 249);
    doc.roundedRect(margin, bandTop, contentW, 7, 1, 1, "F");
    doc.setFont("helvetica", "bold");
    doc.setFontSize(10.5);
    doc.setTextColor(15, 23, 42);
    doc.text(`Finding ${n}`, margin + 2, bandTop + 5);
    y = bandTop + 9;

    doc.setTextColor(33, 37, 41);
    writeWrapped("Log line(s)", String(a.line ?? "—"), { size: smallSize, boldLabel: true });
    writeWrapped("Severity", String(a.severity ?? "—"), { size: smallSize });
    writeWrapped("Category", String(a.category ?? "—"), { size: smallSize });
    writeWrapped("MITRE ATT&CK", String(a.mitre_technique ?? "").trim() || "—", {
      size: smallSize,
    });
    writeWrapped("Explanation", String(a.explanation ?? ""), { size: smallSize });
    writeWrapped("Recommended action", String(a.recommended_action ?? ""), { size: smallSize });

    y += 3;
    doc.setDrawColor(226, 232, 240);
    ensureSpace(4);
    doc.line(margin, y, pageW - margin, y);
    y += 5;
  });

  const name = `anomaly-report-${fileStamp(generatedAt)}.pdf`;
  doc.save(name);
}
