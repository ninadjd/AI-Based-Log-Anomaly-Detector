import path from "node:path";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";
import express from "express";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
dotenv.config({ path: path.resolve(__dirname, "../.env") });
dotenv.config({ path: path.resolve(__dirname, ".env"), override: true });
import cors from "cors";
import Anthropic from "@anthropic-ai/sdk";

const app = express();
const PORT = Number(process.env.PORT) || 3001;

app.use(cors({ origin: true }));
app.use(express.json({ limit: "2mb" }));

const anthropic = new Anthropic({
  apiKey: process.env.ANTHROPIC_API_KEY,
});

const MODEL = "claude-sonnet-4-6";

const SYSTEM = `You are an expert cybersecurity analyst specializing in log forensics.
Analyze the following system/auth logs and identify ALL anomalies, 
suspicious patterns, and security threats.

For each finding return a JSON array with objects containing:
- line: the exact log line or lines involved
- severity: "critical" | "high" | "medium" | "low"
- category: e.g. "Brute Force", "Privilege Escalation", "Unusual Hours Access", 
  "Failed Auth Spike", "Lateral Movement", "Impossible Travel", etc.
- explanation: plain English explanation of why this is suspicious
- recommended_action: specific next step a security analyst should take
- mitre_technique: closest MITRE ATT&CK technique ID if applicable

Look for: repeated failed logins, off-hours access, root login attempts, 
new user creation, sudo abuse, geographic anomalies, port scanning patterns,
service crashes, and any deviation from normal baseline behavior.

Return ONLY valid JSON. No markdown. No explanation outside the JSON.`;

function extractJsonArray(text) {
  const trimmed = text.trim();
  const fence = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = fence ? fence[1].trim() : trimmed;
  const start = candidate.indexOf("[");
  const end = candidate.lastIndexOf("]");
  if (start === -1 || end === -1 || end <= start) {
    throw new Error("Model response did not contain a JSON array");
  }
  return JSON.parse(candidate.slice(start, end + 1));
}

function normalizeLineField(value) {
  if (value == null) return "—";
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  if (typeof value === "object") {
    try {
      return JSON.stringify(value).slice(0, 8000);
    } catch {
      return "—";
    }
  }
  const s = String(value).replace(/\r\n/g, "\n").trim();
  return s ? s.slice(0, 8000) : "—";
}

function normalizeAnomalies(raw) {
  if (!Array.isArray(raw)) {
    throw new Error("Parsed JSON is not an array");
  }
  const allowed = new Set(["low", "medium", "high", "critical"]);
  return raw.map((item) => {
    return {
      line: normalizeLineField(item.line),
      severity: allowed.has(String(item.severity).toLowerCase())
        ? String(item.severity).toLowerCase()
        : "medium",
      category: String(item.category ?? "unknown").slice(0, 120),
      explanation: String(item.explanation ?? "").slice(0, 2000),
      recommended_action: String(
        item.recommended_action ?? item.recommendedAction ?? ""
      ).slice(0, 2000),
      mitre_technique: String(
        item.mitre_technique ?? item.mitreTechnique ?? ""
      )
        .trim()
        .slice(0, 120),
    };
  });
}

app.post("/api/analyze", async (req, res) => {
  try {
    if (!process.env.ANTHROPIC_API_KEY) {
      return res.status(500).json({
        error: "Server misconfiguration: ANTHROPIC_API_KEY is not set",
      });
    }

    const logs = req.body?.logs;
    if (typeof logs !== "string" || !logs.trim()) {
      return res.status(400).json({ error: "Request body must include logs (string)" });
    }

    const message = await anthropic.messages.create({
      model: MODEL,
      max_tokens: 4096,
      system: SYSTEM,
      messages: [
        {
          role: "user",
          content: `Analyze the following logs:\n\n${logs}`,
        },
      ],
    });

    const textBlock = message.content.find((b) => b.type === "text");
    const text = textBlock?.type === "text" ? textBlock.text : "";
    const anomalies = normalizeAnomalies(extractJsonArray(text));

    res.json({ anomalies });
  } catch (err) {
    console.error(err);
    const message =
      err instanceof Error ? err.message : "Failed to analyze logs";
    res.status(500).json({ error: message });
  }
});

app.get("/api/health", (_req, res) => {
  res.json({ ok: true, model: MODEL });
});

app.listen(PORT, () => {
  console.log(`API listening on http://localhost:${PORT}`);
});
