import { useCallback, useMemo, useRef, useState } from "react";
import "./App.css";

const LOG_FILE_MAX_BYTES = 4 * 1024 * 1024;

function isAcceptedLogFile(file) {
  const name = file.name.toLowerCase();
  if (name.endsWith(".log") || name.endsWith(".txt")) return true;
  return file.type === "text/plain";
}

const SAMPLE_SSH_BRUTEFORCE_LOGS = `Apr 20 08:41:03 web-prod-01 sshd[18422]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.91  user=root
Apr 20 08:41:05 web-prod-01 sshd[18422]: Failed password for root from 203.0.113.91 port 48291 ssh2
Apr 20 08:41:07 web-prod-01 sshd[18422]: Failed password for root from 203.0.113.91 port 48291 ssh2
Apr 20 08:41:10 web-prod-01 sshd[18422]: message repeated 2 times: [ Failed password for root from 203.0.113.91 port 48291 ssh2 ]
Apr 20 08:41:12 web-prod-01 sshd[18433]: Invalid user oracle from 198.51.100.44 port 37102
Apr 20 08:41:12 web-prod-01 sshd[18433]: pam_unix(sshd:auth): check pass; user unknown
Apr 20 08:41:14 web-prod-01 sshd[18433]: Failed password for invalid user oracle from 198.51.100.44 port 37102 ssh2
Apr 20 08:41:15 web-prod-01 sshd[18433]: Connection closed by invalid user oracle 198.51.100.44 port 37102 [preauth]
Apr 20 08:41:18 web-prod-01 sshd[18441]: Invalid user postgres from 198.51.100.44 port 37118
Apr 20 08:41:20 web-prod-01 sshd[18441]: Failed password for invalid user postgres from 198.51.100.44 port 37118 ssh2
Apr 20 08:41:21 web-prod-01 sshd[18441]: Failed password for invalid user postgres from 198.51.100.44 port 37118 ssh2
Apr 20 08:41:23 web-prod-01 sshd[18441]: Received disconnect from 198.51.100.44 port 37118:11: Bye Bye [preauth]
Apr 20 08:41:23 web-prod-01 sshd[18441]: Disconnected from invalid user postgres 198.51.100.44 port 37118 [preauth]
Apr 20 08:41:27 web-prod-01 sshd[18452]: Invalid user admin from 203.0.113.91 port 48305
Apr 20 08:41:29 web-prod-01 sshd[18452]: Failed password for invalid user admin from 203.0.113.91 port 48305 ssh2
Apr 20 08:41:31 web-prod-01 sshd[18452]: Failed password for invalid user admin from 203.0.113.91 port 48305 ssh2
Apr 20 08:41:33 web-prod-01 sshd[18452]: Failed password for invalid user admin from 203.0.113.91 port 48305 ssh2
Apr 20 08:41:35 web-prod-01 sshd[18452]: error: maximum authentication attempts exceeded for invalid user admin from 203.0.113.91 port 48305 ssh2 [preauth]
Apr 20 08:41:35 web-prod-01 sshd[18452]: Disconnecting authenticating user admin 203.0.113.91 port 48305: Too many authentication failures [preauth]
Apr 20 08:42:01 web-prod-01 sshd[18471]: reverse mapping checking getaddrinfo for scanner.example.invalid [203.0.113.120] failed - POSSIBLE BREAK-IN ATTEMPT!
Apr 20 08:42:01 web-prod-01 sshd[18471]: Invalid user git from 203.0.113.120 port 60022
Apr 20 08:42:03 web-prod-01 sshd[18471]: Failed password for invalid user git from 203.0.113.120 port 60022 ssh2
Apr 20 08:42:44 web-prod-01 sshd[18502]: Accepted publickey for deploy from 192.0.2.10 port 55102 ssh2: RSA SHA256:bG9jYWwta2V5LWR1bW15Cg==
Apr 20 08:42:44 web-prod-01 sshd[18502]: pam_unix(sshd:session): session opened for user deploy by (uid=0)`;

const SEVERITY_ORDER = ["critical", "high", "medium", "low"];

const SEVERITY_META = {
  critical: { label: "Critical", className: "sev-critical" },
  high: { label: "High", className: "sev-high" },
  medium: { label: "Medium", className: "sev-medium" },
  low: { label: "Low", className: "sev-low" },
};

function severityStyles(severity) {
  switch (severity) {
    case "critical":
      return {
        border: "rgba(248, 113, 113, 0.45)",
        glow: "rgba(248, 113, 113, 0.14)",
        badge: "#fecaca",
        badgeBg: "rgba(248, 113, 113, 0.2)",
        accentLine: "var(--critical)",
      };
    case "high":
      return {
        border: "rgba(251, 146, 60, 0.45)",
        glow: "rgba(251, 146, 60, 0.12)",
        badge: "#fed7aa",
        badgeBg: "rgba(251, 146, 60, 0.18)",
        accentLine: "var(--high)",
      };
    case "medium":
      return {
        border: "rgba(251, 191, 36, 0.4)",
        glow: "rgba(251, 191, 36, 0.1)",
        badge: "#fde68a",
        badgeBg: "rgba(251, 191, 36, 0.16)",
        accentLine: "var(--medium)",
      };
    case "low":
    default:
      return {
        border: "rgba(56, 189, 248, 0.4)",
        glow: "rgba(34, 211, 238, 0.12)",
        badge: "#bae6fd",
        badgeBg: "rgba(56, 189, 248, 0.16)",
        accentLine: "var(--low)",
      };
  }
}

function countBySeverity(anomalies) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const a of anomalies) {
    const s = String(a.severity || "").toLowerCase();
    if (s in counts) counts[s] += 1;
  }
  return counts;
}

function SeveritySummary({ counts, total }) {
  return (
    <section className="severity-summary" aria-label="Severity breakdown">
      <div className="severity-summary__head">
        <h2 className="severity-summary__title">Threat summary</h2>
        <span className="severity-summary__total">{total} finding{total !== 1 ? "s" : ""}</span>
      </div>
      <div
        className="severity-summary__bar"
        role="img"
        aria-label={`Critical ${counts.critical}, High ${counts.high}, Medium ${counts.medium}, Low ${counts.low}`}
      >
        {SEVERITY_ORDER.map((sev) => {
          const count = counts[sev];
          return (
            <div
              key={sev}
              className={`severity-summary__segment ${SEVERITY_META[sev].className}`}
              style={{ flexGrow: count, flexBasis: 0, minWidth: 0 }}
            />
          );
        })}
      </div>
      <ul className="severity-summary__legend">
        {SEVERITY_ORDER.map((sev) => (
          <li key={sev} className={`severity-summary__chip ${SEVERITY_META[sev].className}`}>
            <span className="severity-summary__chip-dot" aria-hidden />
            <span className="severity-summary__chip-label">{SEVERITY_META[sev].label}</span>
            <span className="severity-summary__chip-count">{counts[sev]}</span>
          </li>
        ))}
      </ul>
    </section>
  );
}

export default function App() {
  const [logs, setLogs] = useState("");
  const [anomalies, setAnomalies] = useState([]);
  const [resultBatch, setResultBatch] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [uploadError, setUploadError] = useState(null);
  const [isFileOver, setIsFileOver] = useState(false);
  const [severityViewFilter, setSeverityViewFilter] = useState("all");
  const fileInputRef = useRef(null);
  const dragDepth = useRef(0);

  const sortedAnomalies = useMemo(() => {
    const rank = (s) => SEVERITY_ORDER.indexOf(s);
    return [...anomalies].sort((a, b) => {
      const ra = rank(a.severity);
      const rb = rank(b.severity);
      if (ra !== rb) return ra - rb;
      return String(a.line ?? "").localeCompare(String(b.line ?? ""));
    });
  }, [anomalies]);

  const severityCounts = useMemo(() => countBySeverity(anomalies), [anomalies]);
  const totalFindings = anomalies.length;

  const visibleAnomalies = useMemo(() => {
    if (severityViewFilter === "all") return sortedAnomalies;
    return sortedAnomalies.filter(
      (a) => String(a.severity || "").toLowerCase() === severityViewFilter
    );
  }, [sortedAnomalies, severityViewFilter]);

  const loadSampleLogs = useCallback(() => {
    setLogs(SAMPLE_SSH_BRUTEFORCE_LOGS);
    setError(null);
    setUploadError(null);
  }, []);

  const ingestFiles = useCallback(
    async (fileList) => {
      if (!fileList?.length || loading) return;
      const files = Array.from(fileList);
      const accepted = files.filter(isAcceptedLogFile);
      if (!accepted.length) {
        setUploadError("Only .log or .txt files (or plain text MIME) are supported.");
        return;
      }
      for (const f of accepted) {
        if (f.size > LOG_FILE_MAX_BYTES) {
          setUploadError(`“${f.name}” is too large (max 4 MB).`);
          return;
        }
      }
      try {
        const parts = [];
        for (const f of accepted) {
          const text = await f.text();
          parts.push(accepted.length > 1 ? `--- ${f.name} ---\n${text}` : text);
        }
        setLogs(parts.join("\n\n"));
        setUploadError(null);
        setError(null);
      } catch {
        setUploadError("Could not read that file. Try saving as UTF-8 text.");
      }
    },
    [loading]
  );

  const onLogDragEnter = useCallback(
    (e) => {
      if (loading) return;
      e.preventDefault();
      e.stopPropagation();
      const types = e.dataTransfer?.types ? Array.from(e.dataTransfer.types) : [];
      if (!types.includes("Files")) return;
      dragDepth.current += 1;
      if (dragDepth.current === 1) setIsFileOver(true);
    },
    [loading]
  );

  const onLogDragLeave = useCallback((e) => {
    e.preventDefault();
    e.stopPropagation();
    dragDepth.current = Math.max(0, dragDepth.current - 1);
    if (dragDepth.current === 0) setIsFileOver(false);
  }, []);

  const onLogDragOver = useCallback((e) => {
    if (loading) return;
    e.preventDefault();
    e.stopPropagation();
    if (e.dataTransfer) e.dataTransfer.dropEffect = "copy";
  }, [loading]);

  const onLogDrop = useCallback(
    (e) => {
      e.preventDefault();
      e.stopPropagation();
      dragDepth.current = 0;
      setIsFileOver(false);
      if (loading) return;
      void ingestFiles(e.dataTransfer?.files ?? null);
    },
    [ingestFiles, loading]
  );

  const onFileInputChange = useCallback(
    (e) => {
      const list = e.target.files;
      void ingestFiles(list);
      e.target.value = "";
    },
    [ingestFiles]
  );

  const downloadReport = useCallback(async () => {
    if (!sortedAnomalies.length) return;
    const { exportAnomalyReportPdf } = await import("./exportAnomalyReportPdf.js");
    exportAnomalyReportPdf({
      generatedAt: new Date().toISOString(),
      counts: severityCounts,
      anomalies: sortedAnomalies,
    });
  }, [sortedAnomalies, severityCounts]);

  const analyze = useCallback(async () => {
    setError(null);
    setUploadError(null);
    setLoading(true);
    setAnomalies([]);
    try {
      const res = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ logs }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.error || `Request failed (${res.status})`);
      }
      setAnomalies(Array.isArray(data.anomalies) ? data.anomalies : []);
      setResultBatch((b) => b + 1);
      setSeverityViewFilter("all");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Something went wrong");
    } finally {
      setLoading(false);
    }
  }, [logs]);

  const showSummary = !loading && totalFindings > 0;

  return (
    <div className="app">
      <header className="dash-header">
        <div className="dash-header__bg" aria-hidden />
        <div className="dash-header__inner">
          <div className="dash-header__brand">
            <div className="dash-header__logo" aria-hidden>
              <svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg">
                <path
                  d="M16 2L4 8v10c0 7.2 5.1 13.9 12 16 6.9-2.1 12-8.8 12-16V8L16 2z"
                  stroke="currentColor"
                  strokeWidth="1.5"
                  strokeLinejoin="round"
                />
                <path d="M11 16l3 3 7-7" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </div>
            <div>
              <p className="dash-header__eyebrow">Security analytics</p>
              <h1 className="dash-header__title">Log Anomaly Detector</h1>
            </div>
          </div>
          <p className="dash-header__tagline">
            Ingest raw system and authentication logs, classify anomalies, and export operator-ready
            actions—powered by Claude.
          </p>
          <div className="dash-header__meta">
            <span className="dash-header__pill">
              <span className="dash-header__pulse" aria-hidden />
              Live analysis
            </span>
            <span className="dash-header__divider" aria-hidden />
            <span className="dash-header__muted">Model-assisted triage · SOC workflow</span>
          </div>
        </div>
      </header>

      <main className="dash-main">
        {showSummary ? (
          <SeveritySummary counts={severityCounts} total={totalFindings} />
        ) : null}

        <section className="panel input-panel">
          <div className="panel-head">
            <div className="panel-head__text">
              <h2>Log ingest</h2>
              <p className="panel-head__hint">
                Paste logs, drag in a .log / .txt file, browse to upload—or load a sample.
              </p>
            </div>
            <div className="panel-head__actions">
              <button
                type="button"
                className="btn-secondary"
                onClick={loadSampleLogs}
                disabled={loading}
              >
                Load Sample Logs
              </button>
              <button
                type="button"
                className="primary"
                onClick={analyze}
                disabled={loading || !logs.trim()}
              >
                {loading ? (
                  <>
                    <span className="primary__spinner" aria-hidden />
                    Analyzing
                  </>
                ) : (
                  "Run analysis"
                )}
              </button>
            </div>
          </div>
          <div
            className={`log-dropzone${isFileOver ? " log-dropzone--active" : ""}`}
            onDragEnter={onLogDragEnter}
            onDragLeave={onLogDragLeave}
            onDragOver={onLogDragOver}
            onDrop={onLogDrop}
            role="region"
            aria-label="Log text and file drop area"
          >
            <input
              ref={fileInputRef}
              type="file"
              className="visually-hidden"
              accept=".log,.txt,text/plain"
              multiple
              onChange={onFileInputChange}
              aria-label="Choose log file"
              tabIndex={-1}
            />
            <div className="log-dropzone__editor">
              {isFileOver && !loading ? (
                <div className="log-dropzone__overlay" aria-hidden>
                  <span className="log-dropzone__overlay-inner">
                    <span className="log-dropzone__overlay-title">Drop to load</span>
                    <span className="log-dropzone__overlay-sub">.log or .txt · UTF-8</span>
                  </span>
                </div>
              ) : null}
              <textarea
                className="log-input"
                value={logs}
                onChange={(e) => {
                  setLogs(e.target.value);
                  setUploadError(null);
                }}
                placeholder={"# Example\n2025-04-01T12:00:01Z sshd[1234]: Failed password for invalid user admin from 203.0.113.10 port 22 ssh2"}
                spellCheck={false}
              />
            </div>
            <div className="log-dropzone__footer">
              <button
                type="button"
                className="log-dropzone__browse"
                onClick={() => fileInputRef.current?.click()}
                disabled={loading}
              >
                Browse files…
              </button>
              <span className="log-dropzone__meta">.log or .txt · up to 4 MB · multiple files merge with headers</span>
            </div>
          </div>
          {uploadError ? <p className="upload-error">{uploadError}</p> : null}
          {error ? <p className="error">{error}</p> : null}
        </section>

        <section className="panel results-panel">
          <div className="panel-head">
            <div className="panel-head__text">
              <h2>Anomaly queue</h2>
              {!loading && totalFindings > 0 ? (
                <p className="panel-head__hint">
                  {severityViewFilter === "all"
                    ? `${totalFindings} item(s) ranked by severity`
                    : `Showing ${visibleAnomalies.length} of ${totalFindings} (${SEVERITY_META[severityViewFilter].label})`}
                </p>
              ) : (
                <p className="panel-head__hint">Results appear after a successful run</p>
              )}
            </div>
            {totalFindings > 0 && !loading ? (
              <div className="panel-head__actions">
                <button type="button" className="btn-secondary" onClick={downloadReport}>
                  Download Report
                </button>
              </div>
            ) : null}
          </div>

          {loading ? (
            <div className="empty-state">
              <div className="spinner" aria-hidden />
              <p className="empty-state__title">Correlating signals</p>
              <p className="empty-state__sub">Sending normalized events to the model…</p>
            </div>
          ) : sortedAnomalies.length === 0 && !error ? (
            <div className="empty-state empty-state--idle">
              <div className="empty-state__icon" aria-hidden>
                <svg viewBox="0 0 48 48" fill="none" xmlns="http://www.w3.org/2000/svg">
                  <rect x="6" y="10" width="36" height="28" rx="3" stroke="currentColor" strokeWidth="1.5" />
                  <path d="M6 18h36" stroke="currentColor" strokeWidth="1.5" />
                  <circle cx="14" cy="14" r="1.5" fill="currentColor" />
                  <circle cx="19" cy="14" r="1.5" fill="currentColor" />
                </svg>
              </div>
              <p className="empty-state__title">Awaiting log stream</p>
              <p className="empty-state__sub">
                Drag in a .log / .txt file, load sample SSH auth logs, or paste your own—then run analysis.
              </p>
            </div>
          ) : (
            <>
              {totalFindings > 0 && !loading ? (
                <div className="results-filters" role="toolbar" aria-label="Filter results by severity">
                  <span className="results-filters__label" id="results-filter-label">
                    Show
                  </span>
                  <div className="results-filters__group" aria-labelledby="results-filter-label">
                    <button
                      type="button"
                      className={`filter-chip filter-chip--all${severityViewFilter === "all" ? " is-active" : ""}`}
                      onClick={() => setSeverityViewFilter("all")}
                      aria-pressed={severityViewFilter === "all"}
                    >
                      All
                    </button>
                    {SEVERITY_ORDER.map((sev) => (
                      <button
                        key={sev}
                        type="button"
                        className={`filter-chip filter-chip--${sev}${severityViewFilter === sev ? " is-active" : ""}`}
                        onClick={() => setSeverityViewFilter(sev)}
                        aria-pressed={severityViewFilter === sev}
                      >
                        {SEVERITY_META[sev].label}
                        <span className="filter-chip__count">{severityCounts[sev]}</span>
                      </button>
                    ))}
                  </div>
                </div>
              ) : null}
              {visibleAnomalies.length === 0 ? (
                <div className="empty-state empty-state--filter">
                  <p className="empty-state__title">No matching findings</p>
                  <p className="empty-state__sub">
                    There are no {SEVERITY_META[severityViewFilter].label} findings in this run. Pick another
                    severity or show all.
                  </p>
                  <button
                    type="button"
                    className="btn-secondary filter-reset"
                    onClick={() => setSeverityViewFilter("all")}
                  >
                    Show all severities
                  </button>
                </div>
              ) : (
                <ul className="card-list">
                  {visibleAnomalies.map((a, idx) => {
                    const s = severityStyles(a.severity);
                    return (
                      <li
                        key={`${resultBatch}-${idx}-${severityViewFilter}`}
                        className="card card--enter"
                        style={{
                          "--card-i": idx,
                          "--accent-line": s.accentLine,
                          borderColor: s.border,
                          boxShadow: `0 0 0 1px ${s.border}, 0 20px 48px -12px ${s.glow}`,
                        }}
                      >
                        <span className="card__accent" aria-hidden />
                        <div className="card-top">
                          <span
                            className="severity-pill"
                            style={{ color: s.badge, background: s.badgeBg }}
                          >
                            {a.severity}
                          </span>
                          {a.mitre_technique ? (
                            <span className="mitre-pill">{a.mitre_technique}</span>
                          ) : null}
                          <span className="category">{a.category}</span>
                        </div>
                        <div className="log-excerpt-block">
                          <span className="log-excerpt-label">Involved log line(s)</span>
                          <pre className="log-excerpt">{a.line}</pre>
                        </div>
                        <p className="explanation">{a.explanation}</p>
                        <div className="action-block">
                          <span className="action-label">Recommended action</span>
                          <p className="action-text">{a.recommended_action}</p>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              )}
            </>
          )}
        </section>
      </main>
    </div>
  );
}
