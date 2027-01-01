
import { useEffect, useMemo, useState } from "react";
import {
  ShieldCheck,
  Activity,
  FileText,
  Upload,
  ScanSearch,
  AlertTriangle,
  CheckCircle,
  RefreshCw,
  Database,
  LayoutDashboard,
  Search,
  Download,
  X,
  Server,
  Clock3,
  ShieldAlert,
  FileSearch,
  ChevronRight,
  Wifi,
  WifiOff,
  Trash2
} from "lucide-react";
import "./App.css";

const API = "http://127.0.0.1:8000";

const EMPTY_STATS = {
  total_scans: 0,
  blocked: 0,
  redacted: 0,
  warnings: 0,
  allowed: 0,
  average_risk: 0
};

function normalizeFindingTypes(value) {
  if (Array.isArray(value)) return value;

  if (typeof value === "string" && value.trim()) {
    try {
      const parsed = JSON.parse(value);
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return value.split(",").map((item) => item.trim()).filter(Boolean);
    }
  }

  return [];
}

function formatDate(value) {
  if (!value) return "—";

  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);

  return date.toLocaleString();
}

function getDecisionClass(decision) {
  return String(decision || "unknown").toLowerCase();
}

function StatCard({ label, value, icon: Icon, tone, description }) {
  return (
    <article className="stat-card">
      <div className={`stat-icon ${tone}`}>
        <Icon size={20} />
      </div>
      <span className="stat-label">{label}</span>
      <strong className="stat-value">{value}</strong>
      <span className="stat-description">{description}</span>
    </article>
  );
}

function DecisionBadge({ decision }) {
  return (
    <span className={`decision-badge ${getDecisionClass(decision)}`}>
      {decision || "UNKNOWN"}
    </span>
  );
}

function App() {
  const [page, setPage] = useState("dashboard");

  const [backend, setBackend] = useState("Checking...");
  const [lastUpdated, setLastUpdated] = useState(null);

  const [stats, setStats] = useState(EMPTY_STATS);
  const [history, setHistory] = useState([]);

  const [dashboardLoading, setDashboardLoading] = useState(false);
  const [dashboardError, setDashboardError] = useState("");

  const [text, setText] = useState("");
  const [useOllama, setUseOllama] = useState(false);
  const [file, setFile] = useState(null);
  const [activeTab, setActiveTab] = useState("text");
  const [scanLoading, setScanLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [scanError, setScanError] = useState("");

  const [reportSearch, setReportSearch] = useState("");
  const [decisionFilter, setDecisionFilter] = useState("ALL");
  const [typeFilter, setTypeFilter] = useState("ALL");
  const [dateFilter, setDateFilter] = useState("ALL");
  const [selectedReport, setSelectedReport] = useState(null);

  async function checkBackend() {
    try {
      const response = await fetch(`${API}/health`);
      if (!response.ok) throw new Error("Backend unavailable");

      const data = await response.json();
      setBackend(data.status === "ok" ? "Connected" : "Unavailable");
      return true;
    } catch {
      setBackend("Disconnected");
      return false;
    }
  }

  async function refreshDashboard() {
    setDashboardLoading(true);
    setDashboardError("");

    try {
      const [statsResponse, historyResponse] = await Promise.all([
        fetch(`${API}/api/v1/dashboard/stats`),
        fetch(`${API}/api/v1/history?limit=200`)
      ]);

      if (!statsResponse.ok || !historyResponse.ok) {
        throw new Error("Could not load dashboard data.");
      }

      const statsData = await statsResponse.json();
      const historyData = await historyResponse.json();

      const normalizedHistory = (historyData.history || []).map((item) => ({
        ...item,
        finding_types: normalizeFindingTypes(item.finding_types)
      }));

      setStats({
        ...EMPTY_STATS,
        ...statsData
      });

      setHistory(normalizedHistory);
      setLastUpdated(new Date());
      setBackend("Connected");
    } catch (err) {
      setDashboardError(err.message || "Dashboard data unavailable.");
      setBackend("Disconnected");
    } finally {
      setDashboardLoading(false);
    }
  }

  useEffect(() => {
    checkBackend();
    refreshDashboard();
  }, []);

  const decisionCounts = useMemo(() => {
    const counts = {
      ALLOW: 0,
      WARN: 0,
      REDACT: 0,
      BLOCK: 0
    };

    history.forEach((item) => {
      const decision = String(item.decision || "").toUpperCase();
      if (Object.prototype.hasOwnProperty.call(counts, decision)) {
        counts[decision] += 1;
      }
    });

    return counts;
  }, [history]);

  const allowedCount =
    Number(stats.allowed) ||
    Math.max(
      0,
      Number(stats.total_scans || 0) -
        Number(stats.blocked || 0) -
        Number(stats.redacted || 0) -
        Number(stats.warnings || 0)
    );

  const filteredReports = useMemo(() => {
    const now = new Date();

    return history.filter((item) => {
      const decision = String(item.decision || "").toUpperCase();
      const scanType = String(item.scan_type || "").toLowerCase();
      const search = reportSearch.trim().toLowerCase();

      if (decisionFilter !== "ALL" && decision !== decisionFilter) {
        return false;
      }

      if (typeFilter !== "ALL" && scanType !== typeFilter.toLowerCase()) {
        return false;
      }

      if (search) {
        const searchable = [
          item.id,
          item.source,
          item.scan_type,
          item.decision,
          item.risk_score,
          ...(item.finding_types || [])
        ]
          .join(" ")
          .toLowerCase();

        if (!searchable.includes(search)) return false;
      }

      if (dateFilter !== "ALL") {
        const recordDate = new Date(item.created_at);
        if (Number.isNaN(recordDate.getTime())) return false;

        const days = Number(dateFilter);
        const cutoff = new Date(now);
        cutoff.setDate(cutoff.getDate() - days);

        if (recordDate < cutoff) return false;
      }

      return true;
    });
  }, [
    history,
    reportSearch,
    decisionFilter,
    typeFilter,
    dateFilter
  ]);

  async function scanText() {
    if (!text.trim()) {
      setScanError("Enter some text to scan.");
      return;
    }

    setScanLoading(true);
    setScanError("");
    setResult(null);

    try {
      const response = await fetch(`${API}/api/v1/scan/text`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          text,
          use_ollama: useOllama,
          source: "dashboard"
        })
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.detail || "Text scan failed.");
      }

      setResult(data);
      await refreshDashboard();
    } catch (err) {
      setScanError(err.message || "Could not connect to backend.");
    } finally {
      setScanLoading(false);
    }
  }

  async function scanFile() {
    if (!file) {
      setScanError("Select a file first.");
      return;
    }

    setScanLoading(true);
    setScanError("");
    setResult(null);

    try {
      const formData = new FormData();
      formData.append("file", file);

      const response = await fetch(
        `${API}/api/v1/scan/file?use_ollama=${useOllama}&source=dashboard`,
        {
          method: "POST",
          body: formData
        }
      );

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.detail || "File scan failed.");
      }

      setResult(data);
      await refreshDashboard();
    } catch (err) {
      setScanError(err.message || "Could not scan file.");
    } finally {
      setScanLoading(false);
    }
  }

function downloadSanitizedFile() {
  if (
    !result ||
    typeof result.sanitized_text !== "string" ||
    !result.sanitized_text.trim()
  ) {
    setScanError("No sanitized output is available to download.");
    return;
  }

  const originalName = result.filename || "sanitized-document.txt";
//   const safeName = originalName
//     // .replace(/[<>:"/\\|?*\x00-\x1F]/g, "_")
//     .replace(/[<>:"/\\|?*]/g, "_")
// .replace(/[\u0000-\u001F]/g, "_")
//     .replace(/\.[^.]+$/, "");
const safeName = Array.from(originalName, (char) => {
  const code = char.charCodeAt(0);

  return /[<>:"/\\|?*]/.test(char) || code < 32 || code === 127
    ? "_"
    : char;
})
  .join("")
  .replace(/\.[^.]+$/, "");
  const blob = new Blob([result.sanitized_text], {
    type: "text/plain;charset=utf-8"
  });

  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");

  link.href = url;
  link.download = `${safeName || "sanitized-document"}_sanitized.txt`;

  document.body.appendChild(link);
  link.click();
  link.remove();

  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function downloadRedactedPDF() {
  if (
    !result ||
    result.pdf_redaction_status !== "verified" ||
    !result.redacted_pdf_base64
  ) {
    setScanError("No verified redacted PDF is available.");
    return;
  }

  try {
    const binary = atob(result.redacted_pdf_base64);
    const bytes = new Uint8Array(binary.length);

    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }

    const blob = new Blob([bytes], {
      type: "application/pdf"
    });

    const url = URL.createObjectURL(blob);
    const originalName = result.filename || "document.pdf";

    const safeName = Array.from(originalName, (char) => {
      const code = char.charCodeAt(0);

      return /[<>:"/\\|?*]/.test(char) || code < 32 || code === 127
        ? "_"
        : char;
    })
      .join("")
      .replace(/\.pdf$/i, "");

    const link = document.createElement("a");
    link.href = url;
    link.download = `${safeName || "document"}_redacted.pdf`;

    document.body.appendChild(link);
    link.click();
    link.remove();

    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch {
    setScanError("Could not generate the redacted PDF download.");
  }
}

function downloadRedactedOffice() {
  if (
    !result ||
    result.office_redaction_status !== "verified" ||
    !result.redacted_office_base64
  ) {
    setScanError("No verified redacted Office document is available.");
    return;
  }

  try {
    const binary = atob(result.redacted_office_base64);
    const bytes = new Uint8Array(binary.length);

    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }

    const filename = result.redacted_office_filename || "document_redacted";
    const isDocx = filename.toLowerCase().endsWith(".docx");

    const mimeType = isDocx
      ? "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
      : "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";

    const blob = new Blob([bytes], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");

    link.href = url;
    link.download = filename;

    document.body.appendChild(link);
    link.click();
    link.remove();

    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch {
    setScanError("Could not generate the redacted Office document.");
  }
}

  function resetScanner() {
    setText("");
    setFile(null);
    setResult(null);
    setScanError("");

    const fileInput = document.getElementById("scan-file-input");
    if (fileInput) fileInput.value = "";
  }

  function exportReports() {
    if (!filteredReports.length) {
      setDashboardError("There are no matching reports to export.");
      return;
    }

    const headers = [
      "ID",
      "Created At",
      "Source",
      "Scan Type",
      "Decision",
      "Risk Score",
      "Finding Count",
      "Finding Types"
    ];

    const rows = filteredReports.map((item) => [
      item.id,
      item.created_at,
      item.source,
      item.scan_type,
      item.decision,
      item.risk_score,
      item.finding_count,
      (item.finding_types || []).join("; ")
    ]);

    const escapeCSV = (value) =>
      `"${String(value ?? "").replace(/"/g, '""')}"`;

    const csv = [
      headers.map(escapeCSV).join(","),
      ...rows.map((row) => row.map(escapeCSV).join(","))
    ].join("\r\n");

    const blob = new Blob(["\uFEFF" + csv], {
      type: "text/csv;charset=utf-8;"
    });

    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");

    link.href = url;
    link.download = `LeakScopeAI-Reports-${new Date()
      .toISOString()
      .slice(0, 10)}.csv`;

    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  function navigate(nextPage) {
    setPage(nextPage);
    setDashboardError("");
  }

  const pageTitles = {
    dashboard: "Security Dashboard",
    scanner: "Security Scanner",
    reports: "Scan Reports"
  };

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">
            <ShieldCheck size={25} />
          </div>
          <div>
            <h2>LeakScopeAI</h2>
            <span>AI DATA PROTECTION</span>
          </div>
        </div>

        <div className="sidebar-section-label">WORKSPACE</div>

        <nav className="sidebar-nav">
          <button
            className={`nav-item ${page === "dashboard" ? "active" : ""}`}
            onClick={() => navigate("dashboard")}
          >
            <LayoutDashboard size={19} />
            <span>Dashboard</span>
          </button>

          <button
            className={`nav-item ${page === "scanner" ? "active" : ""}`}
            onClick={() => navigate("scanner")}
          >
            <ScanSearch size={19} />
            <span>Security Scanner</span>
          </button>

          <button
            className={`nav-item ${page === "reports" ? "active" : ""}`}
            onClick={() => navigate("reports")}
          >
            <FileText size={19} />
            <span>Scan Reports</span>
          </button>
        </nav>

        <div className="sidebar-bottom">
          <div className="sidebar-section-label">SYSTEM STATUS</div>

          <div className="connection">
            <span className={`status-dot ${backend === "Connected" ? "online" : ""}`} />
            <span>Backend: {backend}</span>
          </div>

          <button className="sidebar-refresh" onClick={checkBackend}>
            <RefreshCw size={15} />
            Check connection
          </button>

          <div className="sidebar-footer">
            <ShieldCheck size={15} />
            Local-first protection
          </div>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div>
            <div className="breadcrumb">LeakScopeAI / Workspace</div>
            <h1>{pageTitles[page]}</h1>
            <p>
              {page === "dashboard" &&
                "Monitor sensitive-data scanning and gateway activity."}
              {page === "scanner" &&
                "Inspect prompts and attachments before sharing them with AI services."}
              {page === "reports" &&
                "Search, review and export your local scan records."}
            </p>
          </div>

          <div className="topbar-actions">
            <div className={`backend-pill ${backend === "Connected" ? "connected" : "disconnected"}`}>
              {backend === "Connected" ? <Wifi size={15} /> : <WifiOff size={15} />}
              {backend}
            </div>

            <button
              className="icon-button"
              onClick={refreshDashboard}
              disabled={dashboardLoading}
              title="Refresh dashboard data"
            >
              <RefreshCw
                size={17}
                className={dashboardLoading ? "spin" : ""}
              />
            </button>
          </div>
        </header>

        {dashboardError && (
          <div className="error-message">
            <AlertTriangle size={17} />
            <span>{dashboardError}</span>
            <button onClick={() => setDashboardError("")}>
              <X size={15} />
            </button>
          </div>
        )}

        {page === "dashboard" && (
          <>
            <section className="welcome-panel">
              <div>
                <span className="eyebrow">LOCAL SECURITY GATEWAY</span>
                <h2>AI Data Loss Prevention</h2>
                <p>
                  Detect and protect sensitive information in prompts and
                  supported attachments before it reaches external AI services.
                </p>

                <button
                  className="primary-button"
                  onClick={() => navigate("scanner")}
                >
                  <ScanSearch size={17} />
                  Start a security scan
                  <ChevronRight size={16} />
                </button>
              </div>

              <div className="welcome-shield">
                <ShieldCheck size={76} />
                <span>PROTECTED WORKSPACE</span>
              </div>
            </section>

            <section className="stats-grid">
              <StatCard
                label="Total scans"
                value={stats.total_scans || 0}
                icon={Database}
                tone="blue"
                description="Recorded scan events"
              />
              <StatCard
                label="Allowed"
                value={allowedCount}
                icon={CheckCircle}
                tone="green"
                description="No blocking action"
              />
              <StatCard
                label="Warnings"
                value={stats.warnings || 0}
                icon={AlertTriangle}
                tone="yellow"
                description="Needs user review"
              />
              <StatCard
                label="Redacted"
                value={stats.redacted || 0}
                icon={ShieldCheck}
                tone="purple"
                description="Sensitive data detected"
              />
              <StatCard
                label="Blocked"
                value={stats.blocked || 0}
                icon={ShieldAlert}
                tone="red"
                description="High-risk scan events"
              />
              <StatCard
                label="Average risk"
                value={`${Number(stats.average_risk || 0).toFixed(1)} / 100`}
                icon={Activity}
                tone="orange"
                description="Across recorded scans"
              />
            </section>

            <div className="dashboard-grid">
              <section className="panel">
                <div className="panel-heading">
                  <div>
                    <h2>Decision distribution</h2>
                    <p>Based on the latest 200 history records loaded.</p>
                  </div>
                  <Activity size={19} />
                </div>

                {Object.entries(decisionCounts).map(([name, count]) => {
                  const total = Object.values(decisionCounts).reduce(
                    (sum, value) => sum + value,
                    0
                  );

                  const percentage = total
                    ? Math.round((count / total) * 100)
                    : 0;

                  return (
                    <div className="distribution-row" key={name}>
                      <div className="distribution-label">
                        <DecisionBadge decision={name} />
                        <strong>{count}</strong>
                      </div>
                      <div className="distribution-track">
                        <div
                          className={`distribution-fill ${name.toLowerCase()}`}
                          style={{ width: `${percentage}%` }}
                        />
                      </div>
                      <span className="distribution-percent">{percentage}%</span>
                    </div>
                  );
                })}
              </section>

              <section className="panel system-panel">
                <div className="panel-heading">
                  <div>
                    <h2>System information</h2>
                    <p>Local service connection status.</p>
                  </div>
                  <Server size={19} />
                </div>

                <div className="system-row">
                  <span>FastAPI backend</span>
                  <strong className={backend === "Connected" ? "text-success" : "text-danger"}>
                    {backend}
                  </strong>
                </div>

                <div className="system-row">
                  <span>API address</span>
                  <strong>127.0.0.1:8000</strong>
                </div>

                <div className="system-row">
                  <span>Database</span>
                  <strong>SQLite</strong>
                </div>

                <div className="system-row">
                  <span>Latest refresh</span>
                  <strong>{lastUpdated ? lastUpdated.toLocaleTimeString() : "Not refreshed"}</strong>
                </div>

                <button
                  className="secondary-button full-width"
                  onClick={refreshDashboard}
                  disabled={dashboardLoading}
                >
                  <RefreshCw size={15} />
                  {dashboardLoading ? "Refreshing..." : "Refresh system data"}
                </button>
              </section>
            </div>

            <section className="panel">
              <div className="panel-heading">
                <div>
                  <h2>Recent scan activity</h2>
                  <p>Latest records from your local SQLite database.</p>
                </div>

                <button
                  className="text-button"
                  onClick={() => navigate("reports")}
                >
                  View all reports <ChevronRight size={15} />
                </button>
              </div>

              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Source</th>
                      <th>Scan type</th>
                      <th>Decision</th>
                      <th>Risk</th>
                      <th>Findings</th>
                    </tr>
                  </thead>
                  <tbody>
                    {history.slice(0, 8).map((item) => (
                      <tr key={item.id}>
                        <td>{formatDate(item.created_at)}</td>
                        <td>{item.source || "—"}</td>
                        <td>{item.scan_type || "—"}</td>
                        <td><DecisionBadge decision={item.decision} /></td>
                        <td>{item.risk_score ?? 0}/100</td>
                        <td>{item.finding_count ?? 0}</td>
                      </tr>
                    ))}

                    {!history.length && (
                      <tr>
                        <td colSpan="6" className="empty-cell">
                          {dashboardLoading
                            ? "Loading activity..."
                            : "No scan records yet. Run your first scan."}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </section>
          </>
        )}

        {page === "scanner" && (
          <>
            <section className="panel scanner-panel">
              <div className="panel-heading">
                <div>
                  <h2>Security Scanner</h2>
                  <p>Choose a scanning method to inspect content locally.</p>
                </div>
                <ScanSearch size={21} />
              </div>

              <div className="scanner-tabs">
                <button
                  className={activeTab === "text" ? "scanner-tab selected" : "scanner-tab"}
                  onClick={() => {
                    setActiveTab("text");
                    setResult(null);
                    setScanError("");
                  }}
                >
                  <FileText size={17} />
                  Text scan
                </button>

                <button
                  className={activeTab === "file" ? "scanner-tab selected" : "scanner-tab"}
                  onClick={() => {
                    setActiveTab("file");
                    setResult(null);
                    setScanError("");
                  }}
                >
                  <Upload size={17} />
                  File scan
                </button>
              </div>

              {activeTab === "text" ? (
                <div className="scanner-form">
                  <label htmlFor="scan-text">Prompt or text content</label>
                  <textarea
                    id="scan-text"
                    className="scan-textarea"
                    value={text}
                    onChange={(event) => setText(event.target.value)}
                    placeholder="Enter text to inspect. Example: Contact me at demo@example.com."
                  />

                  <div className="character-count">
                    {text.length.toLocaleString()} / 100,000 characters
                  </div>
                </div>
              ) : (
                <div className="scanner-form">
                  <label>Attachment</label>
                  <div className="upload-area">
                    <Upload size={34} />
                    <h3>{file ? file.name : "Select a file to scan"}</h3>
                    <p>PDF, PNG, JPG, TIFF, BMP, TXT, DOCX or XLSX</p>
                    {file && (
                      <span className="file-size">
                        {(file.size / (1024 * 1024)).toFixed(2)} MB
                      </span>
                    )}
                    <input
                      id="scan-file-input"
                      type="file"
                      accept=".pdf,.png,.jpg,.jpeg,.bmp,.tif,.tiff,.txt,.docx,.xlsx"
                      onChange={(event) => {
                        setFile(event.target.files?.[0] || null);
                        setResult(null);
                        setScanError("");
                      }}
                    />
                  </div>
                </div>
              )}

              <div className="scanner-controls">
                <label className="checkbox-label">
                  <input
                    type="checkbox"
                    checked={useOllama}
                    onChange={(event) => setUseOllama(event.target.checked)}
                  />
                  <span>Enable local Ollama analysis</span>
                </label>

                <div className="control-actions">
                  <button className="secondary-button" onClick={resetScanner}>
                    <Trash2 size={15} />
                    Clear
                  </button>

                  <button
                    className="primary-button"
                    onClick={activeTab === "text" ? scanText : scanFile}
                    disabled={scanLoading}
                  >
                    <ScanSearch size={17} />
                    {scanLoading
                      ? "Scanning..."
                      : activeTab === "text"
                        ? "Scan text"
                        : "Scan file"}
                  </button>
                </div>
              </div>

              {scanError && (
                <div className="error-message">
                  <AlertTriangle size={17} />
                  {scanError}
                </div>
              )}
            </section>

            {result && (
              <section className="panel scan-result-panel">
                <div className="panel-heading">
                  <div>
                    <h2>Scan result</h2>
                    <p>
                      {result.filename
                        ? `File: ${result.filename}`
                        : "Text analysis completed."}
                    </p>
                  </div>
                  <DecisionBadge decision={result.decision} />
                </div>

                <div className="result-summary">
                  <div className="result-risk">
                    <span>Risk score</span>
                    <strong>{result.risk_score ?? 0}<small> / 100</small></strong>
                    <div className="risk-track">
                      <div
                        className="risk-fill"
                        style={{
                          width: `${Math.min(100, Math.max(0, Number(result.risk_score) || 0))}%`
                        }}
                      />
                    </div>
                  </div>

                  <div className="result-count">
                    <span>Findings detected</span>
                    <strong>{(result.findings || []).length}</strong>
                  </div>
                </div>

                <h3 className="subheading">Detected information</h3>

                {result.findings?.length ? (
                  <div className="finding-list">
                    {result.findings.map((item, index) => (
                      <div className="finding-item" key={`${item.entity_type}-${index}`}>
                        <AlertTriangle size={18} />
                        <div>
                          <strong>{item.entity_type}</strong>
                          <p>{item.text}</p>
                          <span>
                            Confidence: {Number(item.confidence || 0).toFixed(2)}
                            {item.source ? ` · Source: ${item.source}` : ""}
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="success-message">
                    <CheckCircle size={18} />
                    No findings were returned by the detection engine.
                  </div>
                )}

                <h3 className="subheading">Sanitized output</h3>
                <pre className="sanitized-output">
                  {result.sanitized_text || "No sanitized output returned."}
                </pre>

{/* {typeof result.sanitized_text === "string" &&
  result.sanitized_text.trim() && (
    <button
      type="button"
      className="primary-button"
      onClick={downloadSanitizedFile}
    >
      <Download size={16} />
      Download Sanitized TXT
    </button>
  )} */}
  {typeof result.sanitized_text === "string" &&
  result.sanitized_text.trim() && (
    <button
      type="button"
      className="primary-button"
      onClick={downloadSanitizedFile}
    >
      <Download size={16} />
      Download Sanitized TXT
    </button>
  )}

{result.office_redaction_status === "verified" &&
  result.redacted_office_base64 && (
    <button
      type="button"
      className="primary-button"
      onClick={downloadRedactedOffice}
    >
      <Download size={16} />
      Download Redacted {result.redacted_office_filename?.toLowerCase().endsWith(".xlsx") ? "XLSX" : "DOCX"}
    </button>
  )}

{result.pdf_redaction_status === "verified" &&
  result.redacted_pdf_base64 && (
    <button
      type="button"
      className="primary-button"
      onClick={downloadRedactedPDF}
    >
      <Download size={16} />
      Download Redacted PDF
    </button>
  )}


                {result.note && <p className="result-note">{result.note}</p>}
                {result.message && <p className="result-note">{result.message}</p>}
              </section>
            )}
          </>
        )}

        {page === "reports" && (
          <section className="panel reports-panel">
            <div className="panel-heading reports-heading">
              <div>
                <h2>Scan Reports</h2>
                <p>
                  {filteredReports.length} matching records from the latest
                  {history.length === 200 ? " 200 loaded" : ` ${history.length} loaded`}
                  history entries.
                </p>
              </div>

              <div className="report-actions">
                <button
                  className="secondary-button"
                  onClick={refreshDashboard}
                  disabled={dashboardLoading}
                >
                  <RefreshCw size={15} />
                  Refresh
                </button>
                <button
                  className="primary-button"
                  onClick={exportReports}
                  disabled={!filteredReports.length}
                >
                  <Download size={16} />
                  Export CSV
                </button>
              </div>
            </div>

            <div className="report-filters">
              <div className="search-field">
                <Search size={17} />
                <input
                  type="search"
                  value={reportSearch}
                  onChange={(event) => setReportSearch(event.target.value)}
                  placeholder="Search source, ID or finding type..."
                />
              </div>

              <select
                value={decisionFilter}
                onChange={(event) => setDecisionFilter(event.target.value)}
                aria-label="Filter by decision"
              >
                <option value="ALL">All decisions</option>
                <option value="ALLOW">Allow</option>
                <option value="WARN">Warn</option>
                <option value="REDACT">Redact</option>
                <option value="BLOCK">Block</option>
              </select>

              <select
                value={typeFilter}
                onChange={(event) => setTypeFilter(event.target.value)}
                aria-label="Filter by scan type"
              >
                <option value="ALL">All scan types</option>
                <option value="text">Text</option>
                <option value="pdf">PDF</option>
                <option value="image_ocr">Image OCR</option>
                <option value="docx_extraction">DOCX</option>
                <option value="xlsx_extraction">XLSX</option>
              </select>

              <select
                value={dateFilter}
                onChange={(event) => setDateFilter(event.target.value)}
                aria-label="Filter by date"
              >
                <option value="ALL">All dates</option>
                <option value="7">Last 7 days</option>
                <option value="30">Last 30 days</option>
              </select>
            </div>

            <div className="table-wrap">
              <table className="data-table reports-table">
                <thead>
                  <tr>
                    <th>Record</th>
                    <th>Date and time</th>
                    <th>Source</th>
                    <th>Type</th>
                    <th>Decision</th>
                    <th>Risk</th>
                    <th>Findings</th>
                    <th>Details</th>
                  </tr>
                </thead>

                <tbody>
                  {filteredReports.map((item) => (
                    <tr key={item.id}>
                      <td>#{item.id}</td>
                      <td>{formatDate(item.created_at)}</td>
                      <td>{item.source || "—"}</td>
                      <td>{item.scan_type || "—"}</td>
                      <td><DecisionBadge decision={item.decision} /></td>
                      <td>{item.risk_score ?? 0}/100</td>
                      <td>{item.finding_count ?? 0}</td>
                      <td>
                        <button
                          className="details-button"
                          onClick={() => setSelectedReport(item)}
                        >
                          View <ChevronRight size={14} />
                        </button>
                      </td>
                    </tr>
                  ))}

                  {!filteredReports.length && (
                    <tr>
                      <td colSpan="8" className="empty-cell">
                        <FileSearch size={22} />
                        <strong>No matching scan reports</strong>
                        <span>Change your filters or run a new scan.</span>
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>

            <div className="report-footnote">
              <Database size={15} />
              Reports are loaded from the local SQLite history API. The current
              history endpoint returns at most 200 records.
            </div>
          </section>
        )}

        <footer className="app-footer">
          <span>LeakScopeAI · Local-first AI data protection</span>
          <span><ShieldCheck size={14} /> Scanning service: {backend}</span>
        </footer>
      </main>

      {selectedReport && (
        <div
          className="modal-backdrop"
          onClick={() => setSelectedReport(null)}
          role="presentation"
        >
          <section
            className="report-modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="report-modal-title"
            onClick={(event) => event.stopPropagation()}
          >
            <div className="modal-heading">
              <div>
                <span className="eyebrow">SCAN RECORD</span>
                <h2 id="report-modal-title">
                  Report #{selectedReport.id}
                </h2>
              </div>
              <button
                className="icon-button"
                onClick={() => setSelectedReport(null)}
                aria-label="Close report details"
              >
                <X size={19} />
              </button>
            </div>

            <div className="modal-decision">
              <DecisionBadge decision={selectedReport.decision} />
              <strong>{selectedReport.risk_score ?? 0} / 100 risk score</strong>
            </div>

            <div className="detail-grid">
              <div>
                <span>Created</span>
                <strong>{formatDate(selectedReport.created_at)}</strong>
              </div>
              <div>
                <span>Source</span>
                <strong>{selectedReport.source || "—"}</strong>
              </div>
              <div>
                <span>Scan type</span>
                <strong>{selectedReport.scan_type || "—"}</strong>
              </div>
              <div>
                <span>Finding count</span>
                <strong>{selectedReport.finding_count ?? 0}</strong>
              </div>
            </div>

            <h3>Detected entity types</h3>
            {selectedReport.finding_types?.length ? (
              <div className="entity-chips">
                {selectedReport.finding_types.map((type, index) => (
                  <span key={`${type}-${index}`}>{type}</span>
                ))}
              </div>
            ) : (
              <p className="muted-text">No finding types recorded.</p>
            )}

            <p className="modal-note">
              This record contains scan metadata. Original prompt and file
              contents are not available through the current history endpoint.
            </p>

            <button
              className="primary-button full-width"
              onClick={() => setSelectedReport(null)}
            >
              Close details
            </button>
          </section>
        </div>
      )}
    </div>
  );
}

export default App;
