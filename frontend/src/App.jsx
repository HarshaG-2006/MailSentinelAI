
import React, { useEffect, useMemo, useState } from "react";
import "./App.css";

const HISTORY_KEY = "mailsentinel_analysis_history";

// Backend API URL:
// Uses the deployed backend URL when VITE_API_URL is configured.
// Falls back to localhost for local development.
const API_BASE_URL = (
  import.meta.env.VITE_API_URL || "http://127.0.0.1:8000"
).replace(/\/+$/, "");

function App() {
  const [file, setFile] = useState(null);
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const [history, setHistory] = useState(() => {
    try {
      const savedHistory = localStorage.getItem(HISTORY_KEY);

      if (savedHistory) {
        const parsed = JSON.parse(savedHistory);

        if (Array.isArray(parsed)) {
          return parsed;
        }
      }
    } catch (err) {
      console.error("Unable to load analysis history:", err);
    }

    return [];
  });
  const [activePage, setActivePage] = useState("analyzer");

  const [historySearch, setHistorySearch] = useState("");
  const [historyFilter, setHistoryFilter] = useState("ALL");

  // ============================================================
  // ============================================================
  // SAVE HISTORY
  // ============================================================

  useEffect(() => {
    try {
      localStorage.setItem(
        HISTORY_KEY,
        JSON.stringify(history)
      );
    } catch (err) {
      console.error("Unable to save analysis history:", err);
    }
  }, [history]);

  // ============================================================
  // HELPERS
  // ============================================================

  function display(value) {
    if (
      value === null ||
      value === undefined ||
      value === ""
    ) {
      return "Not available";
    }

    return String(value);
  }

  function levelClass(level) {
    const value = String(level || "").toUpperCase();

    if (value === "CRITICAL") return "critical";
    if (value === "HIGH") return "high";
    if (value === "MEDIUM") return "medium";
    if (value === "LOW") return "low";

    return "neutral";
  }

  function getRiskScore(item) {
    return Number(item?.risk_score || 0);
  }

  function getThreatLevel(item) {
    if (item?.threat_level) {
      return String(item.threat_level).toUpperCase();
    }

    const score = getRiskScore(item);

    if (score >= 85) return "CRITICAL";
    if (score >= 60) return "HIGH";
    if (score >= 30) return "MEDIUM";

    return "LOW";
  }

  function getDateLabel(timestamp) {
    if (!timestamp) {
      return "Unknown date";
    }

    try {
      return new Date(timestamp).toLocaleString();
    } catch {
      return "Unknown date";
    }
  }

  // ============================================================
  // COMPONENTS
  // ============================================================

  function RiskBadge({ level }) {
    return (
      <span className={`risk-label ${levelClass(level)}`}>
        {display(level)}
      </span>
    );
  }

  function Indicators({ items }) {
    if (
      !Array.isArray(items) ||
      items.length === 0
    ) {
      return (
        <p className="muted">
          No indicators detected.
        </p>
      );
    }

    return (
      <div className="indicators">
        <h3>⚠️ Security Indicators</h3>

        <ul>
          {items.map((item, index) => (
            <li key={index}>
              {display(item)}
            </li>
          ))}
        </ul>
      </div>
    );
  }

  function Info({ label, value }) {
    return (
      <div className="info-item">
        <strong>{label}</strong>
        <span>{display(value)}</span>
      </div>
    );
  }

  function ScoreCard({ label, score, level }) {
    return (
      <div className="score-card">
        <span>{label}</span>

        <strong>
          {display(score)}/100
        </strong>

        <RiskBadge level={level} />
      </div>
    );
  }

  // ============================================================
  // ANALYZE EMAIL
  // ============================================================

  async function analyzeEmail() {
    if (!file) {
      setError("Please select an .eml file first.");
      return;
    }

    setLoading(true);
    setError("");
    setResult(null);

    try {
      const formData = new FormData();

      formData.append("file", file);

      const response = await fetch(
        `${API_BASE_URL}/analyze`,
        {
          method: "POST",
          body: formData
        }
      );

      let data;

      try {
        data = await response.json();
      } catch {
        throw new Error(
          "The backend returned an invalid response."
        );
      }

      if (!response.ok) {
        throw new Error(
          data?.detail ||
          data?.error ||
          `Analysis failed. Server returned ${response.status}.`
        );
      }

      if (data.error) {
        throw new Error(data.error);
      }

      setResult(data);

      // ========================================================
      // SAVE RESULT TO HISTORY
      // ========================================================

      const historyItem = {
        id: Date.now() + Math.random(),

        analyzedAt: new Date().toISOString(),

        filename: data.filename || file.name,

        subject: data.subject || "No subject",

        from: data.from || "Unknown sender",

        risk_score: Number(data.risk_score || 0),

        threat_level:
          data.threat_level || getThreatLevel(data),

        result: data
      };

      setHistory((previous) => [
        historyItem,
        ...previous
      ]);

    } catch (err) {
      console.error("Email analysis error:", err);

      setError(
        err.message ||
        "Unable to connect to backend. Please check your internet connection and try again."
      );
    } finally {
      setLoading(false);
    }
  }

  // ============================================================
  // OPEN HISTORY RESULT
  // ============================================================

  function openHistoryItem(item) {
    if (!item?.result) {
      return;
    }

    setResult(item.result);
    setFile(null);
    setError("");
    setActivePage("analyzer");

    window.scrollTo({
      top: 0,
      behavior: "smooth"
    });
  }

  // ============================================================
  // DELETE HISTORY ITEM
  // ============================================================

  function deleteHistoryItem(id) {
    setHistory((previous) =>
      previous.filter((item) => item.id !== id)
    );
  }

  // ============================================================
  // CLEAR HISTORY
  // ============================================================

  function clearHistory() {
    const confirmed = window.confirm(
      "Are you sure you want to delete all analysis history?"
    );

    if (!confirmed) {
      return;
    }

    setHistory([]);
  }

  // ============================================================
  // DASHBOARD STATISTICS
  // ============================================================

  const dashboardStats = useMemo(() => {
    const total = history.length;

    const critical = history.filter(
      (item) => getThreatLevel(item) === "CRITICAL"
    ).length;

    const high = history.filter(
      (item) => getThreatLevel(item) === "HIGH"
    ).length;

    const medium = history.filter(
      (item) => getThreatLevel(item) === "MEDIUM"
    ).length;

    const low = history.filter(
      (item) => getThreatLevel(item) === "LOW"
    ).length;

    const average =
      total > 0
        ? Math.round(
            history.reduce(
              (sum, item) => sum + getRiskScore(item),
              0
            ) / total
          )
        : 0;

    return {
      total,
      critical,
      high,
      medium,
      low,
      average
    };
  }, [history]);

  // ============================================================
  // FILTERED HISTORY
  // ============================================================

  const filteredHistory = useMemo(() => {
    return history.filter((item) => {
      const level = getThreatLevel(item);

      const search = historySearch.trim().toLowerCase();

      const matchesSearch =
        !search ||
        String(item.filename || "").toLowerCase().includes(search) ||
        String(item.subject || "").toLowerCase().includes(search) ||
        String(item.from || "").toLowerCase().includes(search);

      const matchesFilter =
        historyFilter === "ALL" ||
        level === historyFilter;

      return matchesSearch && matchesFilter;
    });
  }, [history, historySearch, historyFilter]);

  // ============================================================
  // RENDER DASHBOARD
  // ============================================================

  function renderDashboard() {
    return (
      <div className="dashboard-page">

        <section className="page-heading">
          <div>
            <p className="eyebrow">MAILSENTINELAI</p>

            <h2>Security Dashboard</h2>

            <p>
              Monitor analyzed emails,
              threat levels and security
              activity from one place.
            </p>
          </div>

          <button
            className="primary-button"
            onClick={() => {
              setActivePage("analyzer");

              window.scrollTo({
                top: 0,
                behavior: "smooth"
              });
            }}
          >
            + Analyze New Email
          </button>
        </section>

        {/* STATISTICS */}

        <section className="dashboard-grid">

          <div className="dashboard-stat">
            <span className="stat-icon">📧</span>
            <div>
              <p>Total Emails</p>
              <strong>{dashboardStats.total}</strong>
            </div>
          </div>

          <div className="dashboard-stat critical-stat">
            <span className="stat-icon">🚨</span>
            <div>
              <p>Critical</p>
              <strong>{dashboardStats.critical}</strong>
            </div>
          </div>

          <div className="dashboard-stat high-stat">
            <span className="stat-icon">🔴</span>
            <div>
              <p>High Risk</p>
              <strong>{dashboardStats.high}</strong>
            </div>
          </div>

          <div className="dashboard-stat medium-stat">
            <span className="stat-icon">🟠</span>
            <div>
              <p>Medium Risk</p>
              <strong>{dashboardStats.medium}</strong>
            </div>
          </div>

          <div className="dashboard-stat low-stat">
            <span className="stat-icon">🟢</span>
            <div>
              <p>Low Risk</p>
              <strong>{dashboardStats.low}</strong>
            </div>
          </div>

          <div className="dashboard-stat">
            <span className="stat-icon">📊</span>
            <div>
              <p>Average Risk</p>
              <strong>{dashboardStats.average}/100</strong>
            </div>
          </div>

        </section>

        {/* THREAT DISTRIBUTION */}

        <section className="card">
          <div className="card-heading">
            <div>
              <p className="eyebrow">OVERVIEW</p>
              <h2>Threat Distribution</h2>
            </div>

            <span className="history-count">
              {history.length} analyses
            </span>
          </div>

          {history.length === 0 ? (
            <div className="empty-state">
              <div className="empty-icon">📊</div>
              <h3>No analysis data yet</h3>
              <p>
                Analyze an email to start
                building your security dashboard.
              </p>
            </div>
          ) : (
            <div className="distribution">

              <div className="distribution-row">
                <div><span>🚨 Critical</span></div>
                <strong>{dashboardStats.critical}</strong>
              </div>

              <div className="distribution-row">
                <div><span>🔴 High</span></div>
                <strong>{dashboardStats.high}</strong>
              </div>

              <div className="distribution-row">
                <div><span>🟠 Medium</span></div>
                <strong>{dashboardStats.medium}</strong>
              </div>

              <div className="distribution-row">
                <div><span>🟢 Low</span></div>
                <strong>{dashboardStats.low}</strong>
              </div>

            </div>
          )}
        </section>

        {/* RECENT ANALYSIS */}

        <section className="card">
          <div className="card-heading">
            <div>
              <p className="eyebrow">ACTIVITY</p>
              <h2>Recent Analysis</h2>
            </div>

            <button
              className="secondary-button"
              onClick={() => setActivePage("history")}
            >
              View Full History →
            </button>
          </div>

          {history.length === 0 ? (
            <div className="empty-state">
              <div className="empty-icon">📧</div>
              <h3>No emails analyzed</h3>
              <p>
                Your recent security analyses
                will appear here.
              </p>
            </div>
          ) : (
            <div className="recent-list">
              {history.slice(0, 5).map((item) => (
                <div
                  className="recent-item"
                  key={item.id}
                >

                  <div className="recent-file-icon">
                    {getThreatLevel(item) === "CRITICAL"
                      ? "🚨"
                      : getThreatLevel(item) === "HIGH"
                      ? "🔴"
                      : getThreatLevel(item) === "MEDIUM"
                      ? "🟠"
                      : "🟢"}
                  </div>

                  <div className="recent-info">
                    <strong>{display(item.filename)}</strong>
                    <span>{display(item.subject)}</span>
                    <small>{getDateLabel(item.analyzedAt)}</small>
                  </div>

                  <div className="recent-risk">
                    <strong>{getRiskScore(item)}/100</strong>
                    <RiskBadge level={getThreatLevel(item)} />
                  </div>

                  <button
                    className="view-button"
                    onClick={() => openHistoryItem(item)}
                  >
                    View
                  </button>

                </div>
              ))}
            </div>
          )}
        </section>

      </div>
    );
  }

  // ============================================================
  // RENDER HISTORY
  // ============================================================

  function renderHistory() {
    return (
      <div className="history-page">

        <section className="page-heading">
          <div>
            <p className="eyebrow">MAILSENTINELAI</p>
            <h2>Analysis History</h2>
            <p>
              Review previously analyzed
              email security reports.
            </p>
          </div>

          {history.length > 0 && (
            <button
              className="danger-button"
              onClick={clearHistory}
            >
              🗑 Clear History
            </button>
          )}
        </section>

        {/* SEARCH AND FILTER */}

        <section className="card history-controls">

          <div className="search-box">
            <span>🔍</span>

            <input
              type="text"
              placeholder="Search filename, subject or sender..."
              value={historySearch}
              onChange={(event) =>
                setHistorySearch(event.target.value)
              }
            />
          </div>

          <div className="filter-buttons">
            {[
              "ALL",
              "CRITICAL",
              "HIGH",
              "MEDIUM",
              "LOW"
            ].map((level) => (
              <button
                key={level}
                className={
                  historyFilter === level
                    ? "filter-button active"
                    : "filter-button"
                }
                onClick={() => setHistoryFilter(level)}
              >
                {level}
              </button>
            ))}
          </div>

        </section>

        {/* HISTORY TABLE */}

        <section className="card">

          <div className="card-heading">
            <div>
              <h2>📋 Email Analysis Records</h2>
              <p>
                Showing <strong>{filteredHistory.length}</strong>
                {" "}of{" "}
                <strong>{history.length}</strong>
                {" "}analyses
              </p>
            </div>
          </div>

          {filteredHistory.length === 0 ? (
            <div className="empty-state">
              <div className="empty-icon">🔎</div>
              <h3>No matching analyses</h3>
              <p>
                Try changing your search or risk filter.
              </p>
            </div>
          ) : (
            <div className="history-table-wrapper">
              <table className="history-table">

                <thead>
                  <tr>
                    <th>Email</th>
                    <th>Subject</th>
                    <th>Sender</th>
                    <th>Risk</th>
                    <th>Level</th>
                    <th>Analyzed</th>
                    <th>Action</th>
                  </tr>
                </thead>

                <tbody>
                  {filteredHistory.map((item) => (
                    <tr key={item.id}>

                      <td>
                        <strong>{display(item.filename)}</strong>
                      </td>

                      <td>{display(item.subject)}</td>

                      <td>{display(item.from)}</td>

                      <td>
                        <strong
                          className={`table-risk ${levelClass(
                            getThreatLevel(item)
                          )}`}
                        >
                          {getRiskScore(item)}/100
                        </strong>
                      </td>

                      <td>
                        <RiskBadge level={getThreatLevel(item)} />
                      </td>

                      <td>{getDateLabel(item.analyzedAt)}</td>

                      <td>
                        <div className="table-actions">
                          <button
                            className="view-button"
                            onClick={() => openHistoryItem(item)}
                          >
                            View
                          </button>

                          <button
                            className="delete-button"
                            onClick={() => deleteHistoryItem(item.id)}
                          >
                            Delete
                          </button>
                        </div>
                      </td>

                    </tr>
                  ))}
                </tbody>

              </table>
            </div>
          )}

        </section>

      </div>
    );
  }

  // ============================================================
  // RENDER ANALYZER
  // ============================================================

  function renderAnalyzer() {
    return (
      <div className="analyzer-page">

        <section className="card upload-card">

          <div className="page-heading compact">
            <div>
              <p className="eyebrow">EMAIL SECURITY</p>

              <h2>📨 Email Threat Analyzer</h2>

              <p>
                Upload an email file to detect
                phishing, spoofing, malicious URLs,
                attachments, IPs and domains.
              </p>
            </div>
          </div>

          <div className="upload-area">
            <input
              id="email-file"
              type="file"
              accept=".eml,message/rfc822"
              onChange={(event) => {
                const selectedFile =
                  event.target.files?.[0] || null;

                setFile(selectedFile);
                setResult(null);
                setError("");
              }}
            />

            <label
              htmlFor="email-file"
              className="file-label"
            >
              📁 Choose .eml File
            </label>

            {file && (
              <div className="selected-file">
                <strong>Selected file:</strong>{" "}
                {file.name}
              </div>
            )}
          </div>

          <button
            className="analyze-button"
            onClick={analyzeEmail}
            disabled={loading}
          >
            {loading
              ? "🔄 Analyzing..."
              : "🚀 Analyze Email"}
          </button>

          {error && (
            <div className="error">
              ❌ {error}
            </div>
          )}

        </section>

        {result && renderResults()}

      </div>
    );
  }

  // ============================================================
  // RENDER RESULTS
  // ============================================================

  function renderResults() {
    const contentScore =
      result.risk_breakdown?.content?.risk_score ??
      result.threat_analysis?.risk_score ??
      0;

    const contentLevel =
      result.risk_breakdown?.content?.risk_level ||
      result.threat_analysis?.risk_level ||
      "LOW";

    const senderScore =
      result.risk_breakdown?.sender_spoofing?.risk_score ??
      result.sender_spoofing?.risk_score ??
      0;

    const senderLevel =
      result.risk_breakdown?.sender_spoofing?.risk_level ||
      result.sender_spoofing?.risk_level ||
      "LOW";

    const urlScore =
      result.risk_breakdown?.url_threat?.risk_score ?? 0;

    const urlLevel =
      result.risk_breakdown?.url_threat?.risk_level || "LOW";

    const attachmentScore =
      result.risk_breakdown?.attachment_threat?.risk_score ?? 0;

    const attachmentLevel =
      result.risk_breakdown?.attachment_threat?.risk_level || "LOW";

    const ipScore =
      result.risk_breakdown?.ip_intelligence?.risk_score ?? 0;

    const ipLevel =
      result.risk_breakdown?.ip_intelligence?.risk_level || "LOW";

    const domainScore =
      result.risk_breakdown?.domain_intelligence?.risk_score ?? 0;

    const domainLevel =
      result.risk_breakdown?.domain_intelligence?.risk_level || "LOW";

    return (
      <div className="results">

        {/* THREAT ASSESSMENT */}

        <section className="card risk-card">
          <div className="risk-main">

            <div className="section-title">
              🚨 Threat Assessment
            </div>

            <h2>{display(result.filename)}</h2>

            <p className="risk-description">
              MailSentinelAI security analysis completed.
            </p>

            <div className="risk-score">
              <span className="score-number">
                {display(result.risk_score)}
              </span>

              <span className="score-text">
                Overall Risk Score
              </span>
            </div>

            <RiskBadge level={result.threat_level} />

            <p className="risk-message">
              {getRiskScore(result) >= 85
                ? "Immediate security attention is recommended."
                : getRiskScore(result) >= 60
                ? "Potentially dangerous indicators were detected."
                : getRiskScore(result) >= 30
                ? "Some suspicious indicators were detected."
                : "No significant threat indicators were detected."}
            </p>

          </div>
        </section>

        {/* RISK BREAKDOWN */}

        <section className="card">
          <div className="card-heading">
            <div>
              <p className="eyebrow">SECURITY METRICS</p>
              <h2>📊 Risk Breakdown</h2>
            </div>

            <span className="history-count">
              6 Analysis Areas
            </span>
          </div>

          <div className="score-grid">
            <ScoreCard
              label="📝 Content Threat"
              score={contentScore}
              level={contentLevel}
            />

            <ScoreCard
              label="🎭 Sender Spoofing"
              score={senderScore}
              level={senderLevel}
            />

            <ScoreCard
              label="🔗 URL Threat"
              score={urlScore}
              level={urlLevel}
            />

            <ScoreCard
              label="📎 Attachment Threat"
              score={attachmentScore}
              level={attachmentLevel}
            />

            <ScoreCard
              label="🌍 IP Intelligence"
              score={ipScore}
              level={ipLevel}
            />

            <ScoreCard
              label="🌐 Domain Intelligence"
              score={domainScore}
              level={domainLevel}
            />
          </div>
        </section>

        {/* EMAIL INFORMATION */}

        <section className="card">
          <p className="eyebrow">MESSAGE METADATA</p>
          <h2>📧 Email Information</h2>

          <div className="info-grid">
            <Info label="Filename" value={result.filename} />
            <Info label="Subject" value={result.subject} />
            <Info label="From" value={result.from} />
            <Info label="To" value={result.to} />
            <Info label="Reply-To" value={result.reply_to} />
            <Info label="Return-Path" value={result.return_path} />
          </div>
        </section>

        {/* AUTHENTICATION */}

        <section className="card">
          <p className="eyebrow">EMAIL SECURITY</p>
          <h2>🔐 Email Authentication Intelligence</h2>

          <div className="authentication-grid">

            <div className="auth-item">
              <strong>🟢 SPF</strong>

              <p>
                <b>Header Result:</b>{" "}
                {display(result.authentication?.spf?.header_result)}
              </p>

              <p>
                <b>DNS Status:</b>{" "}
                {display(result.authentication?.spf?.live_dns?.status)}
              </p>

              <p>
                <b>Record:</b>{" "}
                {display(result.authentication?.spf?.live_dns?.record)}
              </p>
            </div>

            <div className="auth-item">
              <strong>🔵 DKIM</strong>

              <p>
                <b>Header Result:</b>{" "}
                {display(result.authentication?.dkim?.header_result)}
              </p>

              <p>
                <b>DNS Status:</b>{" "}
                {display(result.authentication?.dkim?.live_dns?.status)}
              </p>

              <p>
                <b>Domain:</b>{" "}
                {display(result.authentication?.dkim?.live_dns?.domain)}
              </p>
             <p>
              <b>Cryptographic Verification:</b>{" "}
                {display(result.authentication?.dkim?.cryptographic_verification?.status)}
             </p>

             <p>
                <b>Verification Details:</b>{" "}
                {display(result.authentication?.dkim?.cryptographic_verification?.details)}
              </p>
            </div>

            <div className="auth-item">
              <strong>🟣 DMARC</strong>

              <p>
                <b>Header Result:</b>{" "}
                {display(result.authentication?.dmarc?.header_result)}
              </p>

              <p>
                <b>DNS Status:</b>{" "}
                {display(result.authentication?.dmarc?.live_dns?.status)}
              </p>

              <p>
                <b>Policy:</b>{" "}
                {display(result.authentication?.dmarc?.live_dns?.policy)}
              </p>
            </div>

          </div>

          <div className="authentication-note">
            ℹ️ SPF and DMARC policies are checked using live DNS.
            DKIM analysis includes public-key lookup and
            cryptographic signature verification.
          </div>
        </section>

        {/* SENDER SPOOFING */}

        <section className="card">
          <p className="eyebrow">IDENTITY ANALYSIS</p>
          <h2>🎭 Sender Spoofing Analysis</h2>

          <div className="info-grid">
            <Info
              label="Display Name"
              value={result.sender_spoofing?.display_name}
            />

            <Info
              label="Sender Email"
              value={result.sender_spoofing?.email}
            />

            <Info
              label="Sender Domain"
              value={result.sender_spoofing?.domain}
            />

            <Info
              label="Reply-To"
              value={result.sender_spoofing?.reply_to}
            />

            <Info
              label="Reply-To Domain"
              value={result.sender_spoofing?.reply_domain}
            />

            <Info
              label="Return-Path Domain"
              value={result.sender_spoofing?.return_path_domain}
            />
          </div>

          <div className="risk-inline">
            <strong>Risk Score:</strong>

            <span>
              {result.sender_spoofing?.risk_score ?? 0}/100
            </span>

            <RiskBadge
              level={result.sender_spoofing?.risk_level}
            />
          </div>

          <Indicators
            items={result.sender_spoofing?.indicators}
          />
        </section>

        {/* DOMAIN INTELLIGENCE */}

        <section className="card">
          <p className="eyebrow">DOMAIN ANALYSIS</p>
          <h2>🌐 Domain Intelligence</h2>

          {Array.isArray(result.domain_intelligence) &&
          result.domain_intelligence.length > 0 ? (
            result.domain_intelligence.map((domain, index) => (
              <div className="sub-card" key={index}>

                <div className="attachment-header">
                  <h3>🌐 {display(domain.domain)}</h3>
                  <RiskBadge level={domain.risk_level} />
                </div>

                <div className="info-grid">
                  <Info label="Status" value={domain.status} />

                  <Info
                    label="Risk Score"
                    value={`${domain.risk_score ?? 0}/100`}
                  />

                  <Info label="SPF" value={domain.spf_status} />

                  <Info label="DMARC" value={domain.dmarc_status} />

                  <Info
                    label="MX Records"
                    value={
                      Array.isArray(domain.mx_records)
                        ? domain.mx_records.join(", ")
                        : domain.mx_records
                    }
                  />

                  <Info
                    label="A Records"
                    value={
                      Array.isArray(domain.a_records)
                        ? domain.a_records.join(", ")
                        : domain.a_records
                    }
                  />
                </div>

                <Indicators items={domain.indicators} />
              </div>
            ))
          ) : (
            <p className="muted">
              No domain intelligence available.
            </p>
          )}
        </section>

        {/* URL ANALYSIS */}

        <section className="card">
          <p className="eyebrow">LINK ANALYSIS</p>
          <h2>🔗 URL Threat Analysis</h2>

          {Array.isArray(result.urls) && result.urls.length > 0 ? (
            result.urls.map((url, index) => (
              <div className="sub-card" key={index}>

                <div className="attachment-header">
                  <h3>🔗 URL #{index + 1}</h3>
                  <RiskBadge level={url.risk_level} />
                </div>

                <p className="url-text">
                  {display(url.url)}
                </p>

                <div className="info-grid">
                  <Info label="Domain" value={url.domain} />
                  <Info label="Scheme" value={url.scheme} />
                  <Info
                    label="Validation Status"
                    value={url.validation_status || "UNKNOWN"}
                  />

                  <Info
                    label="Risk Score"
                    value={`${url.risk_score ?? 0}/100`}
                  />

                  <Info
                    label="Risk Level"
                    value={url.risk_level}
                  />
                </div>

                <Indicators items={url.indicators} />

                {url.domain_intelligence && (
                  <div className="nested">
                    <h3>🌐 Domain Intelligence</h3>

                    <div className="info-grid">
                      <Info
                        label="Domain"
                        value={url.domain_intelligence.domain}
                      />

                      <Info
                        label="Risk Score"
                        value={`${url.domain_intelligence.risk_score ?? 0}/100`}
                      />

                      <Info
                        label="SPF"
                        value={url.domain_intelligence.spf_status}
                      />

                      <Info
                        label="DMARC"
                        value={url.domain_intelligence.dmarc_status}
                      />

                      <Info
                        label="MX Records"
                        value={
                          Array.isArray(url.domain_intelligence.mx_records)
                            ? url.domain_intelligence.mx_records.join(", ")
                            : url.domain_intelligence.mx_records
                        }
                      />

                      <Info
                        label="A Records"
                        value={
                          Array.isArray(url.domain_intelligence.a_records)
                            ? url.domain_intelligence.a_records.join(", ")
                            : url.domain_intelligence.a_records
                        }
                      />
                    </div>

                    <Indicators
                      items={url.domain_intelligence.indicators}
                    />
                  </div>
                )}
              </div>
            ))
          ) : (
            <p className="muted">
              No URLs detected in this email.
            </p>
          )}
        </section>

        {/* IP INTELLIGENCE */}

        <section className="card">
          <p className="eyebrow">NETWORK FORENSICS</p>
          <h2>🌍 IP Intelligence</h2>

          {Array.isArray(result.ips) && result.ips.length > 0 ? (
            result.ips.map((ip, index) => (
              <div className="sub-card" key={index}>

                <h3>🌍 {display(ip.ip)}</h3>

                <div className="info-grid">
                  <Info label="Type" value={ip.type} />
                  <Info label="Country" value={ip.country} />
                  <Info label="Region" value={ip.region} />
                  <Info label="City" value={ip.city} />
                  <Info label="ISP" value={ip.isp} />
                  <Info label="Organization" value={ip.org} />

                  <Info
                    label="Risk"
                    value={`${ip.risk_score ?? 0}/100`}
                  />
                </div>

                <Indicators items={ip.indicators} />
              </div>
            ))
          ) : (
            <p className="muted">
              🌍 No IP intelligence available.
            </p>
          )}
        </section>

        {/* ATTACHMENTS */}

        <section className="card">
          <p className="eyebrow">FILE FORENSICS</p>
          <h2>📎 Attachment Forensics</h2>

          {Array.isArray(result.attachments) &&
          result.attachments.length > 0 ? (
            result.attachments.map((attachment, index) => (
              <div className="sub-card" key={index}>

                <div className="attachment-header">
                  <h3>📎 {display(attachment.filename)}</h3>
                  <RiskBadge level={attachment.risk_level} />
                </div>

                <div className="info-grid">
                  <Info
                    label="MIME Type"
                    value={attachment.content_type}
                  />

                  <Info
                    label="Detected Type"
                    value={attachment.guessed_type}
                  />

                  <Info
                    label="Size"
                    value={`${attachment.size_kb ?? 0} KB`}
                  />

                  <Info
                    label="Risk"
                    value={`${attachment.risk_score ?? 0}/100`}
                  />

                  <Info
                    label="Signature"
                    value={attachment.file_signature}
                  />
                </div>

                <p>
                  <strong>SHA-256</strong>
                </p>

                <code className="hash">
                  {display(attachment.sha256)}
                </code>

                <Indicators items={attachment.indicators} />
              </div>
            ))
          ) : (
            <p className="muted">
              ✓ No attachments detected.
            </p>
          )}
        </section>

        {/* SECURITY INDICATORS */}

        <section className="card">
          <p className="eyebrow">DETECTION SUMMARY</p>
          <h2>⚠️ Security Indicators</h2>

          <Indicators
            items={result.threat_analysis?.indicators}
          />
        </section>

        {/* EMAIL BODY */}

        <section className="card">
          <p className="eyebrow">MESSAGE CONTENT</p>
          <h2>📝 Email Body</h2>

          <pre className="email-body">
            {display(result.email_body)}
          </pre>
        </section>

        {/* FORENSIC NOTES */}

        <section className="card">
          <p className="eyebrow">ANALYSIS NOTES</p>
          <h2>🔎 Forensic Notes</h2>

          <Indicators items={result.forensic_notes} />

          <div className="analysis-complete">
            <span>✓</span>

            <div>
              <strong>Email Analysis Completed</strong>

              <p>
                MailSentinelAI successfully processed{" "}
                <b>{display(result.filename)}</b>.
              </p>
            </div>
          </div>
        </section>

      </div>
    );
  }

  // ============================================================
  // MAIN UI
  // ============================================================

  return (
    <div className="app">

      {/* HEADER */}

      <header className="header">
        <div className="brand">
          <div className="brand-icon">🛡️</div>

          <div>
            <h1>MailSentinelAI</h1>

            <p>
              AI-Powered Email Threat Detection
              & Forensic Intelligence
            </p>
          </div>
        </div>

        <div className="online">
          <span className="online-dot"></span>
          System Online
        </div>
      </header>

      {/* NAVIGATION */}

      <nav className="navigation">
        <div className="nav-inner">

          <button
            className={
              activePage === "dashboard"
                ? "nav-button active"
                : "nav-button"
            }
            onClick={() => {
              setActivePage("dashboard");

              window.scrollTo({
                top: 0,
                behavior: "smooth"
              });
            }}
          >
            📊 Dashboard
          </button>

          <button
            className={
              activePage === "analyzer"
                ? "nav-button active"
                : "nav-button"
            }
            onClick={() => {
              setActivePage("analyzer");

              window.scrollTo({
                top: 0,
                behavior: "smooth"
              });
            }}
          >
            📨 Analyzer
          </button>

          <button
            className={
              activePage === "history"
                ? "nav-button active"
                : "nav-button"
            }
            onClick={() => {
              setActivePage("history");

              window.scrollTo({
                top: 0,
                behavior: "smooth"
              });
            }}
          >
            📋 Analysis History

            {history.length > 0 && (
              <span className="nav-count">
                {history.length}
              </span>
            )}
          </button>

        </div>
      </nav>

      {/* MAIN */}

      <main className="container">

        {activePage === "dashboard" && renderDashboard()}

        {activePage === "analyzer" && renderAnalyzer()}

        {activePage === "history" && renderHistory()}

        {/* FOOTER */}

        <footer className="footer">

          <div>
            <strong>🛡️ MailSentinelAI</strong>

            <p>
              AI-Powered Email Threat Detection
              & Forensic Intelligence Platform
            </p>
          </div>

          <div className="footer-status">
            <span>●</span>
            Backend API: {API_BASE_URL}
          </div>

        </footer>

      </main>

    </div>
  );
}

export default App;
