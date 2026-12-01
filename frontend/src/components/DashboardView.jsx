import React, { useEffect, useState } from "react";
import { api } from "../api";

const SEV_COLORS = {
  Critical: "#b91c1c",
  High: "#c2410c",
  Medium: "#b45309",
  Low: "#1d4ed8",
  Informational: "#64748b",
};

export default function DashboardView({ systemStatus, onNavigate }) {
  const [summary, setSummary] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    api.dashboardSummary().then(setSummary).catch((e) => setError(e.message));
  }, []);

  const dist = summary?.severity_distribution || {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
    Informational: 0,
  };
  const maxVal = Math.max(1, ...Object.values(dist));
  const dbMeta = systemStatus?.db_metadata || {};

  return (
    <div>
      {systemStatus && (
        <div className={`banner ${systemStatus.offline_mode ? "banner-offline" : "banner-online"}`}>
          <strong>Operating Mode:</strong>{" "}
          {systemStatus.offline_mode ? "OFFLINE (Air-Gapped Local Cache)" : "ONLINE"} |{" "}
          <strong>OSV DB:</strong> {dbMeta.osv_db_version || "N/A"} (Updated:{" "}
          {dbMeta.osv_db_updated_at || "unknown"}) |{" "}
          <strong>Rules:</strong> {dbMeta.semgrep_rules_version || "N/A"}
        </div>
      )}

      {dbMeta.is_stale && (
        <div className="banner banner-error">
          <strong>STALE VULNERABILITY DATABASE ALERT:</strong> {dbMeta.stale_warning || "Offline DB exceeds 14-day freshness threshold."}{" "}
          Run <code>offline_bundle_import.py</code> with a newly signed bundle to refresh offline CVE/rule intelligence.
        </div>
      )}

      {error && <div className="banner banner-error">{error}</div>}

      <div className="kpi-grid">
        <div className="kpi">
          <div className="kpi-value">{summary ? summary.assessments_count : "â€”"}</div>
          <div className="kpi-label">Assessments</div>
        </div>
        <div className="kpi">
          <div className="kpi-value" style={{ color: SEV_COLORS.Critical }}>
            {dist.Critical}
          </div>
          <div className="kpi-label">Critical Findings</div>
        </div>
        <div className="kpi">
          <div className="kpi-value" style={{ color: SEV_COLORS.High }}>
            {dist.High}
          </div>
          <div className="kpi-label">High Findings</div>
        </div>
        <div className="kpi">
          <div className="kpi-value">{summary ? summary.projects_count : "â€”"}</div>
          <div className="kpi-label">Assigned Projects</div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <h3>Vulnerability Severity Distribution</h3>
          {["Critical", "High", "Medium", "Low", "Informational"].map((sev) => (
            <div className="bar-row" key={sev}>
              <span>{sev}</span>
              <div className="bar-track">
                <div
                  className="bar-fill"
                  style={{
                    width: `${Math.round((dist[sev] / maxVal) * 100)}%`,
                    background: SEV_COLORS[sev],
                  }}
                />
              </div>
              <strong>{dist[sev]}</strong>
            </div>
          ))}
        </div>

        <div className="card">
          <h3>Scanner Engines & Quick Actions</h3>
          <div className="row-gap" style={{ marginBottom: 16 }}>
            {Object.entries(systemStatus?.engines_available || {}).map(([name, ok]) => (
              <span key={name} className={`badge ${ok ? "badge-ok" : "badge-muted"}`}>
                {name}: {ok ? "READY" : "NOT ON HOST"}
              </span>
            ))}
          </div>
          <p style={{ fontSize: "0.86rem", color: "#475569" }}>
            Run full Opengrep/Gitleaks/OSV/Checkov engines via local binaries or the network-isolated Docker worker.
          </p>
          <div className="row-gap">
            <button className="btn" onClick={() => onNavigate("new_scan")}>
              New Assessment
            </button>
            <button className="btn btn-secondary" onClick={() => onNavigate("projects")}>
              Manage Clients & Projects
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}