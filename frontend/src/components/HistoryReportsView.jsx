import React, { useEffect, useState } from "react";
import { api } from "../api";

export default function HistoryReportsView({ projectId, assessments, selectedAssessmentId, onSelectAssessment }) {
  const [reportMeta, setReportMeta] = useState(null);
  const [baseId, setBaseId] = useState("");
  const [retestId, setRetestId] = useState("");
  const [diff, setDiff] = useState(null);
  const [err, setErr] = useState("");

  useEffect(() => {
    if (!selectedAssessmentId) {
      setReportMeta(null);
      return;
    }
    api.listReports(selectedAssessmentId).then(setReportMeta).catch(() => setReportMeta(null));
  }, [selectedAssessmentId]);

  async function runCompare(e) {
    e.preventDefault();
    setErr("");
    try {
      const res = await api.compareAssessments(projectId, baseId, retestId);
      setDiff(res);
    } catch (e2) {
      setErr(e2.message);
    }
  }

  async function handleDownload(fmt) {
    setErr("");
    try {
      await api.downloadReport(selectedAssessmentId, fmt);
    } catch (e2) {
      setErr(e2.message);
    }
  }

  if (!projectId) {
    return <div className="card">Select a project to view assessment history and download reports.</div>;
  }

  return (
    <div>
      {err && <div className="banner banner-error">{err}</div>}

      <div className="card">
        <h3>Report Downloads {selectedAssessmentId ? `(Assessment #${selectedAssessmentId})` : ""}</h3>
        {!reportMeta ? (
          <p style={{ color: "#64748b" }}>Select an assessment below to download Staarken InfoSec reports.</p>
        ) : (
          <div className="row-gap">
            {Object.entries(reportMeta.formats).map(([fmt, info]) => (
              <button
                key={fmt}
                className={`btn btn-sm ${info.available ? "" : "btn-secondary"}`}
                disabled={!info.available}
                title={info.note || `Download ${fmt.toUpperCase()}`}
                onClick={() => handleDownload(fmt)}
              >
                Download {fmt.toUpperCase()}
              </button>
            ))}
          </div>
        )}
      </div>

      <div className="card">
        <h3>Assessment History ({assessments.length})</h3>
        {assessments.length === 0 ? (
          <p style={{ color: "#64748b" }}>No assessments run for this project yet.</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>ID</th>
                <th>Source</th>
                <th>Mode</th>
                <th>Files / LOC</th>
                <th>Findings</th>
                <th>Run By</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {assessments.map((a) => (
                <tr key={a.id}>
                  <td>#{a.id}</td>
                  <td>
                    <strong>{a.source_label}</strong> ({a.source_type})
                  </td>
                  <td>{a.offline_mode ? "Offline" : "Online"}</td>
                  <td>{a.total_files} / {a.total_loc}</td>
                  <td><strong>{a.findings_count}</strong></td>
                  <td>{a.created_by}</td>
                  <td>
                    <button
                      className={`btn btn-sm ${a.id === selectedAssessmentId ? "" : "btn-secondary"}`}
                      onClick={() => onSelectAssessment(a.id)}
                    >
                      {a.id === selectedAssessmentId ? "Selected" : "Inspect"}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="card">
        <h3>Retest Comparison (Fixed vs. Outstanding vs. New)</h3>
        <form onSubmit={runCompare} className="row-gap">
          <div style={{ flex: 1, minWidth: 180 }}>
            <label>Baseline Assessment</label>
            <select value={baseId} onChange={(e) => setBaseId(e.target.value)} required>
              <option value="">Select baseline...</option>
              {assessments.map((a) => (
                <option key={a.id} value={a.id}>#{a.id} â€” {a.source_label}</option>
              ))}
            </select>
          </div>
          <div style={{ flex: 1, minWidth: 180 }}>
            <label>Retest Assessment</label>
            <select value={retestId} onChange={(e) => setRetestId(e.target.value)} required>
              <option value="">Select retest...</option>
              {assessments.map((a) => (
                <option key={a.id} value={a.id}>#{a.id} â€” {a.source_label}</option>
              ))}
            </select>
          </div>
          <div style={{ alignSelf: "flex-end" }}>
            <button className="btn" type="submit" disabled={assessments.length < 2}>
              Compare Assessments
            </button>
          </div>
        </form>

        {diff && (
          <div style={{ marginTop: 16 }}>
            <div className="row-gap" style={{ marginBottom: 12 }}>
              <span className="badge badge-ok">Fixed: {diff.summary.fixed_count}</span>
              <span className="badge sev-High">Outstanding: {diff.summary.outstanding_count}</span>
              <span className="badge sev-Critical">Newly Introduced: {diff.summary.new_count}</span>
            </div>
            {diff.fixed.length > 0 && (
              <p style={{ fontSize: "0.86rem" }}>
                <strong>Fixed:</strong> {diff.fixed.map((x) => `${x.vulnerability_name} (${x.affected_file})`).join("; ")}
              </p>
            )}
            {diff.outstanding.length > 0 && (
              <p style={{ fontSize: "0.86rem" }}>
                <strong>Outstanding:</strong> {diff.outstanding.map((x) => `${x.vulnerability_name} (${x.affected_file})`).join("; ")}
              </p>
            )}
          </div>
        )}
      </div>
    </div>
  );
}