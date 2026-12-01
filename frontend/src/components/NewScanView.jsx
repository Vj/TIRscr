import React, { useState } from "react";
import { api } from "../api";

export default function NewScanView({ projectId, onScanCompleted }) {
  const [zipFile, setZipFile] = useState(null);
  const [localPath, setLocalPath] = useState("");
  const [offlineMode, setOfflineMode] = useState(true);
  const [reportMode, setReportMode] = useState("technical");
  const [busy, setBusy] = useState(false);
  const [jobState, setJobState] = useState(null);
  const [error, setError] = useState("");
  const [resultMsg, setResultMsg] = useState("");

  if (!projectId) {
    return <div className="card">Select or create a project first to launch an assessment.</div>;
  }

  async function handleZipScan(e) {
    e.preventDefault();
    if (!zipFile) return;
    setError("");
    setResultMsg("");
    setBusy(true);
    try {
      const res = await api.uploadZipAssessment(projectId, zipFile, offlineMode, reportMode);
      setResultMsg(
        `Assessment #${res.assessment_id} completed â€” ${res.findings_count} finding(s) across ${res.total_files} files (${res.total_loc} LOC).`
      );
      await onScanCompleted(res.assessment_id);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleAsyncLocalScan(e) {
    e.preventDefault();
    setError("");
    setResultMsg("");
    setBusy(true);
    try {
      const queued = await api.queueAsyncLocalScan(projectId, {
        directory_path: localPath,
        offline_mode: offlineMode,
        report_mode: reportMode,
      });
      setJobState({ ...queued, progress_pct: 10, stage: "queued" });

      // Poll job progress until completion
      for (let i = 0; i < 60; i++) {
        await new Promise((r) => setTimeout(r, 800));
        const st = await api.getJob(queued.job_id);
        setJobState(st);
        if (st.status === "completed") {
          setResultMsg(`Async scan completed â€” Assessment #${st.assessment_id} ready.`);
          await onScanCompleted(st.assessment_id);
          break;
        }
        if (st.status === "failed") {
          setError(`Scan failed: ${st.error_message || "unknown error"}`);
          break;
        }
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      {error && <div className="banner banner-error">{error}</div>}
      {resultMsg && <div className="banner banner-ok">{resultMsg}</div>}

      <div className="card">
        <h3>Scan Configuration</h3>
        <div className="grid-2">
          <div>
            <label>Operating Mode</label>
            <select value={String(offlineMode)} onChange={(e) => setOfflineMode(e.target.value === "true")}>
              <option value="true">Offline Mode (No External Network Calls)</option>
              <option value="false">Online Mode (Approved DB/Engine Connectivity)</option>
            </select>
          </div>
          <div>
            <label>Report Style</label>
            <select value={reportMode} onChange={(e) => setReportMode(e.target.value)}>
              <option value="technical">Technical Report (Full Findings + Code Evidence)</option>
              <option value="executive">Executive Summary Report</option>
            </select>
          </div>
        </div>
      </div>

      {jobState && (
        <div className="card">
          <h3>Scan Progress â€” Job {jobState.job_id.slice(0, 8)}</h3>
          <p style={{ margin: "4px 0 8px", fontSize: "0.88rem" }}>
            Status: <strong>{jobState.status}</strong> | Stage: <strong>{jobState.stage}</strong> ({jobState.progress_pct}%)
          </p>
          <div className="bar-track">
            <div className="bar-fill" style={{ width: `${jobState.progress_pct}%`, background: "#1d4ed8" }} />
          </div>
        </div>
      )}

      <div className="grid-2">
        <div className="card">
          <h3>Option A: Upload Source Code ZIP</h3>
          <p style={{ fontSize: "0.85rem", color: "#64748b" }}>
            Protected against ZipSlip path traversal, symlinks, and archive bombs.
          </p>
          <form onSubmit={handleZipScan}>
            <label>Source Archive (.zip)</label>
            <input type="file" accept=".zip" onChange={(e) => setZipFile(e.target.files?.[0] || null)} required />
            <div style={{ marginTop: 14 }}>
              <button className="btn" type="submit" disabled={busy || !zipFile}>
                {busy ? "Scanning..." : "Upload & Scan ZIP"}
              </button>
            </div>
          </form>
        </div>

        <div className="card">
          <h3>Option B: Local Directory Scan (Async Worker)</h3>
          <p style={{ fontSize: "0.85rem", color: "#64748b" }}>
            Scan a repository path on the host machine (e.g., <code>tests\fixtures\vuln_sample</code>).
          </p>
          <form onSubmit={handleAsyncLocalScan}>
            <label>Directory Path</label>
            <input
              value={localPath}
              onChange={(e) => setLocalPath(e.target.value)}
              placeholder="C:\path\to\source-repo"
              required
            />
            <div style={{ marginTop: 14 }}>
              <button className="btn" type="submit" disabled={busy}>
                {busy ? "Running..." : "Queue Local Scan"}
              </button>
            </div>
          </form>
        </div>
      </div>
    </div>
  );
}