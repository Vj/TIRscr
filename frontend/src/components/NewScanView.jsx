import React, { useState } from "react";
import { api } from "../api";

export default function NewScanView({ projectId, selectedAssessmentId, onScanCompleted }) {
  const [zipFile, setZipFile] = useState(null);
  const [singleFile, setSingleFile] = useState(null);
  const [sarifFile, setSarifFile] = useState(null);
  const [mergeIntoCurrent, setMergeIntoCurrent] = useState(false);
  const [localPath, setLocalPath] = useState("");
  const [gitUrl, setGitUrl] = useState("");
  const [gitBranch, setGitBranch] = useState("");
  const [gitToken, setGitToken] = useState("");

  const [offlineMode, setOfflineMode] = useState(true);
  const [reportMode, setReportMode] = useState("technical");
  const [extraExcludes, setExtraExcludes] = useState("");
  const [modules, setModules] = useState({
    enable_sast: true,
    enable_secrets: true,
    enable_sca: true,
    enable_iac: true,
    enable_mobile: true,
    enable_cicd_ai: true,
  });

  const [busy, setBusy] = useState(false);
  const [jobState, setJobState] = useState(null);
  const [error, setError] = useState("");
  const [resultMsg, setResultMsg] = useState("");

  if (!projectId) {
    return <div className="card">Select or create a project first to launch an assessment.</div>;
  }

  function toggleMod(key) {
    setModules((prev) => ({ ...prev, [key]: !prev[key] }));
  }

  async function handleZipScan(e) {
    e.preventDefault();
    if (!zipFile) return;
    setError("");
    setResultMsg("");
    setBusy(true);
    try {
      const res = await api.uploadZipAssessment(projectId, zipFile, offlineMode, reportMode, {
        ...modules,
        extra_excludes: extraExcludes,
      });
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

  async function handleSingleFileScan(e) {
    e.preventDefault();
    if (!singleFile) return;
    setError("");
    setResultMsg("");
    setBusy(true);
    try {
      const res = await api.uploadFileAssessment(projectId, singleFile, offlineMode, reportMode);
      setResultMsg(`Single-file Assessment #${res.assessment_id} completed â€” ${res.findings_count} finding(s).`);
      await onScanCompleted(res.assessment_id);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleGitScan(e) {
    e.preventDefault();
    setError("");
    setResultMsg("");
    setBusy(true);
    try {
      const res = await api.runGitAssessment(projectId, {
        repository_url: gitUrl,
        branch: gitBranch || null,
        auth_token: gitToken || null,
        scan_git_history: true,
        report_mode: reportMode,
      });
      setGitToken("");
      setResultMsg(`Remote Git Assessment #${res.assessment_id} completed â€” ${res.findings_count} finding(s).`);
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

  async function handleSarifImport(e) {
    e.preventDefault();
    if (!sarifFile) return;
    setError("");
    setResultMsg("");
    setBusy(true);
    try {
      const targetId = mergeIntoCurrent && selectedAssessmentId ? selectedAssessmentId : null;
      const res = await api.importSarif(projectId, sarifFile, targetId);
      setResultMsg(
        res.mode === "merged"
          ? `Merged SARIF into Assessment #${res.assessment_id} (+${res.added_findings} new, ${res.correlation.merged_count} deduplicated).`
          : `Imported external SARIF as Assessment #${res.assessment_id} (${res.findings_count} findings).`
      );
      await onScanCompleted(res.assessment_id);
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
        <h3>Scan Configuration (Modules, Mode &amp; Exclusions)</h3>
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

        <label>Active Scanning Modules</label>
        <div className="row-gap" style={{ marginBottom: 10 }}>
          {[
            ["enable_sast", "SAST (Opengrep/AST)"],
            ["enable_secrets", "Secrets & PII"],
            ["enable_sca", "SCA / SBOM"],
            ["enable_iac", "IaC (Checkov)"],
            ["enable_mobile", "Mobile Manifests"],
            ["enable_cicd_ai", "CI/CD & AI-LLM"],
          ].map(([k, lbl]) => (
            <label key={k} style={{ display: "inline-flex", alignItems: "center", gap: 6, margin: 0, fontWeight: 500 }}>
              <input type="checkbox" style={{ width: "auto" }} checked={modules[k]} onChange={() => toggleMod(k)} />
              {lbl}
            </label>
          ))}
        </div>

        <label>Extra Directory Exclusions (comma-separated, e.g. docs, mocks, generated)</label>
        <input
          value={extraExcludes}
          onChange={(e) => setExtraExcludes(e.target.value)}
          placeholder="docs, fixtures, generated"
        />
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

        <div className="card">
          <h3>Option C: Single Source File Analysis</h3>
          <p style={{ fontSize: "0.85rem", color: "#64748b" }}>
            Quickly review an individual file (.py, .java, .js, .php, AndroidManifest.xml, Info.plist, workflow YAML).
          </p>
          <form onSubmit={handleSingleFileScan}>
            <label>Source / Config File</label>
            <input type="file" onChange={(e) => setSingleFile(e.target.files?.[0] || null)} required />
            <div style={{ marginTop: 14 }}>
              <button className="btn" type="submit" disabled={busy || !singleFile}>
                Scan Single File
              </button>
            </div>
          </form>
        </div>

        <div className="card">
          <h3>Option D: Authorized Remote Git Scan (Online Mode)</h3>
          <p style={{ fontSize: "0.85rem", color: "#64748b" }}>
            HTTPS GitHub/GitLab/Bitbucket repos only; blocked automatically in Offline Mode.
          </p>
          <form onSubmit={handleGitScan}>
            <label>HTTPS Repository URL</label>
            <input value={gitUrl} onChange={(e) => setGitUrl(e.target.value)} placeholder="https://github.com/org/repo.git" required />
            <label>Branch (optional)</label>
            <input value={gitBranch} onChange={(e) => setGitBranch(e.target.value)} placeholder="main" />
            <label>Access Token / PAT (ephemeral, never stored)</label>
            <input type="password" value={gitToken} onChange={(e) => setGitToken(e.target.value)} placeholder="Optional for private repos" />
            <div style={{ marginTop: 14 }}>
              <button className="btn btn-secondary" type="submit" disabled={busy || !gitUrl}>
                Clone &amp; Scan Repository
              </button>
            </div>
          </form>
        </div>
      </div>

      <div className="card">
        <h3>Option E: Import &amp; Correlate External SARIF 2.1.0</h3>
        <form onSubmit={handleSarifImport}>
          <label>SARIF File (.sarif / .json)</label>
          <input type="file" accept=".sarif,.json" onChange={(e) => setSarifFile(e.target.files?.[0] || null)} required />
          {selectedAssessmentId && (
            <label style={{ display: "flex", alignItems: "center", gap: 8, fontWeight: 500 }}>
              <input
                type="checkbox"
                style={{ width: "auto" }}
                checked={mergeIntoCurrent}
                onChange={(e) => setMergeIntoCurrent(e.target.checked)}
              />
              Merge &amp; deduplicate into currently selected Assessment #{selectedAssessmentId}
            </label>
          )}
          <div style={{ marginTop: 14 }}>
            <button className="btn btn-secondary" type="submit" disabled={busy || !sarifFile}>
              Import SARIF
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}