import React, { useState } from "react";
import { api } from "../api";

export default function AiDiffReviewView({ projectId, systemStatus }) {
  const [repoPath, setRepoPath] = useState("");
  const [baseRef, setBaseRef] = useState("HEAD~1");
  const [diffText, setDiffText] = useState("");
  const [model, setModel] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);
  const [err, setErr] = useState("");

  if (!projectId) {
    return <div className="card">Select a project first to run a Local AI semantic &amp; test-coverage review.</div>;
  }

  async function handleReview(e) {
    e.preventDefault();
    setErr("");
    setResult(null);
    setBusy(true);
    try {
      const res = await api.reviewProjectDiff(projectId, {
        repository_path: repoPath || null,
        base_ref: baseRef || "HEAD~1",
        diff_text: diffText || null,
        model: model || null,
      });
      setResult(res);
    } catch (e2) {
      setErr(e2.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      {!systemStatus?.local_llm_triage_enabled && (
        <div className="banner banner-offline">
          <strong>Opt-In Required:</strong> Local Ollama AI Review is disabled by default (<code>ENABLE_LOCAL_LLM_TRIAGE=false</code>).
          Set <code>$env:ENABLE_LOCAL_LLM_TRIAGE = &quot;true&quot;</code> before starting FastAPI to enable localhost-only reviews (zero data leaves <code>127.0.0.1</code>).
        </div>
      )}

      {err && <div className="banner banner-error">{err}</div>}

      <div className="card">
        <h3>Local AI Semantic, Architectural Drift &amp; Test-Coverage Diff Reviewer (Loopback Ollama)</h3>
        <form onSubmit={handleReview}>
          <div className="grid-2">
            <div>
              <label>Local Git Repository Path (optional, builds AST context)</label>
              <input
                value={repoPath}
                onChange={(e) => setRepoPath(e.target.value)}
                placeholder="C:\path\to\local-git-repo"
              />
            </div>
            <div>
              <label>Git Base Ref / Model Override</label>
              <div className="row-gap">
                <input style={{ flex: 1 }} value={baseRef} onChange={(e) => setBaseRef(e.target.value)} placeholder="HEAD~1" />
                <input style={{ flex: 1 }} value={model} onChange={(e) => setModel(e.target.value)} placeholder="qwen2.5-coder:7b" />
              </div>
            </div>
          </div>

          <label>Or Paste Unified Git Diff Directly</label>
          <textarea
            rows={6}
            value={diffText}
            onChange={(e) => setDiffText(e.target.value)}
            placeholder="--- a/app/service.py&#10;+++ b/app/service.py&#10;@@ -10,4 +10,7 @@&#10;..."
          />

          <div style={{ marginTop: 12 }}>
            <button className="btn" type="submit" disabled={busy || (!repoPath && !diffText.trim())}>
              {busy ? "Analyzing Diff Locally..." : "Run Local AI Code Review"}
            </button>
          </div>
        </form>
      </div>

      {result && (
        <>
          <div className="kpi-grid">
            <div className="kpi">
              <div className="kpi-value" style={{ color: "#b91c1c" }}>{result.summary.semantic_bugs_count}</div>
              <div className="kpi-label">Semantic / Concurrency Bugs</div>
            </div>
            <div className="kpi">
              <div className="kpi-value" style={{ color: "#c2410c" }}>{result.summary.breaking_changes_count}</div>
              <div className="kpi-label">Breaking Changes / Drift</div>
            </div>
            <div className="kpi">
              <div className="kpi-value" style={{ color: "#1d4ed8" }}>{result.summary.missing_tests_count}</div>
              <div className="kpi-label">Missing Test Suggestions</div>
            </div>
            <div className="kpi">
              <div className="kpi-value">{result.summary.quality_perf_count}</div>
              <div className="kpi-label">Quality &amp; Performance</div>
            </div>
          </div>

          <div className="card">
            <h3>1. Semantic &amp; Concurrency Bugs ({result.semantic_and_concurrency_bugs.length})</h3>
            {result.semantic_and_concurrency_bugs.length === 0 ? (
              <p style={{ color: "#64748b" }}>None flagged.</p>
            ) : (
              <table>
                <thead><tr><th>File</th><th>Severity</th><th>Issue</th><th>Recommendation</th></tr></thead>
                <tbody>
                  {result.semantic_and_concurrency_bugs.map((x, idx) => (
                    <tr key={idx}>
                      <td><code>{x.file}</code></td>
                      <td><strong>{x.severity}</strong></td>
                      <td>{x.issue}</td>
                      <td>{x.recommendation}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          <div className="card">
            <h3>2. Architectural Drift &amp; Breaking Changes ({result.architectural_drift_and_breaking_changes.length})</h3>
            {result.architectural_drift_and_breaking_changes.length === 0 ? (
              <p style={{ color: "#64748b" }}>None flagged.</p>
            ) : (
              <table>
                <thead><tr><th>File</th><th>Impact</th><th>Issue</th><th>Recommendation</th></tr></thead>
                <tbody>
                  {result.architectural_drift_and_breaking_changes.map((x, idx) => (
                    <tr key={idx}>
                      <td><code>{x.file}</code></td>
                      <td>{x.impact}</td>
                      <td>{x.issue}</td>
                      <td>{x.recommendation}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          <div className="card">
            <h3>3. Missing Unit &amp; Integration Test Suggestions ({result.missing_test_coverage.length})</h3>
            {result.missing_test_coverage.length === 0 ? (
              <p style={{ color: "#64748b" }}>No additional tests suggested.</p>
            ) : (
              <table>
                <thead><tr><th>Target</th><th>Type</th><th>Scenario</th><th>Suggested Test Outline</th></tr></thead>
                <tbody>
                  {result.missing_test_coverage.map((x, idx) => (
                    <tr key={idx}>
                      <td><code>{x.target_function}</code></td>
                      <td>{x.test_type}</td>
                      <td>{x.scenario}</td>
                      <td><pre className="code-block" style={{ margin: 0 }}>{x.suggested_test_outline}</pre></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </>
      )}
    </div>
  );
}