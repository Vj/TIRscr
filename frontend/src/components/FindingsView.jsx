import React, { useEffect, useState } from "react";
import { api } from "../api";

export default function FindingsView({ assessmentId, secretsOnly = false }) {
  const [findings, setFindings] = useState([]);
  const [sevFilter, setSevFilter] = useState("ALL");
  const [selected, setSelected] = useState(null);
  const [history, setHistory] = useState([]);
  const [evidenceList, setEvidenceList] = useState([]);
  const [evidenceFile, setEvidenceFile] = useState(null);
  const [evidenceCaption, setEvidenceCaption] = useState("");
  const [aiSuggestion, setAiSuggestion] = useState(null);
  const [aiBusy, setAiBusy] = useState(false);

  const [valStatus, setValStatus] = useState("Potential");
  const [remStatus, setRemStatus] = useState("Open");
  const [notes, setNotes] = useState("");
  const [comment, setComment] = useState("");
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");

  async function loadFindings() {
    if (!assessmentId) return;
    setErr("");
    try {
      const list = await api.listFindings(assessmentId);
      setFindings(list);
      if (selected) {
        const refreshed = list.find((f) => f.id === selected.id);
        setSelected(refreshed || null);
      }
    } catch (e) {
      setErr(e.message);
    }
  }

  useEffect(() => {
    setSelected(null);
    setAiSuggestion(null);
    loadFindings();
  }, [assessmentId]);

  async function openFinding(f) {
    setSelected(f);
    setValStatus(f.validation_status);
    setRemStatus(f.remediation_status);
    setNotes(f.manual_notes || "");
    setComment("");
    setAiSuggestion(null);
    setMsg("");
    setErr("");
    try {
      const [h, ev] = await Promise.all([
        api.findingHistory(f.id).catch(() => []),
        api.listEvidence(f.id).catch(() => []),
      ]);
      setHistory(h);
      setEvidenceList(ev);
    } catch {
      setHistory([]);
      setEvidenceList([]);
    }
  }

  async function saveTriage(e) {
    e.preventDefault();
    if (!selected) return;
    setErr("");
    setMsg("");
    try {
      await api.updateFinding(selected.id, {
        validation_status: valStatus,
        remediation_status: remStatus,
        manual_notes: notes,
        comment: comment || "Updated via TIRscr Dashboard",
      });
      setMsg("Finding updated and recorded in audit history.");
      await loadFindings();
      setHistory(await api.findingHistory(selected.id));
    } catch (e2) {
      setErr(e2.message);
    }
  }

  async function runLocalAiTriage() {
    if (!selected) return;
    setErr("");
    setMsg("");
    setAiBusy(true);
    try {
      const res = await api.aiTriageFinding(selected.id);
      setAiSuggestion(res);
      setMsg(`Local Ollama (${res.model}) triage suggestion ready (no data left localhost).`);
    } catch (e2) {
      setErr(e2.message);
    } finally {
      setAiBusy(false);
    }
  }

  async function handleUploadEvidence(e) {
    e.preventDefault();
    if (!selected || !evidenceFile) return;
    setErr("");
    setMsg("");
    try {
      await api.uploadEvidence(selected.id, evidenceFile, evidenceCaption);
      setEvidenceFile(null);
      setEvidenceCaption("");
      setEvidenceList(await api.listEvidence(selected.id));
      setMsg("Evidence attached and SHA-256 verified.");
    } catch (e2) {
      setErr(e2.message);
    }
  }

  async function handleDeleteEvidence(evId) {
    if (!selected) return;
    setErr("");
    try {
      await api.deleteEvidence(evId);
      setEvidenceList(await api.listEvidence(selected.id));
      setMsg("Evidence securely deleted.");
    } catch (e2) {
      setErr(e2.message);
    }
  }

  if (!assessmentId) {
    return <div className="card">Select an assessment from the top bar or run a new scan first.</div>;
  }

  const filtered = findings.filter((f) => {
    if (
      secretsOnly &&
      !(f.cwe.includes("798") || f.cwe.includes("321") || f.source_engine.includes("Secret") || f.source_engine === "Gitleaks")
    ) {
      return false;
    }
    if (sevFilter !== "ALL" && f.severity !== sevFilter) return false;
    return true;
  });

  return (
    <div>
      {err && <div className="banner banner-error">{err}</div>}
      {msg && <div className="banner banner-ok">{msg}</div>}

      <div className="card">
        <div className="row-gap" style={{ justifyContent: "space-between", marginBottom: 12 }}>
          <h3 style={{ margin: 0 }}>
            {secretsOnly ? "Detected Secrets (Masked)" : "Vulnerability Findings"} ({filtered.length})
          </h3>
          <div style={{ width: 200 }}>
            <select value={sevFilter} onChange={(e) => setSevFilter(e.target.value)}>
              <option value="ALL">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
              <option value="Informational">Informational</option>
            </select>
          </div>
        </div>

        {filtered.length === 0 ? (
          <p style={{ color: "#64748b" }}>No findings match the current filter.</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Ref</th>
                <th>Vulnerability</th>
                <th>Severity</th>
                <th>CWE</th>
                <th>Location</th>
                <th>Validation</th>
                <th>Remediation</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((f) => (
                <tr key={f.id} className="clickable" onClick={() => openFinding(f)}>
                  <td><code>{f.finding_ref}</code></td>
                  <td><strong>{f.vulnerability_name}</strong></td>
                  <td><span className={`badge sev-${f.severity}`}>{f.severity}</span></td>
                  <td>{f.cwe}</td>
                  <td><code>{f.affected_file}:{f.line_start}</code></td>
                  <td>{f.validation_status}</td>
                  <td>{f.remediation_status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {selected && (
        <div className="card">
          <div className="row-gap" style={{ justifyContent: "space-between" }}>
            <h3 style={{ margin: 0 }}>
              [{selected.finding_ref}] {selected.vulnerability_name}
            </h3>
            <div className="row-gap">
              <button className="btn btn-secondary btn-sm" onClick={runLocalAiTriage} disabled={aiBusy}>
                {aiBusy ? "Querying Local Ollama..." : "Local AI Triage (Ollama)"}
              </button>
              <span className={`badge sev-${selected.severity}`}>{selected.severity}</span>
            </div>
          </div>

          <p style={{ fontSize: "0.88rem", color: "#475569" }}>
            <strong>File:</strong> <code>{selected.affected_file}:{selected.line_start}-{selected.line_end}</code> |{" "}
            <strong>CWE:</strong> {selected.cwe} | <strong>OWASP:</strong> {selected.owasp_mapping} |{" "}
            <strong>Engine:</strong> {selected.source_engine}
          </p>
          <pre className="code-block">{selected.code_snippet}</pre>
          <p><strong>Description:</strong> {selected.description}</p>
          <p><strong>Impact:</strong> {selected.impact}</p>
          <p><strong>Attack Scenario:</strong> {selected.attack_scenario}</p>
          <p><strong>Remediation:</strong> {selected.recommendation}</p>

          {aiSuggestion && (
            <div className="banner banner-offline" style={{ marginTop: 14 }}>
              <strong>Local-Only Ollama Suggestion ({aiSuggestion.model}):</strong>{" "}
              Suggested Status: <strong>{aiSuggestion.suggested_validation}</strong> ({aiSuggestion.confidence} confidence)
              <div style={{ marginTop: 6 }}><strong>Rationale:</strong> {aiSuggestion.rationale}</div>
              <div><strong>Suggested Patch:</strong> {aiSuggestion.remediation_patch}</div>
              <div><strong>Safe PoC Guidance:</strong> {aiSuggestion.safe_poc_guidance}</div>
              <div style={{ marginTop: 8 }}>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => {
                    setValStatus(aiSuggestion.suggested_validation);
                    setNotes(
                      `${notes ? notes + "\n\n" : ""}[Local AI Draft - ${aiSuggestion.model}]\n` +
                        `Rationale: ${aiSuggestion.rationale}\nPoC: ${aiSuggestion.safe_poc_guidance}`
                    );
                  }}
                >
                  Copy Suggestion to Triage Form
                </button>
              </div>
            </div>
          )}

          <hr style={{ border: "none", borderTop: "1px solid #e2e8f0", margin: "18px 0" }} />
          <div className="grid-2">
            <form onSubmit={saveTriage}>
              <h4>Consultant Validation & Triage</h4>
              <label>Validation Status</label>
              <select value={valStatus} onChange={(e) => setValStatus(e.target.value)}>
                <option value="Potential">Potential</option>
                <option value="Confirmed">Confirmed</option>
                <option value="False Positive">False Positive</option>
              </select>
              <label>Remediation Status</label>
              <select value={remStatus} onChange={(e) => setRemStatus(e.target.value)}>
                <option value="Open">Open</option>
                <option value="Fixed">Fixed</option>
                <option value="Accepted Risk">Accepted Risk</option>
                <option value="Retested">Retested</option>
              </select>
              <label>Manual Validation Notes / Safe PoC Steps</label>
              <textarea rows={3} value={notes} onChange={(e) => setNotes(e.target.value)} />
              <label>Status Change Comment</label>
              <input value={comment} onChange={(e) => setComment(e.target.value)} placeholder="Reason for status change" />
              <div style={{ marginTop: 12 }}>
                <button className="btn" type="submit">Save Validation</button>
              </div>
            </form>

            <div>
              <h4>Evidence Attachments ({evidenceList.length})</h4>
              <form onSubmit={handleUploadEvidence} style={{ marginBottom: 14 }}>
                <label>Attach Screenshot / Log / PoC (.png, .jpg, .pdf, .txt, .log, .json)</label>
                <input type="file" onChange={(e) => setEvidenceFile(e.target.files?.[0] || null)} required />
                <label>Caption (optional)</label>
                <input value={evidenceCaption} onChange={(e) => setEvidenceCaption(e.target.value)} placeholder="e.g., Burp/Postman validation log" />
                <div style={{ marginTop: 8 }}>
                  <button className="btn btn-sm" type="submit" disabled={!evidenceFile}>Upload Evidence</button>
                </div>
              </form>

              {evidenceList.length > 0 && (
                <table style={{ marginBottom: 16 }}>
                  <thead>
                    <tr>
                      <th>File</th>
                      <th>SHA-256</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {evidenceList.map((ev) => (
                      <tr key={ev.id}>
                        <td>
                          <strong>{ev.filename}</strong>
                          {ev.caption && <div style={{ color: "#64748b", fontSize: "0.78rem" }}>{ev.caption}</div>}
                        </td>
                        <td><code>{ev.sha256.slice(0, 10)}</code></td>
                        <td className="row-gap">
                          <button type="button" className="btn btn-sm" onClick={() => api.downloadEvidence(ev.id, ev.filename)}>
                            Download
                          </button>
                          <button type="button" className="btn btn-secondary btn-sm" onClick={() => handleDeleteEvidence(ev.id)}>
                            Delete
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}

              <h4>Status Change History ({history.length})</h4>
              {history.length === 0 ? (
                <p style={{ color: "#64748b", fontSize: "0.86rem" }}>No status changes recorded yet.</p>
              ) : (
                <table>
                  <thead>
                    <tr>
                      <th>Actor</th>
                      <th>Field</th>
                      <th>Change</th>
                    </tr>
                  </thead>
                  <tbody>
                    {history.map((h) => (
                      <tr key={h.id}>
                        <td>{h.actor}</td>
                        <td>{h.field_name}</td>
                        <td>
                          {h.old_value} â†’ <strong>{h.new_value}</strong>
                          {h.comment && <div style={{ color: "#64748b", fontSize: "0.78rem" }}>{h.comment}</div>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}