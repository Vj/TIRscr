import React, { useEffect, useState } from "react";
import { api } from "../api";

export default function FindingsView({ assessmentId, secretsOnly = false }) {
  const [findings, setFindings] = useState([]);
  const [sevFilter, setSevFilter] = useState("ALL");
  const [selected, setSelected] = useState(null);
  const [history, setHistory] = useState([]);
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
    loadFindings();
  }, [assessmentId]);

  async function openFinding(f) {
    setSelected(f);
    setValStatus(f.validation_status);
    setRemStatus(f.remediation_status);
    setNotes(f.manual_notes || "");
    setComment("");
    setMsg("");
    try {
      setHistory(await api.findingHistory(f.id));
    } catch {
      setHistory([]);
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

  if (!assessmentId) {
    return <div className="card">Select an assessment from the top bar or run a new scan first.</div>;
  }

  const filtered = findings.filter((f) => {
    if (secretsOnly && !(f.cwe.includes("798") || f.cwe.includes("321") || f.source_engine.includes("Secret") || f.source_engine === "Gitleaks")) {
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
            <span className={`badge sev-${selected.severity}`}>{selected.severity}</span>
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