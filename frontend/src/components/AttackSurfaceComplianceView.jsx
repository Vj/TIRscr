import React, { useEffect, useState } from "react";
import { api } from "../api";

export default function AttackSurfaceComplianceView({ assessmentId }) {
  const [surface, setSurface] = useState(null);
  const [compliance, setCompliance] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!assessmentId) return;
    setError("");
    Promise.all([
      api.getAttackSurface(assessmentId).catch(() => null),
      api.getCompliance(assessmentId).catch(() => null),
    ])
      .then(([s, c]) => {
        setSurface(s);
        setCompliance(c);
      })
      .catch((e) => setError(e.message));
  }, [assessmentId]);

  if (!assessmentId) {
    return <div className="card">Select an assessment to inspect extracted API entry points and compliance impact.</div>;
  }

  const endpoints = surface?.endpoints || [];
  const frameworks = compliance?.frameworks || {};

  return (
    <div>
      {error && <div className="banner banner-error">{error}</div>}

      <div className="kpi-grid">
        <div className="kpi">
          <div className="kpi-value">{surface ? surface.total_endpoints : 0}</div>
          <div className="kpi-label">Extracted API/Web Routes</div>
        </div>
        <div className="kpi">
          <div className="kpi-value" style={{ color: "#c2410c" }}>
            {surface ? surface.endpoints_without_visible_auth : 0}
          </div>
          <div className="kpi-label">Routes Without Visible Auth</div>
        </div>
        <div className="kpi">
          <div className="kpi-value">{Object.keys(frameworks).length}</div>
          <div className="kpi-label">Impacted Compliance Frameworks</div>
        </div>
      </div>

      <div className="card">
        <h3>Extracted Entry Points & Attack Surface (Pentest Handoff)</h3>
        {endpoints.length === 0 ? (
          <p style={{ color: "#64748b" }}>No FastAPI, Flask, Django, Express, Spring Boot, or Laravel routes detected.</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Framework</th>
                <th>Method</th>
                <th>Route</th>
                <th>Params</th>
                <th>Auth Signal</th>
                <th>Location</th>
              </tr>
            </thead>
            <tbody>
              {endpoints.map((ep, i) => (
                <tr key={`${ep.file}-${ep.line}-${i}`}>
                  <td>{ep.framework}</td>
                  <td><strong>{ep.method}</strong></td>
                  <td><code>{ep.path}</code></td>
                  <td>{ep.params?.length ? ep.params.join(", ") : "-"}</td>
                  <td>
                    {ep.auth_detected ? (
                      <span className="badge badge-ok">{ep.auth_hint}</span>
                    ) : (
                      <span className="badge sev-High">No Visible Auth</span>
                    )}
                  </td>
                  <td><code>{ep.file}:{ep.line}</code></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="card">
        <h3>Regulatory & Standards Compliance Impact (ISO 27001, PCI DSS v4.0, DPDP 2025, RBI, ASVS/MASVS)</h3>
        {Object.keys(frameworks).length === 0 ? (
          <p style={{ color: "#64748b" }}>No active non-false-positive compliance impacts for this assessment.</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Framework</th>
                <th>Impacted Controls (Finding Count)</th>
              </tr>
            </thead>
            <tbody>
              {Object.entries(frameworks).map(([std, items]) => (
                <tr key={std}>
                  <td><strong>{std.toUpperCase()}</strong></td>
                  <td>
                    {items.map((x) => `${x.control} (${x.finding_count})`).join("  |  ")}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}