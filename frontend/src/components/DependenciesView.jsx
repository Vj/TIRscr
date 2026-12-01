import React, { useEffect, useState } from "react";
import { api } from "../api";

export default function DependenciesView({ assessmentId }) {
  const [sbom, setSbom] = useState(null);
  const [scaFindings, setScaFindings] = useState([]);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!assessmentId) return;
    setError("");
    Promise.all([
      api.getSbom(assessmentId).catch(() => null),
      api.listFindings(assessmentId).catch(() => []),
    ])
      .then(([s, f]) => {
        setSbom(s);
        setScaFindings(f.filter((x) => x.source_engine === "OSV-Scanner" || x.cwe === "CWE-1395"));
      })
      .catch((e) => setError(e.message));
  }, [assessmentId]);

  if (!assessmentId) {
    return <div className="card">Select an assessment to inspect third-party dependencies and CycloneDX SBOM.</div>;
  }

  const components = sbom?.components || [];

  return (
    <div>
      {error && <div className="banner banner-error">{error}</div>}

      <div className="card">
        <div className="row-gap" style={{ justifyContent: "space-between" }}>
          <h3 style={{ margin: 0 }}>CycloneDX 1.5 SBOM Inventory ({components.length} components)</h3>
          <button className="btn btn-sm" onClick={() => api.downloadReport(assessmentId, "sbom")}>
            Download sbom.cdx.json
          </button>
        </div>

        {components.length === 0 ? (
          <p style={{ color: "#64748b" }}>No dependency manifests (requirements.txt, package.json, pom.xml, composer.json) found.</p>
        ) : (
          <table style={{ marginTop: 12 }}>
            <thead>
              <tr>
                <th>Package</th>
                <th>Version</th>
                <th>PURL</th>
                <th>Manifest</th>
              </tr>
            </thead>
            <tbody>
              {components.map((c) => {
                const manifest = (c.properties || []).find((p) => p.name === "tirscr:manifest")?.value || "-";
                return (
                  <tr key={c["bom-ref"]}>
                    <td><strong>{c.name}</strong></td>
                    <td>{c.version}</td>
                    <td><code>{c.purl}</code></td>
                    <td><code>{manifest}</code></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      <div className="card">
        <h3>Vulnerable Dependencies â€” SCA ({scaFindings.length})</h3>
        {scaFindings.length === 0 ? (
          <p style={{ color: "#64748b" }}>No CVE alerts reported for this assessment.</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Vulnerability</th>
                <th>Severity</th>
                <th>Manifest</th>
                <th>Recommendation</th>
              </tr>
            </thead>
            <tbody>
              {scaFindings.map((f) => (
                <tr key={f.id}>
                  <td><strong>{f.vulnerability_name}</strong></td>
                  <td><span className={`badge sev-${f.severity}`}>{f.severity}</span></td>
                  <td><code>{f.affected_file}</code></td>
                  <td>{f.recommendation}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}