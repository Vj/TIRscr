import React, { useState } from "react";
import { api } from "../api";

export default function ProjectsView({
  user,
  clients,
  projects,
  selectedProjectId,
  onSelectProject,
  onRefreshData,
}) {
  const [clientName, setClientName] = useState("");
  const [industry, setIndustry] = useState("");
  const [contactEmail, setContactEmail] = useState("");

  const [projClientId, setProjClientId] = useState("");
  const [projName, setProjName] = useState("");
  const [projDesc, setProjDesc] = useState("");
  const [retentionDays, setRetentionDays] = useState(30);
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");

  const canManage = user.role === "admin" || user.role === "lead_analyst";

  async function handleCreateClient(e) {
    e.preventDefault();
    setErr("");
    setMsg("");
    try {
      await api.createClient({ name: clientName, industry, contact_email: contactEmail });
      setClientName("");
      setIndustry("");
      setContactEmail("");
      setMsg("Client created.");
      await onRefreshData();
    } catch (e2) {
      setErr(e2.message);
    }
  }

  async function handleCreateProject(e) {
    e.preventDefault();
    setErr("");
    setMsg("");
    try {
      const created = await api.createProject({
        client_id: Number(projClientId || clients[0]?.id),
        name: projName,
        description: projDesc,
        retention_days: Number(retentionDays),
      });
      setProjName("");
      setProjDesc("");
      setMsg(`Project '${created.name}' created.`);
      await onRefreshData(created.id);
    } catch (e2) {
      setErr(e2.message);
    }
  }

  return (
    <div>
      {err && <div className="banner banner-error">{err}</div>}
      {msg && <div className="banner banner-ok">{msg}</div>}

      <div className="card">
        <h3>Accessible Projects ({projects.length})</h3>
        {projects.length === 0 ? (
          <p style={{ color: "#64748b" }}>No projects found. Create a client and project below.</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>ID</th>
                <th>Project Name</th>
                <th>Client</th>
                <th>Retention</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {projects.map((p) => {
                const c = clients.find((x) => x.id === p.client_id);
                const active = p.id === selectedProjectId;
                return (
                  <tr key={p.id}>
                    <td>#{p.id}</td>
                    <td>
                      <strong>{p.name}</strong>
                      {p.description && <div style={{ color: "#64748b", fontSize: "0.8rem" }}>{p.description}</div>}
                    </td>
                    <td>{c ? c.name : `Client #${p.client_id}`}</td>
                    <td>{p.retention_days} days</td>
                    <td>
                      <button
                        className={`btn btn-sm ${active ? "" : "btn-secondary"}`}
                        onClick={() => onSelectProject(p.id)}
                      >
                        {active ? "Active" : "Select"}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      {canManage && (
        <div className="grid-2">
          <div className="card">
            <h3>Add Client</h3>
            <form onSubmit={handleCreateClient}>
              <label>Client Name</label>
              <input value={clientName} onChange={(e) => setClientName(e.target.value)} required />
              <label>Industry</label>
              <input value={industry} onChange={(e) => setIndustry(e.target.value)} placeholder="BFSI, SaaS, Healthcare..." />
              <label>Contact Email</label>
              <input value={contactEmail} onChange={(e) => setContactEmail(e.target.value)} />
              <div style={{ marginTop: 14 }}>
                <button className="btn" type="submit">Create Client</button>
              </div>
            </form>
          </div>

          <div className="card">
            <h3>Create Project</h3>
            <form onSubmit={handleCreateProject}>
              <label>Client</label>
              <select
                value={projClientId || clients[0]?.id || ""}
                onChange={(e) => setProjClientId(e.target.value)}
                required
              >
                <option value="" disabled>Select a client...</option>
                {clients.map((c) => (
                  <option key={c.id} value={c.id}>{c.name}</option>
                ))}
              </select>
              <label>Project Name</label>
              <input value={projName} onChange={(e) => setProjName(e.target.value)} required />
              <label>Description</label>
              <input value={projDesc} onChange={(e) => setProjDesc(e.target.value)} />
              <label>Source Retention (Days)</label>
              <input
                type="number"
                min={1}
                max={365}
                value={retentionDays}
                onChange={(e) => setRetentionDays(e.target.value)}
              />
              <div style={{ marginTop: 14 }}>
                <button className="btn" type="submit" disabled={clients.length === 0}>
                  Create Project
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}