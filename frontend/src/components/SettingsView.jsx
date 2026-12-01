import React, { useEffect, useState } from "react";
import { api } from "../api";

export default function SettingsView({ user, systemStatus, projects }) {
  const [users, setUsers] = useState([]);
  const [logs, setLogs] = useState([]);
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState("analyst");

  const [assignProjId, setAssignProjId] = useState("");
  const [assignUserId, setAssignUserId] = useState("");
  const [assignLevel, setAssignLevel] = useState("analyst");

  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");

  async function loadAdminData() {
    if (user.role !== "admin") return;
    try {
      const [uList, aLogs] = await Promise.all([api.listUsers(), api.auditLogs(50)]);
      setUsers(uList);
      setLogs(aLogs);
    } catch (e) {
      setErr(e.message);
    }
  }

  useEffect(() => {
    loadAdminData();
  }, [user.role]);

  async function handleCreateUser(e) {
    e.preventDefault();
    setErr("");
    setMsg("");
    try {
      await api.createUser({ username, email, full_name: fullName, password, role });
      setUsername("");
      setEmail("");
      setFullName("");
      setPassword("");
      setMsg("User account created.");
      await loadAdminData();
    } catch (e2) {
      setErr(e2.message);
    }
  }

  async function handleAssign(e) {
    e.preventDefault();
    setErr("");
    setMsg("");
    try {
      await api.assignMember(Number(assignProjId), {
        user_id: Number(assignUserId),
        access_level: assignLevel,
      });
      setMsg("Project membership assigned.");
    } catch (e2) {
      setErr(e2.message);
    }
  }

  const dbMeta = systemStatus?.db_metadata || {};

  return (
    <div>
      {err && <div className="banner banner-error">{err}</div>}
      {msg && <div className="banner banner-ok">{msg}</div>}

      <div className="card">
        <h3>Vulnerability Database & Engine Status</h3>
        <table>
          <tbody>
            <tr><th>Operating Mode</th><td>{systemStatus?.offline_mode ? "Offline (Air-Gapped)" : "Online"}</td></tr>
            <tr><th>OSV DB Version</th><td>{dbMeta.osv_db_version}</td></tr>
            <tr><th>OSV DB Updated At</th><td>{dbMeta.osv_db_updated_at}</td></tr>
            <tr><th>Staarken Rules Version</th><td>{dbMeta.semgrep_rules_version}</td></tr>
          </tbody>
        </table>
      </div>

      {user.role === "admin" && (
        <>
          <div className="grid-2">
            <div className="card">
              <h3>Create Consultant Account</h3>
              <form onSubmit={handleCreateUser}>
                <label>Username</label>
                <input value={username} onChange={(e) => setUsername(e.target.value)} required />
                <label>Full Name</label>
                <input value={fullName} onChange={(e) => setFullName(e.target.value)} required />
                <label>Email</label>
                <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
                <label>Password (min 10 chars)</label>
                <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required />
                <label>Role</label>
                <select value={role} onChange={(e) => setRole(e.target.value)}>
                  <option value="analyst">Analyst</option>
                  <option value="lead_analyst">Lead Analyst</option>
                  <option value="viewer">Viewer (Read-Only)</option>
                  <option value="admin">Admin</option>
                </select>
                <div style={{ marginTop: 12 }}>
                  <button className="btn" type="submit">Create User</button>
                </div>
              </form>
            </div>

            <div className="card">
              <h3>Assign User to Project (RBAC Segregation)</h3>
              <form onSubmit={handleAssign}>
                <label>Project</label>
                <select value={assignProjId} onChange={(e) => setAssignProjId(e.target.value)} required>
                  <option value="">Select project...</option>
                  {projects.map((p) => (
                    <option key={p.id} value={p.id}>#{p.id} â€” {p.name}</option>
                  ))}
                </select>
                <label>User</label>
                <select value={assignUserId} onChange={(e) => setAssignUserId(e.target.value)} required>
                  <option value="">Select user...</option>
                  {users.map((u) => (
                    <option key={u.id} value={u.id}>{u.username} ({u.role})</option>
                  ))}
                </select>
                <label>Access Level</label>
                <select value={assignLevel} onChange={(e) => setAssignLevel(e.target.value)}>
                  <option value="analyst">Analyst</option>
                  <option value="lead_analyst">Lead Analyst</option>
                  <option value="viewer">Viewer</option>
                </select>
                <div style={{ marginTop: 12 }}>
                  <button className="btn" type="submit">Assign Access</button>
                </div>
              </form>
            </div>
          </div>

          <div className="card">
            <h3>Recent Security Audit Logs ({logs.length})</h3>
            <table>
              <thead>
                <tr>
                  <th>Time (UTC)</th>
                  <th>Actor</th>
                  <th>Action</th>
                  <th>Resource</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {logs.map((l) => (
                  <tr key={l.id}>
                    <td><code>{l.timestamp.slice(0, 19)}</code></td>
                    <td>{l.actor}</td>
                    <td><code>{l.action}</code></td>
                    <td>{l.resource_type} {l.resource_id ? `#${l.resource_id}` : ""}</td>
                    <td>{l.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}