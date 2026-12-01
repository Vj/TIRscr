import React, { useState } from "react";
import { api, setStoredToken } from "../api";

export default function LoginView({ onAuthenticated }) {
  const [mode, setMode] = useState("login"); // login | bootstrap
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [email, setEmail] = useState("admin@staarken.local");
  const [fullName, setFullName] = useState("Staarken Security Admin");
  const [error, setError] = useState("");
  const [info, setInfo] = useState("");
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e) {
    e.preventDefault();
    setError("");
    setInfo("");
    setBusy(true);
    try {
      if (mode === "bootstrap") {
        await api.bootstrapAdmin({
          username,
          email,
          full_name: fullName,
          password,
          role: "admin",
        });
        setInfo("Initial admin account created. Signing in...");
      }
      const res = await api.login(username, password);
      setStoredToken(res.access_token);
      onAuthenticated(res.user);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth-wrap">
      <div className="auth-card">
        <h2 style={{ marginBottom: 4 }}>TIRscr Security Console</h2>
        <p style={{ marginTop: 0, color: "#64748b", fontSize: "0.88rem" }}>
          Staarken InfoSec â€” Source Code Security Review Platform
        </p>

        {error && <div className="banner banner-error">{error}</div>}
        {info && <div className="banner banner-ok">{info}</div>}

        <form onSubmit={handleSubmit}>
          <label>Username</label>
          <input value={username} onChange={(e) => setUsername(e.target.value)} required />

          {mode === "bootstrap" && (
            <>
              <label>Full Name</label>
              <input value={fullName} onChange={(e) => setFullName(e.target.value)} required />
              <label>Email</label>
              <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
            </>
          )}

          <label>Password {mode === "bootstrap" && "(min 10 chars)"}</label>
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
          />

          <div style={{ marginTop: 18, display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <button className="btn" type="submit" disabled={busy}>
              {busy ? "Working..." : mode === "bootstrap" ? "Create Admin & Sign In" : "Sign In"}
            </button>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => {
                setError("");
                setMode(mode === "login" ? "bootstrap" : "login");
              }}
            >
              {mode === "login" ? "First-Time Setup" : "Back to Login"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}