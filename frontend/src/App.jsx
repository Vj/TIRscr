import React, { useEffect, useState } from "react";
import { api, getStoredToken, setStoredToken } from "./api";
import LoginView from "./components/LoginView";
import DashboardView from "./components/DashboardView";
import ProjectsView from "./components/ProjectsView";
import NewScanView from "./components/NewScanView";
import FindingsView from "./components/FindingsView";
import DependenciesView from "./components/DependenciesView";
import AttackSurfaceComplianceView from "./components/AttackSurfaceComplianceView";
import AiDiffReviewView from "./components/AiDiffReviewView";
import HistoryReportsView from "./components/HistoryReportsView";
import SettingsView from "./components/SettingsView";

const NAV_ITEMS = [
  { id: "dashboard", label: "Dashboard" },
  { id: "projects", label: "Clients & Projects" },
  { id: "new_scan", label: "New Assessment / SARIF" },
  { id: "findings", label: "Findings & Triage" },
  { id: "secrets", label: "Secrets Dashboard" },
  { id: "dependencies", label: "Dependencies & SBOM" },
  { id: "surface", label: "Attack Surface & Compliance" },
  { id: "ai_review", label: "Local AI Code Review" },
  { id: "reports", label: "Reports & Retesting" },
  { id: "settings", label: "Settings & Audit" },
];

export default function App() {
  const [user, setUser] = useState(null);
  const [checkingAuth, setCheckingAuth] = useState(true);
  const [activeTab, setActiveTab] = useState("dashboard");

  const [systemStatus, setSystemStatus] = useState(null);
  const [clients, setClients] = useState([]);
  const [projects, setProjects] = useState([]);
  const [selectedProjectId, setSelectedProjectId] = useState(null);
  const [assessments, setAssessments] = useState([]);
  const [selectedAssessmentId, setSelectedAssessmentId] = useState(null);

  async function refreshWorkspace(preferProjectId = null) {
    const [st, cList, pList] = await Promise.all([
      api.systemStatus().catch(() => null),
      api.listClients().catch(() => []),
      api.listProjects().catch(() => []),
    ]);
    setSystemStatus(st);
    setClients(cList);
    setProjects(pList);

    const nextProj = preferProjectId || selectedProjectId || pList[0]?.id || null;
    setSelectedProjectId(nextProj);
    if (nextProj) {
      const aList = await api.listAssessments(nextProj).catch(() => []);
      setAssessments(aList);
      setSelectedAssessmentId(aList[0]?.id || null);
    } else {
      setAssessments([]);
      setSelectedAssessmentId(null);
    }
  }

  useEffect(() => {
    const token = getStoredToken();
    if (!token) {
      setCheckingAuth(false);
      return;
    }
    api
      .me()
      .then((u) => {
        setUser(u);
        return refreshWorkspace();
      })
      .catch(() => {
        setStoredToken("");
        setUser(null);
      })
      .finally(() => setCheckingAuth(false));
  }, []);

  async function handleProjectChange(projId) {
    setSelectedProjectId(projId);
    if (!projId) {
      setAssessments([]);
      setSelectedAssessmentId(null);
      return;
    }
    const aList = await api.listAssessments(projId).catch(() => []);
    setAssessments(aList);
    setSelectedAssessmentId(aList[0]?.id || null);
  }

  async function handleScanCompleted(newAssessmentId) {
    if (selectedProjectId) {
      const aList = await api.listAssessments(selectedProjectId).catch(() => []);
      setAssessments(aList);
    }
    setSelectedAssessmentId(newAssessmentId);
    setActiveTab("findings");
  }

  function handleLogout() {
    setStoredToken("");
    setUser(null);
    setActiveTab("dashboard");
  }

  if (checkingAuth) {
    return <div style={{ padding: 40, textAlign: "center" }}>Loading TIRscr...</div>;
  }

  if (!user) {
    return (
      <LoginView
        onAuthenticated={async (u) => {
          setUser(u);
          await refreshWorkspace();
        }}
      />
    );
  }

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand">
          <h1>TIRscr</h1>
          <small>Staarken InfoSec SAST Suite</small>
        </div>

        {NAV_ITEMS.map((item) => (
          <button
            key={item.id}
            className={`nav-btn ${activeTab === item.id ? "active" : ""}`}
            onClick={() => setActiveTab(item.id)}
          >
            {item.label}
          </button>
        ))}

        <div className="sidebar-footer">
          <div><strong>{user.full_name}</strong></div>
          <div style={{ marginBottom: 10 }}>{user.username} Â· {user.role}</div>
          <button className="btn btn-secondary btn-sm" style={{ width: "100%" }} onClick={handleLogout}>
            Sign Out
          </button>
        </div>
      </aside>

      <div className="main">
        <header className="topbar">
          <strong>{NAV_ITEMS.find((n) => n.id === activeTab)?.label}</strong>
          <div className="context-bar">
            <select
              style={{ width: 210 }}
              value={selectedProjectId || ""}
              onChange={(e) => handleProjectChange(Number(e.target.value) || null)}
            >
              <option value="">No Project Selected</option>
              {projects.map((p) => (
                <option key={p.id} value={p.id}>Project: {p.name}</option>
              ))}
            </select>
            <select
              style={{ width: 220 }}
              value={selectedAssessmentId || ""}
              onChange={(e) => setSelectedAssessmentId(Number(e.target.value) || null)}
            >
              <option value="">No Assessment Selected</option>
              {assessments.map((a) => (
                <option key={a.id} value={a.id}>
                  #{a.id} â€” {a.source_label} ({a.findings_count})
                </option>
              ))}
            </select>
          </div>
        </header>

        <main className="content">
          {activeTab === "dashboard" && (
            <DashboardView systemStatus={systemStatus} onNavigate={setActiveTab} />
          )}
          {activeTab === "projects" && (
            <ProjectsView
              user={user}
              clients={clients}
              projects={projects}
              selectedProjectId={selectedProjectId}
              onSelectProject={handleProjectChange}
              onRefreshData={refreshWorkspace}
            />
          )}
          {activeTab === "new_scan" && (
            <NewScanView
              projectId={selectedProjectId}
              selectedAssessmentId={selectedAssessmentId}
              onScanCompleted={handleScanCompleted}
            />
          )}
          {activeTab === "findings" && (
            <FindingsView assessmentId={selectedAssessmentId} secretsOnly={false} />
          )}
          {activeTab === "secrets" && (
            <FindingsView assessmentId={selectedAssessmentId} secretsOnly={true} />
          )}
          {activeTab === "dependencies" && (
            <DependenciesView assessmentId={selectedAssessmentId} />
          )}
          {activeTab === "surface" && (
            <AttackSurfaceComplianceView assessmentId={selectedAssessmentId} />
          )}
          {activeTab === "ai_review" && (
            <AiDiffReviewView projectId={selectedProjectId} systemStatus={systemStatus} />
          )}
          {activeTab === "reports" && (
            <HistoryReportsView
              projectId={selectedProjectId}
              assessments={assessments}
              selectedAssessmentId={selectedAssessmentId}
              onSelectAssessment={setSelectedAssessmentId}
            />
          )}
          {activeTab === "settings" && (
            <SettingsView user={user} systemStatus={systemStatus} projects={projects} />
          )}
        </main>
      </div>
    </div>
  );
}