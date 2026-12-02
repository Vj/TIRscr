const BASE = import.meta.env.VITE_API_BASE || "";

export function getStoredToken() {
  return localStorage.getItem("tirscr_token") || "";
}

export function setStoredToken(token) {
  if (token) {
    localStorage.setItem("tirscr_token", token);
  } else {
    localStorage.removeItem("tirscr_token");
  }
}

async function request(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  const token = getStoredToken();
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  if (options.body && !(options.body instanceof FormData) && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }

  const res = await fetch(`${BASE}${path}`, { ...options, headers });
  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      const errData = await res.json();
      if (errData.detail) {
        message = typeof errData.detail === "string" ? errData.detail : JSON.stringify(errData.detail);
      }
    } catch {
      // keep default status text
    }
    throw new Error(message);
  }
  const ct = res.headers.get("content-type") || "";
  if (ct.includes("application/json")) {
    return res.json();
  }
  return res.text();
}

export const api = {
  systemStatus: () => request("/api/v1/system/status"),
  bootstrapAdmin: (payload) => request("/api/v1/auth/bootstrap", { method: "POST", body: JSON.stringify(payload) }),
  login: (username, password) =>
    request("/api/v1/auth/login", { method: "POST", body: JSON.stringify({ username, password }) }),
  me: () => request("/api/v1/auth/me"),
  listUsers: () => request("/api/v1/auth/users"),
  createUser: (payload) => request("/api/v1/auth/users", { method: "POST", body: JSON.stringify(payload) }),

  dashboardSummary: () => request("/api/v1/dashboard/summary"),
  auditLogs: (limit = 100) => request(`/api/v1/audit-logs?limit=${limit}`),

  listClients: () => request("/api/v1/clients"),
  createClient: (payload) => request("/api/v1/clients", { method: "POST", body: JSON.stringify(payload) }),
  listProjects: () => request("/api/v1/projects"),
  createProject: (payload) => request("/api/v1/projects", { method: "POST", body: JSON.stringify(payload) }),
  assignMember: (projectId, payload) =>
    request(`/api/v1/projects/${projectId}/members`, { method: "POST", body: JSON.stringify(payload) }),

  uploadZipAssessment: (projectId, file, offlineMode, reportMode, options = {}) => {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("offline_mode", String(offlineMode));
    fd.append("report_mode", reportMode);
    for (const [k, v] of Object.entries(options)) {
      fd.append(k, String(v));
    }
    return request(`/api/v1/projects/${projectId}/assessments/upload-zip`, { method: "POST", body: fd });
  },
  uploadFileAssessment: (projectId, file, offlineMode, reportMode) => {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("offline_mode", String(offlineMode));
    fd.append("report_mode", reportMode);
    return request(`/api/v1/projects/${projectId}/assessments/upload-file`, { method: "POST", body: fd });
  },
  runGitAssessment: (projectId, payload) =>
    request(`/api/v1/projects/${projectId}/assessments/git`, { method: "POST", body: JSON.stringify(payload) }),
  importSarif: (projectId, file, targetAssessmentId = null) => {
    const fd = new FormData();
    fd.append("file", file);
    if (targetAssessmentId) {
      fd.append("target_assessment_id", String(targetAssessmentId));
    }
    return request(`/api/v1/projects/${projectId}/assessments/import-sarif`, { method: "POST", body: fd });
  },
  queueAsyncLocalScan: (projectId, payload) =>
    request(`/api/v1/projects/${projectId}/assessments/async`, { method: "POST", body: JSON.stringify(payload) }),
  getJob: (jobId) => request(`/api/v1/jobs/${jobId}`),
  listAssessments: (projectId) => request(`/api/v1/projects/${projectId}/assessments`),
  compareAssessments: (projectId, baseId, retestId) =>
    request(`/api/v1/projects/${projectId}/assessments/compare?base_id=${baseId}&retest_id=${retestId}`),

  listFindings: (assessmentId) => request(`/api/v1/assessments/${assessmentId}/findings`),
  updateFinding: (findingId, payload) =>
    request(`/api/v1/findings/${findingId}`, { method: "PATCH", body: JSON.stringify(payload) }),
  findingHistory: (findingId) => request(`/api/v1/findings/${findingId}/history`),
  reviewProjectDiff: (projectId, payload) =>
    request(/api/v1/projects/ + '' + /review/diff, { method: "POST", body: JSON.stringify(payload) }),
  aiTriageFinding: (findingId) =>
    request(`/api/v1/findings/${findingId}/triage/ai`, { method: "POST", body: JSON.stringify({}) }),

  listEvidence: (findingId) => request(`/api/v1/findings/${findingId}/evidence`),
  uploadEvidence: (findingId, file, caption = "") => {
    const fd = new FormData();
    fd.append("file", file);
    if (caption) fd.append("caption", caption);
    return request(`/api/v1/findings/${findingId}/evidence`, { method: "POST", body: fd });
  },
  deleteEvidence: (evidenceId) => request(`/api/v1/evidence/${evidenceId}`, { method: "DELETE" }),
  downloadEvidence: async (evidenceId, fallbackName = "evidence") => {
    const token = getStoredToken();
    const res = await fetch(`${BASE}/api/v1/evidence/${evidenceId}/download`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) throw new Error(`Unable to download evidence (${res.status})`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = fallbackName;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },

  getSbom: (assessmentId) => request(`/api/v1/assessments/${assessmentId}/sbom`),
  getAttackSurface: (assessmentId) => request(`/api/v1/assessments/${assessmentId}/attack-surface`),
  getCompliance: (assessmentId) => request(`/api/v1/assessments/${assessmentId}/compliance`),
  listReports: (assessmentId) => request(`/api/v1/assessments/${assessmentId}/reports`),
  regenerateReports: (assessmentId, payload) =>
    request(`/api/v1/assessments/${assessmentId}/reports/regenerate`, { method: "POST", body: JSON.stringify(payload) }),

  downloadReport: async (assessmentId, fmt) => {
    const token = getStoredToken();
    const res = await fetch(`${BASE}/api/v1/assessments/${assessmentId}/reports/${fmt}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) {
      throw new Error(`Unable to download ${fmt.toUpperCase()} report (${res.status})`);
    }
    const blob = await res.blob();
    const disp = res.headers.get("content-disposition") || "";
    const match = disp.match(/filename="?([^"]+)"?/i);
    const filename = match ? match[1] : `tirscr_assessment_${assessmentId}.${fmt}`;
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },
};