import axios from "axios";

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || "http://localhost:8080/api";

const api = axios.create({
  baseURL: API_BASE_URL,
});

function getStoredToken() {
  try {
    return localStorage.getItem("forensiai_token") || sessionStorage.getItem("forensiai_token");
  } catch {
    return null;
  }
}

api.interceptors.request.use((config) => {
  const token = getStoredToken();
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

api.interceptors.response.use(
  (response) => response,
  (error) => {
    const status = error?.response?.status;
    const url = error?.config?.url || "";
    const isAuthRoute = url.includes("/login") || url.includes("/register");
    if ((status === 401 || status === 403) && !isAuthRoute) {
      if (typeof window !== "undefined") {
        window.dispatchEvent(new CustomEvent("forensiai:unauthorized"));
      }
    }
    return Promise.reject(error);
  }
);

export const login = (credentials) => api.post("/login", credentials).then(r => r.data);
export const register = (data) => api.post("/register", data).then(r => r.data);

export const getDashboard = (scope = "detected") =>
  api.get("/dashboard", { params: { scope } }).then((r) => r.data);
export const getIncidents = (params = { limit: 1000 }) =>
  api.get("/incidents", { params }).then((r) => r.data);
export const getIncidentExplanation = (id) =>
  api.get(`/incidents/${id}/explain`).then((r) => r.data);
export const explainSampleData = (sample) =>
  api.post("/explain", { sample }).then((r) => r.data);
export const getNotifications = () => api.get("/notifications").then((r) => r.data);
export const getTimeline = (params = {}) =>
  api.get("/timeline", { params }).then((r) => r.data);
export const getReport = (scope = "detected") =>
  api.get("/report", { params: { scope }, timeout: 0 }).then((r) => r.data);
export const chatWithAI = (message, incident = null) =>
  api.post("/chat", { message, incident }).then((r) => r.data);
export const getIngestionRuns = (limit = 50) =>
  api.get("/ingestion-runs", { params: { limit } }).then((r) => r.data);
export const getSecurityIncidents = (params = {}) =>
  api.get("/security-incidents", { params }).then((r) => r.data);

// Ingestion Services
export const ingestData = (data) => api.post("/ingest", { data }).then(r => r.data);
export const uploadFile = (formData, onProgress) => api.post("/upload", formData, {
  timeout: 0, // Disable timeout for large forensic uplinks
  onUploadProgress: (progressEvent) => {
    if (onProgress && progressEvent.total) {
      const percentCompleted = Math.round((progressEvent.loaded * 100) / progressEvent.total);
      onProgress(percentCompleted);
    }
  }
}).then(r => r.data);
export const getLocalArchive = () => api.get("/archive").then(r => r.data);
export const ingestFromArchive = (filename) => api.post("/archive/ingest", { filename }).then(r => r.data);

// Module 1: Dataset Ingestion & Validation Services
export const uploadDataset = (formData, onProgress) => api.post("/datasets/upload", formData, {
  timeout: 0,
  onUploadProgress: (progressEvent) => {
    if (onProgress && progressEvent.total) {
      const percentCompleted = Math.round((progressEvent.loaded * 100) / progressEvent.total);
      onProgress(percentCompleted);
    }
  }
}).then(r => r.data);

export const getDatasets = () => api.get("/datasets").then(r => r.data);
export const getDatasetById = (id) => api.get(`/datasets/${id}`).then(r => r.data);
export const deleteDataset = (id) => api.delete(`/datasets/${id}`).then(r => r.data);

export const getDatasetProfile = (id, targetColumn) => {
  const url = targetColumn 
    ? `/datasets/${id}/profile?targetColumn=${encodeURIComponent(targetColumn)}` 
    : `/datasets/${id}/profile`;
  return api.get(url).then(r => r.data);
};

export const updateDatasetTarget = (id, targetColumn) => 
  api.post(`/datasets/${id}/profile`, { targetColumn }).then(r => r.data);

// Module 3: ML Preprocessing Pipeline Services
export const preprocessDataset = (id, options = {}) => 
  api.post(`/datasets/${id}/preprocess`, options).then(r => r.data);

export const getPreprocessingSchema = (id, targetColumn) => {
  const url = targetColumn 
    ? `/datasets/${id}/preprocess/schema?targetColumn=${encodeURIComponent(targetColumn)}` 
    : `/datasets/${id}/preprocess/schema`;
  return api.get(url).then(r => r.data);
};

export default api;
