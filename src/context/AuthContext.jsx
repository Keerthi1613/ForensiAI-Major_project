import React, { createContext, useContext, useState, useEffect, useCallback } from "react";
import axios from "axios";

const AuthContext = createContext(null);

const TOKEN_KEY = "forensiai_token";
const USER_KEY = "forensiai_user";
const REMEMBER_KEY = "forensiai_remember";

function isTokenExpired(token) {
  if (!token || typeof token !== "string") return true;
  const parts = token.split(".");
  if (parts.length !== 3) return false; // Non-JWT token format; let backend validate
  try {
    const base64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const payload = JSON.parse(atob(base64));
    if (typeof payload.exp === "number") {
      return Date.now() >= payload.exp * 1000;
    }
    return false;
  } catch {
    return false;
  }
}

function readStoredAuth() {
  try {
    const localToken = localStorage.getItem(TOKEN_KEY);
    const sessionToken = sessionStorage.getItem(TOKEN_KEY);
    const token = localToken || sessionToken || null;
    if (!token || isTokenExpired(token)) {
      if (token) {
        localStorage.removeItem(TOKEN_KEY);
        localStorage.removeItem(USER_KEY);
        sessionStorage.removeItem(TOKEN_KEY);
        sessionStorage.removeItem(USER_KEY);
      }
      return { token: null, user: null, remember: localStorage.getItem(REMEMBER_KEY) !== "false", expired: Boolean(token) };
    }
    const rawUser = localToken ? localStorage.getItem(USER_KEY) : sessionStorage.getItem(USER_KEY);
    let user = null;
    if (rawUser) {
      try {
        user = JSON.parse(rawUser);
      } catch {
        user = null;
      }
    }
    return { token, user, remember: Boolean(localToken), expired: false };
  } catch {
    return { token: null, user: null, remember: true, expired: false };
  }
}

function clearStoredAuth() {
  try {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
    sessionStorage.removeItem(TOKEN_KEY);
    sessionStorage.removeItem(USER_KEY);
  } catch {}
}

function persistAuth(token, user, remember) {
  clearStoredAuth();
  try {
    const storage = remember ? localStorage : sessionStorage;
    storage.setItem(TOKEN_KEY, token);
    if (user) {
      storage.setItem(USER_KEY, JSON.stringify(user));
    }
    localStorage.setItem(REMEMBER_KEY, remember ? "true" : "false");
  } catch {}
}

export const AuthProvider = ({ children }) => {
  const initial = readStoredAuth();
  const [user, setUser] = useState(initial.user);
  const [token, setToken] = useState(initial.token);
  const [sessionExpired, setSessionExpired] = useState(initial.expired);

  const logout = useCallback((expired = false) => {
    clearStoredAuth();
    setUser(null);
    setToken(null);
    setSessionExpired(expired);
  }, []);

  // Listen for 401/403 events emitted by the Axios interceptor
  useEffect(() => {
    const handleUnauthorized = () => {
      if (token) {
        logout(true);
      }
    };
    window.addEventListener("forensiai:unauthorized", handleUnauthorized);
    return () => window.removeEventListener("forensiai:unauthorized", handleUnauthorized);
  }, [token, logout]);

  // Periodically check JWT expiry so idle tabs sign out cleanly
  useEffect(() => {
    if (!token) return;
    const id = setInterval(() => {
      if (isTokenExpired(token)) {
        logout(true);
      }
    }, 60_000);
    return () => clearInterval(id);
  }, [token, logout]);

  const login = async (username, password, remember = true) => {
    try {
      const baseUrl = import.meta.env.VITE_API_BASE_URL || "http://localhost:8080/api";
      const res = await axios.post(`${baseUrl}/login`, { username: username.trim(), password });
      const nextToken = res.data?.token;
      const nextUser = res.data?.user || { username: username.trim(), role: "Analyst" };
      if (!nextToken) {
        return { success: false, error: "Authentication response did not include a session token." };
      }
      persistAuth(nextToken, nextUser, remember);
      setUser(nextUser);
      setToken(nextToken);
      setSessionExpired(false);
      return { success: true, user: nextUser };
    } catch (err) {
      const message =
        err.response?.data?.error ||
        (err.code === "ERR_NETWORK"
          ? "Unable to reach the ForensiAI backend server. Please verify it is running."
          : "Authentication failed. Please check your credentials and try again.");
      return { success: false, error: message };
    }
  };

  const register = async (username, password) => {
    try {
      const baseUrl = import.meta.env.VITE_API_BASE_URL || "http://localhost:8080/api";
      const res = await axios.post(`${baseUrl}/register`, { username: username.trim(), password });
      return { success: true, message: res.data?.message || "Analyst account created. You can now sign in." };
    } catch (err) {
      const message =
        err.response?.data?.error ||
        (err.code === "ERR_NETWORK"
          ? "Unable to reach the ForensiAI backend server. Please verify it is running."
          : "Account registration failed. Please try again.");
      return { success: false, error: message };
    }
  };

  const clearSessionExpired = useCallback(() => setSessionExpired(false), []);

  return (
    <AuthContext.Provider
      value={{
        user,
        token,
        login,
        register,
        logout: () => logout(false),
        isAuthenticated: Boolean(token && !isTokenExpired(token)),
        sessionExpired,
        clearSessionExpired,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => useContext(AuthContext);
