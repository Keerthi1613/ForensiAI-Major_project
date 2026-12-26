import React, { useState, useEffect } from "react";
import { useNavigate, useLocation } from "react-router-dom";
import {
  FiUser,
  FiLock,
  FiEye,
  FiEyeOff,
  FiAlertCircle,
  FiCheckCircle,
  FiShield,
  FiCpu,
  FiActivity,
  FiArrowRight,
  FiLoader,
  FiUserPlus,
} from "react-icons/fi";
import { useAuth } from "../context/AuthContext.jsx";
import ForensiAILogo from "../components/ForensiAILogo.jsx";
import ThemeToggle from "../components/ThemeToggle.jsx";

export default function LoginPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const { login, register, isAuthenticated, sessionExpired, clearSessionExpired } = useAuth();

  const [mode, setMode] = useState("login"); // "login" | "register"
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [rememberMe, setRememberMe] = useState(true);
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirm, setShowConfirm] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  const redirectTo = location.state?.from?.pathname || "/dashboard";

  useEffect(() => {
    if (isAuthenticated) {
      navigate(redirectTo, { replace: true });
    }
  }, [isAuthenticated, navigate, redirectTo]);

  useEffect(() => {
    if (sessionExpired) {
      setError("Your session has expired. Please sign in again.");
      clearSessionExpired();
    }
  }, [sessionExpired, clearSessionExpired]);

  const switchMode = (nextMode) => {
    setMode(nextMode);
    setError("");
    setSuccess("");
    setConfirmPassword("");
  };

  const validate = () => {
    const trimmedUser = username.trim();
    if (!trimmedUser) {
      return "Please enter your analyst username.";
    }
    if (mode === "register" && trimmedUser.length < 3) {
      return "Username must be at least 3 characters.";
    }
    if (!password) {
      return "Please enter your password.";
    }
    if (mode === "register" && password.length < 6) {
      return "Password must be at least 6 characters.";
    }
    if (mode === "register" && password !== confirmPassword) {
      return "Passwords do not match.";
    }
    return null;
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    setSuccess("");

    const validationError = validate();
    if (validationError) {
      setError(validationError);
      return;
    }

    setLoading(true);
    try {
      if (mode === "login") {
        const result = await login(username, password, rememberMe);
        if (result.success) {
          navigate(redirectTo, { replace: true });
        } else {
          setError(result.error || "Invalid username or password.");
        }
      } else {
        const result = await register(username, password);
        if (result.success) {
          setSuccess(result.message || "Analyst account created. You can now sign in.");
          setMode("login");
          setPassword("");
          setConfirmPassword("");
        } else {
          setError(result.error || "Registration failed.");
        }
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen circuit-bg text-text-primary flex flex-col relative overflow-hidden">
      {/* Subtle decorative circuit nodes SVG overlay */}
      <svg
        aria-hidden="true"
        className="pointer-events-none fixed inset-0 w-full h-full opacity-35 dark:opacity-50"
        xmlns="http://www.w3.org/2000/svg"
      >
        <defs>
          <pattern id="fai-circuit-pattern" width="160" height="160" patternUnits="userSpaceOnUse">
            <path
              d="M0 40H48L60 52H112M160 120H116L104 108H52M40 0V32M120 160V128"
              fill="none"
              style={{ stroke: "var(--circuit-line)" }}
              strokeWidth="1"
            />
            <circle cx="48" cy="40" r="2.2" style={{ fill: "var(--circuit-dot)" }} />
            <circle cx="112" cy="52" r="2.2" style={{ fill: "var(--circuit-dot)" }} />
            <circle cx="104" cy="108" r="2.2" style={{ fill: "var(--circuit-dot)" }} />
            <circle cx="52" cy="108" r="2.2" style={{ fill: "var(--circuit-dot)" }} />
            <circle cx="40" cy="32" r="1.8" style={{ fill: "var(--circuit-dot)" }} />
            <circle cx="120" cy="128" r="1.8" style={{ fill: "var(--circuit-dot)" }} />
          </pattern>
        </defs>
        <rect width="100%" height="100%" fill="url(#fai-circuit-pattern)" />
      </svg>

      {/* Top bar with Theme Toggle */}
      <header className="relative z-10 w-full max-w-6xl mx-auto px-6 py-5 flex items-center justify-between">
        <ForensiAILogo size="sm" />
        <div className="flex items-center gap-3">
          <span className="hidden sm:inline-flex items-center gap-1.5 text-[0.65rem] font-mono uppercase tracking-[0.14em] text-text-secondary">
            <span className="h-1.5 w-1.5 rounded-full bg-success" />
            SOC Portal
          </span>
          <ThemeToggle />
        </div>
      </header>

      {/* Main Content */}
      <main className="relative z-10 flex-1 flex items-center justify-center px-4 sm:px-6 pb-12 pt-4">
        <div className="w-full max-w-5xl grid grid-cols-1 lg:grid-cols-12 gap-8 lg:gap-10 items-center">
          {/* Brand & Platform Highlights Panel (Desktop) */}
          <section className="hidden lg:flex lg:col-span-7 flex-col justify-center space-y-8 pr-4">
            <div className="space-y-5">
              <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-primary/10 border border-primary/25 text-primary text-[0.65rem] font-mono font-bold uppercase tracking-[0.16em]">
                <FiShield size={12} />
                Enterprise Cyber Defense Platform
              </div>

              <ForensiAILogo size="lg" />

              <h1 className="text-3xl xl:text-4xl font-sans font-bold tracking-tight text-text-primary leading-tight">
                Intelligent Threat Detection &amp;{" "}
                <span className="text-primary">Digital Investigation</span>
              </h1>

              <p className="text-sm text-text-secondary leading-relaxed max-w-xl">
                AI-powered cybersecurity threat detection and digital investigation platform combining
                supervised classification, anomaly detection, explainable SHAP insights, and forensic
                reporting in one unified operations console.
              </p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3.5 max-w-xl">
              <div className="bg-surface/90 backdrop-blur-sm border border-divider rounded-md p-4">
                <FiCpu className="text-primary mb-2" size={18} />
                <div className="font-mono text-[0.7rem] font-bold uppercase tracking-wider text-text-primary">
                  Explainable ML
                </div>
                <p className="text-[0.7rem] text-text-secondary mt-1 leading-snug">
                  XGBoost, Isolation Forest &amp; SHAP attribution
                </p>
              </div>
              <div className="bg-surface/90 backdrop-blur-sm border border-divider rounded-md p-4">
                <FiActivity className="text-primary mb-2" size={18} />
                <div className="font-mono text-[0.7rem] font-bold uppercase tracking-wider text-text-primary">
                  Live Timeline
                </div>
                <p className="text-[0.7rem] text-text-secondary mt-1 leading-snug">
                  Chronological event reconstruction &amp; MITRE
                </p>
              </div>
              <div className="bg-surface/90 backdrop-blur-sm border border-divider rounded-md p-4">
                <FiShield className="text-primary mb-2" size={18} />
                <div className="font-mono text-[0.7rem] font-bold uppercase tracking-wider text-text-primary">
                  Audit Reports
                </div>
                <p className="text-[0.7rem] text-text-secondary mt-1 leading-snug">
                  Advisory playbooks &amp; executive PDF dossiers
                </p>
              </div>
            </div>
          </section>

          {/* Authentication Card */}
          <section className="lg:col-span-5 w-full max-w-md mx-auto">
            <div className="bg-surface border border-divider rounded-lg p-6 sm:p-8 auth-panel-glow transition-colors duration-200">
              {/* Mobile/Tablet brand header */}
              <div className="lg:hidden mb-6 pb-5 border-b border-divider">
                <ForensiAILogo variant="stacked" size="md" showTagline />
              </div>

              {/* Card Header */}
              <div className="mb-6">
                <h2 className="text-xl font-sans font-bold text-text-primary tracking-tight">
                  {mode === "login" ? "Analyst Sign In" : "Create Analyst Account"}
                </h2>
                <p className="text-xs text-text-secondary mt-1.5 leading-relaxed">
                  {mode === "login"
                    ? "Authenticate with your ForensiAI credentials to access the SOC platform."
                    : "Register a new analyst account in the local ForensiAI authentication database."}
                </p>
              </div>

              {/* Mode Switch Tabs */}
              <div
                className="grid grid-cols-2 p-1 rounded-DEFAULT bg-elevated border border-divider mb-5"
                role="tablist"
                aria-label="Authentication mode"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === "login"}
                  onClick={() => switchMode("login")}
                  className={`py-1.5 text-[0.7rem] font-mono font-bold uppercase tracking-wider rounded-sm transition-all ${
                    mode === "login"
                      ? "bg-surface text-primary shadow-sm border border-divider"
                      : "text-text-secondary hover:text-text-primary border border-transparent"
                  }`}
                >
                  Sign In
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === "register"}
                  onClick={() => switchMode("register")}
                  className={`py-1.5 text-[0.7rem] font-mono font-bold uppercase tracking-wider rounded-sm transition-all ${
                    mode === "register"
                      ? "bg-surface text-primary shadow-sm border border-divider"
                      : "text-text-secondary hover:text-text-primary border border-transparent"
                  }`}
                >
                  Register
                </button>
              </div>

              {/* Alerts */}
              {error && (
                <div
                  role="alert"
                  className="mb-4 p-3 rounded-DEFAULT bg-danger/10 border border-danger/30 text-danger text-xs flex items-start gap-2.5 animate-fade-in"
                >
                  <FiAlertCircle size={15} className="shrink-0 mt-0.5" />
                  <span>{error}</span>
                </div>
              )}

              {success && (
                <div
                  role="status"
                  className="mb-4 p-3 rounded-DEFAULT bg-success/10 border border-success/30 text-success text-xs flex items-start gap-2.5 animate-fade-in"
                >
                  <FiCheckCircle size={15} className="shrink-0 mt-0.5" />
                  <span>{success}</span>
                </div>
              )}

              {/* Form */}
              <form onSubmit={handleSubmit} className="space-y-4" noValidate>
                <div>
                  <label htmlFor="auth-username" className="block label-mono mb-1.5">
                    Username
                  </label>
                  <div className="relative">
                    <FiUser
                      size={15}
                      className="pointer-events-none absolute left-3.5 top-1/2 -translate-y-1/2 text-text-muted"
                    />
                    <input
                      id="auth-username"
                      name="username"
                      type="text"
                      autoComplete="username"
                      value={username}
                      onChange={(e) => {
                        setUsername(e.target.value);
                        if (error) setError("");
                      }}
                      placeholder="Enter your username"
                      className="input-soc pl-10"
                      disabled={loading}
                      required
                    />
                  </div>
                </div>

                <div>
                  <label htmlFor="auth-password" className="block label-mono mb-1.5">
                    Password
                  </label>
                  <div className="relative">
                    <FiLock
                      size={15}
                      className="pointer-events-none absolute left-3.5 top-1/2 -translate-y-1/2 text-text-muted"
                    />
                    <input
                      id="auth-password"
                      name="password"
                      type={showPassword ? "text" : "password"}
                      autoComplete={mode === "login" ? "current-password" : "new-password"}
                      value={password}
                      onChange={(e) => {
                        setPassword(e.target.value);
                        if (error) setError("");
                      }}
                      placeholder={mode === "login" ? "Enter your password" : "Create a strong password"}
                      className="input-soc pl-10 pr-10"
                      disabled={loading}
                      required
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      aria-label={showPassword ? "Hide password" : "Show password"}
                      title={showPassword ? "Hide password" : "Show password"}
                      className="absolute right-3 top-1/2 -translate-y-1/2 text-text-muted hover:text-text-primary transition-colors p-0.5"
                    >
                      {showPassword ? <FiEyeOff size={15} /> : <FiEye size={15} />}
                    </button>
                  </div>
                </div>

                {mode === "register" && (
                  <div>
                    <label htmlFor="auth-confirm-password" className="block label-mono mb-1.5">
                      Confirm Password
                    </label>
                    <div className="relative">
                      <FiLock
                        size={15}
                        className="pointer-events-none absolute left-3.5 top-1/2 -translate-y-1/2 text-text-muted"
                      />
                      <input
                        id="auth-confirm-password"
                        name="confirmPassword"
                        type={showConfirm ? "text" : "password"}
                        autoComplete="new-password"
                        value={confirmPassword}
                        onChange={(e) => {
                          setConfirmPassword(e.target.value);
                          if (error) setError("");
                        }}
                        placeholder="Re-enter your password"
                        className="input-soc pl-10 pr-10"
                        disabled={loading}
                        required
                      />
                      <button
                        type="button"
                        onClick={() => setShowConfirm((v) => !v)}
                        aria-label={showConfirm ? "Hide confirm password" : "Show confirm password"}
                        title={showConfirm ? "Hide password" : "Show password"}
                        className="absolute right-3 top-1/2 -translate-y-1/2 text-text-muted hover:text-text-primary transition-colors p-0.5"
                      >
                        {showConfirm ? <FiEyeOff size={15} /> : <FiEye size={15} />}
                      </button>
                    </div>
                  </div>
                )}

                {mode === "login" && (
                  <div className="flex items-center justify-between pt-0.5">
                    <label className="inline-flex items-center gap-2 cursor-pointer select-none">
                      <input
                        type="checkbox"
                        checked={rememberMe}
                        onChange={(e) => setRememberMe(e.target.checked)}
                        className="h-3.5 w-3.5 rounded-sm border-divider cursor-pointer"
                        style={{ accentColor: "rgb(var(--color-primary))" }}
                      />
                      <span className="text-xs text-text-secondary">Remember me</span>
                    </label>
                    <span className="text-[0.65rem] font-mono text-text-muted uppercase tracking-wider">
                      24h JWT Session
                    </span>
                  </div>
                )}

                <button
                  type="submit"
                  disabled={loading}
                  className="btn-primary w-full py-2.5 flex items-center justify-center gap-2 text-xs mt-2"
                >
                  {loading ? (
                    <>
                      <FiLoader size={14} className="animate-spin" />
                      <span>{mode === "login" ? "Authenticating..." : "Creating Account..."}</span>
                    </>
                  ) : mode === "login" ? (
                    <>
                      <span>Sign In</span>
                      <FiArrowRight size={14} />
                    </>
                  ) : (
                    <>
                      <FiUserPlus size={14} />
                      <span>Create Analyst Account</span>
                    </>
                  )}
                </button>
              </form>

              <div className="mt-6 pt-5 border-t border-divider text-center">
                <p className="text-[0.7rem] text-text-secondary">
                  {mode === "login" ? (
                    <>
                      First time accessing this instance?{" "}
                      <button
                        type="button"
                        onClick={() => switchMode("register")}
                        className="font-semibold text-primary hover:text-primary-hover transition-colors underline-offset-2 hover:underline"
                      >
                        Register an analyst account
                      </button>
                    </>
                  ) : (
                    <>
                      Already have an account?{" "}
                      <button
                        type="button"
                        onClick={() => switchMode("login")}
                        className="font-semibold text-primary hover:text-primary-hover transition-colors underline-offset-2 hover:underline"
                      >
                        Sign in instead
                      </button>
                    </>
                  )}
                </p>
              </div>
            </div>

            <p className="mt-4 text-center text-[0.65rem] font-mono text-text-muted uppercase tracking-wider">
              Protected SOC Console &bull; Bcrypt &amp; Signed JWT Authentication
            </p>
          </section>
        </div>
      </main>
    </div>
  );
}
