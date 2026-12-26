import React, { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate, Link } from "react-router-dom";
import {
  FiBell,
  FiMenu,
  FiSearch,
  FiLogOut,
  FiUser,
  FiChevronDown,
} from "react-icons/fi";
import { useAuth } from "../context/AuthContext.jsx";
import { getNotifications } from "../services/api.js";
import { formatTimestamp } from "../utils/formatUtils.js";
import ForensiAILogo from "./ForensiAILogo.jsx";
import ThemeToggle from "./ThemeToggle.jsx";

export default function Navbar({ onOpenMobileSidebar, sidebarWidth }) {
  const navigate = useNavigate();
  const { user, logout } = useAuth();
  const [search, setSearch] = useState("");
  const [notifOpen, setNotifOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  const [notifications, setNotifications] = useState([]);
  const notifRef = useRef(null);
  const profileRef = useRef(null);

  const hasHighRisk = useMemo(() => {
    return notifications.some((n) => n.riskLevel === "High");
  }, [notifications]);

  useEffect(() => {
    fetchNotifications();
    const interval = setInterval(fetchNotifications, 10000);
    return () => clearInterval(interval);
  }, []);

  const fetchNotifications = async () => {
    try {
      const data = await getNotifications();
      setNotifications(data || []);
    } catch (err) {
      console.error("Failed to fetch notifications", err);
    }
  };

  useEffect(() => {
    function onKeyDown(e) {
      if (e.key === "Escape") {
        setNotifOpen(false);
        setProfileOpen(false);
      }
    }
    function onPointerDown(e) {
      if (notifRef.current && !notifRef.current.contains(e.target)) setNotifOpen(false);
      if (profileRef.current && !profileRef.current.contains(e.target)) setProfileOpen(false);
    }
    window.addEventListener("keydown", onKeyDown);
    window.addEventListener("mousedown", onPointerDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("mousedown", onPointerDown);
    };
  }, []);

  const onSubmit = (e) => {
    e.preventDefault();
    const q = search.trim();
    if (q) navigate(`/incidents?query=${encodeURIComponent(q)}`);
  };

  const handleLogout = () => {
    setProfileOpen(false);
    logout();
    navigate("/login", { replace: true });
  };

  return (
    <header
      className="fixed top-0 right-0 z-30 bg-secondary/95 backdrop-blur-sm border-b border-divider transition-all duration-300"
      style={{ left: sidebarWidth || 0 }}
    >
      <div className="h-[56px] px-4 sm:px-6 flex items-center justify-between gap-3">
        {/* Left: Mobile Menu & Node Status */}
        <div className="flex items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={onOpenMobileSidebar}
            aria-label="Open navigation menu"
            className="lg:hidden p-2 -ml-1 rounded-DEFAULT text-text-secondary hover:text-primary hover:bg-elevated transition-colors"
          >
            <FiMenu size={20} />
          </button>

          <Link to="/dashboard" className="lg:hidden flex items-center">
            <ForensiAILogo size="sm" />
          </Link>

          <div className="hidden lg:flex items-center gap-2 px-2.5 py-1 rounded-sm bg-success/10 border border-success/20 text-[0.62rem] font-mono font-bold text-success uppercase tracking-[0.12em]">
            <span className="h-1.5 w-1.5 rounded-full bg-success" />
            Node Active
          </div>
        </div>

        {/* Center: Global Search */}
        <form onSubmit={onSubmit} className="hidden md:flex flex-1 max-w-md lg:max-w-lg mx-4">
          <div className="w-full relative group">
            <FiSearch
              className="absolute left-3 top-1/2 -translate-y-1/2 text-text-muted group-focus-within:text-primary transition-colors pointer-events-none"
              size={14}
            />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search threat events, IPs, categories..."
              aria-label="Global threat search"
              className="w-full bg-elevated/70 border border-divider rounded-DEFAULT pl-9 pr-4 py-1.5 text-xs text-text-primary placeholder:text-text-muted outline-none focus:border-primary focus:bg-surface focus:ring-1 focus:ring-primary/20 transition-all"
            />
          </div>
        </form>

        {/* Right: Theme Toggle, Notifications, Profile */}
        <div className="flex items-center gap-2 sm:gap-3 shrink-0">
          <ThemeToggle compact />

          <div className="relative" ref={notifRef}>
            <button
              type="button"
              onClick={() => {
                setNotifOpen(!notifOpen);
                setProfileOpen(false);
              }}
              aria-label="Notifications"
              title="System feed notifications"
              className="h-8 w-8 inline-flex items-center justify-center rounded-DEFAULT border border-transparent text-text-secondary hover:text-text-primary hover:bg-elevated hover:border-divider transition-all relative"
            >
              <FiBell size={17} className={hasHighRisk ? "text-danger" : ""} />
              {notifications.length > 0 && (
                <span className="absolute top-1.5 right-1.5 h-1.5 w-1.5 bg-primary rounded-full ring-2 ring-secondary" />
              )}
            </button>

            {notifOpen && (
              <div className="absolute top-full right-0 mt-2 w-72 sm:w-80 soc-card p-0 overflow-hidden shadow-lg bg-surface border border-divider z-50">
                <div className="px-4 py-2.5 border-b border-divider bg-elevated/60 flex items-center justify-between">
                  <span className="label-mono text-primary">System Feed</span>
                  <span className="text-[0.6rem] font-mono text-text-muted uppercase">
                    {notifications.length} items
                  </span>
                </div>
                <div className="max-h-80 overflow-y-auto">
                  {notifications.length > 0 ? (
                    notifications.map((n) => (
                      <div
                        key={n.id}
                        onClick={() => {
                          setNotifOpen(false);
                          navigate("/incidents");
                        }}
                        className="p-3 hover:bg-elevated transition-colors border-b border-divider last:border-0 cursor-pointer"
                      >
                        <div className="flex items-start gap-3">
                          <div
                            className={`mt-1.5 h-1.5 w-1.5 rounded-full shrink-0 ${
                              n.riskLevel === "High" ? "bg-danger" : "bg-success"
                            }`}
                          />
                          <div className="min-w-0">
                            <div className="text-[0.72rem] font-medium text-text-primary line-clamp-2">
                              {n.title}
                            </div>
                            <div className="text-[0.62rem] font-mono text-text-muted mt-1 uppercase tracking-tight">
                              {formatTimestamp(n.timestamp)}
                            </div>
                          </div>
                        </div>
                      </div>
                    ))
                  ) : (
                    <div className="p-6 text-center text-[0.65rem] text-text-muted uppercase tracking-widest font-mono">
                      Buffer clear
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>

          <div className="flex items-center gap-2.5 pl-2.5 sm:pl-3 border-l border-divider relative" ref={profileRef}>
            <button
              type="button"
              onClick={() => {
                setProfileOpen(!profileOpen);
                setNotifOpen(false);
              }}
              className="flex items-center gap-2.5 rounded-DEFAULT p-1 hover:bg-elevated transition-colors focus:outline-none focus:ring-2 focus:ring-primary/30"
              aria-expanded={profileOpen}
              aria-haspopup="menu"
            >
              <div className="hidden sm:block text-right">
                <div className="text-xs font-semibold text-text-primary leading-tight">
                  {user?.username || "Analyst"}
                </div>
                <div className="text-[0.6rem] font-mono font-bold text-text-secondary uppercase tracking-wider flex items-center justify-end gap-0.5">
                  {user?.role || "Analyst"}
                  <FiChevronDown size={11} />
                </div>
              </div>

              <div className="h-8 w-8 bg-primary/15 border border-primary/35 flex items-center justify-center text-primary font-mono text-xs font-bold rounded-DEFAULT">
                {(user?.username?.[0] || "A").toUpperCase()}
              </div>
            </button>

            {profileOpen && (
              <div
                role="menu"
                className="absolute top-full right-0 mt-2 bg-surface border border-divider rounded-DEFAULT shadow-lg overflow-hidden min-w-[196px] z-50"
              >
                <div className="px-4 py-3 border-b border-divider bg-elevated/60">
                  <div className="text-xs font-bold text-text-primary truncate">
                    {user?.username || "Analyst"}
                  </div>
                  <div className="text-[0.6rem] font-mono text-text-muted mt-0.5 uppercase tracking-widest">
                    Active Session &bull; {user?.role || "Analyst"}
                  </div>
                </div>
                <Link
                  to="/profile"
                  role="menuitem"
                  onClick={() => setProfileOpen(false)}
                  className="flex items-center gap-3 px-4 py-2.5 text-[0.72rem] font-mono uppercase font-bold text-text-primary hover:bg-elevated transition-colors border-b border-divider"
                >
                  <FiUser size={14} className="text-primary" /> Profile
                </Link>
                <button
                  type="button"
                  role="menuitem"
                  onClick={handleLogout}
                  className="w-full flex items-center gap-3 px-4 py-2.5 text-[0.72rem] font-mono uppercase font-bold text-danger hover:bg-danger/10 transition-colors"
                >
                  <FiLogOut size={14} /> Sign Out
                </button>
              </div>
            )}
          </div>
        </div>
      </div>
    </header>
  );
}
