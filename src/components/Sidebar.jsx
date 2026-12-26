import React from "react";
import { NavLink, Link } from "react-router-dom";
import {
  FiAlertCircle,
  FiClock,
  FiGrid,
  FiFileText,
  FiChevronLeft,
  FiChevronRight,
  FiHardDrive,
  FiCpu,
  FiHome,
  FiX,
} from "react-icons/fi";
import ForensiAILogo from "./ForensiAILogo.jsx";

const navItems = [
  { to: "/", label: "Overview", icon: FiHome },
  { to: "/dashboard", label: "Live Dashboard", icon: FiGrid },
  { to: "/incidents", label: "Threat Events", icon: FiAlertCircle },
  { to: "/timeline", label: "Timeline", icon: FiClock },
  { to: "/investigation", label: "Incident Investigation", icon: FiCpu },
  { to: "/reports", label: "Reports", icon: FiFileText },
  { to: "/ingest", label: "Data Ingestion", icon: FiHardDrive },
];

export default function Sidebar({
  collapsed,
  mobileOpen,
  onMobileOpenChange,
  onToggleCollapsed,
}) {
  return (
    <aside
      aria-label="Primary navigation"
      className={[
        "fixed inset-y-0 left-0 z-50 bg-secondary border-r border-divider shadow-sm transition-all duration-300 ease-in-out",
        "w-[232px]",
        collapsed ? "lg:w-[64px]" : "lg:w-[232px]",
        mobileOpen ? "translate-x-0" : "-translate-x-full lg:translate-x-0",
      ].join(" ")}
    >
      <div className="flex h-full flex-col">
        {/* Brand Header */}
        <div
          className={`h-[56px] flex items-center border-b border-divider shrink-0 ${
            collapsed ? "lg:justify-center lg:px-0 px-4 justify-between" : "px-4 justify-between"
          }`}
        >
          <Link
            to="/dashboard"
            onClick={() => onMobileOpenChange(false)}
            className="flex items-center overflow-hidden focus:outline-none"
            title="ForensiAI Dashboard"
          >
            {collapsed ? (
              <>
                <span className="hidden lg:inline-flex">
                  <ForensiAILogo variant="compact" size="sm" />
                </span>
                <span className="lg:hidden">
                  <ForensiAILogo size="sm" />
                </span>
              </>
            ) : (
              <ForensiAILogo size="sm" />
            )}
          </Link>

          <button
            type="button"
            onClick={() => onMobileOpenChange(false)}
            aria-label="Close navigation menu"
            className="lg:hidden p-1.5 rounded-sm text-text-secondary hover:text-text-primary hover:bg-elevated transition-colors"
          >
            <FiX size={18} />
          </button>
        </div>

        {/* Section Label */}
        {!collapsed && (
          <div className="px-4 pt-5 pb-2 hidden lg:block">
            <span className="font-mono text-[0.6rem] font-bold uppercase tracking-[0.16em] text-text-muted">
              Operations Console
            </span>
          </div>
        )}
        <div className="px-4 pt-5 pb-2 lg:hidden">
          <span className="font-mono text-[0.6rem] font-bold uppercase tracking-[0.16em] text-text-muted">
            Operations Console
          </span>
        </div>

        {/* Navigation Section */}
        <nav className="flex-1 py-1 space-y-0.5 overflow-y-auto overflow-x-hidden px-2">
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === "/"}
                title={collapsed ? item.label : undefined}
                onClick={() => onMobileOpenChange(false)}
                className={({ isActive }) =>
                  [
                    "group flex items-center h-10 rounded-DEFAULT transition-all duration-150 relative overflow-hidden",
                    collapsed ? "lg:justify-center lg:px-0 px-3" : "px-3",
                    isActive
                      ? "text-primary font-semibold bg-primary/10 border border-primary/25"
                      : "text-text-secondary hover:text-text-primary hover:bg-elevated border border-transparent",
                  ].join(" ")
                }
              >
                {({ isActive }) => (
                  <>
                    {isActive && (
                      <span
                        aria-hidden="true"
                        className="absolute left-0 top-1.5 bottom-1.5 w-[3px] rounded-r bg-primary"
                      />
                    )}
                    <div className="shrink-0 w-5 flex items-center justify-center">
                      <Icon size={17} />
                    </div>
                    <span
                      className={`ml-3 text-[0.75rem] font-medium font-sans truncate tracking-wide ${
                        collapsed ? "lg:hidden" : ""
                      }`}
                    >
                      {item.label}
                    </span>
                  </>
                )}
              </NavLink>
            );
          })}
        </nav>

        {/* Footer / Collapse Toggle */}
        <div className="border-t border-divider hidden lg:block">
          <button
            type="button"
            onClick={onToggleCollapsed}
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            className="w-full flex items-center justify-center gap-2 h-11 text-text-secondary hover:text-primary hover:bg-elevated transition-colors"
          >
            {collapsed ? (
              <FiChevronRight size={16} />
            ) : (
              <>
                <FiChevronLeft size={16} />
                <span className="text-[0.65rem] font-mono uppercase tracking-wider">Collapse</span>
              </>
            )}
          </button>
        </div>
      </div>
    </aside>
  );
}
