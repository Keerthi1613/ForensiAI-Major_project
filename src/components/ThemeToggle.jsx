import React from "react";
import { FiMoon, FiSun } from "react-icons/fi";
import { useTheme } from "../context/ThemeContext.jsx";

export default function ThemeToggle({ compact = false, className = "" }) {
  const { isDark, toggleTheme } = useTheme();

  return (
    <button
      type="button"
      onClick={toggleTheme}
      aria-label={isDark ? "Switch to light theme" : "Switch to dark theme"}
      title={isDark ? "Switch to light mode" : "Switch to dark mode"}
      className={[
        "inline-flex items-center justify-center gap-2 rounded-DEFAULT border border-divider bg-secondary text-text-secondary hover:text-primary hover:border-primary/50 hover:bg-elevated transition-all duration-200 focus:outline-none focus:ring-2 focus:ring-primary/30",
        compact ? "h-8 w-8" : "h-8 px-2.5 text-[0.65rem] font-mono font-bold uppercase tracking-wider",
        className,
      ].join(" ")}
    >
      {isDark ? (
        <FiSun size={15} className="text-primary-hover shrink-0" />
      ) : (
        <FiMoon size={15} className="text-primary shrink-0" />
      )}
      {!compact && <span className="hidden sm:inline">{isDark ? "Light" : "Dark"}</span>}
    </button>
  );
}

