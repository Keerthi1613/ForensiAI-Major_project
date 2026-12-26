import React from "react";

/**
 * Reusable ForensiAI Brand Logo component.
 * Incorporates a security shield, AI circuit/neural nodes, and a subtle forensic magnifying lens.
 * Automatically adapts to dark/light themes via CSS variables (or explicit `variant` override).
 */
export function ForensiAIMark({ size = 32, className = "" }) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 64 64"
      width={size}
      height={size}
      fill="none"
      className={`shrink-0 ${className}`}
      role="img"
      aria-label="ForensiAI Emblem"
    >
      {/* Shield base */}
      <path
        d="M32 4L10 12.5V29.5C10 43.8 19.6 55.6 32 60C44.4 55.6 54 43.8 54 29.5V12.5L32 4Z"
        style={{
          fill: "rgb(var(--color-surface))",
          stroke: "rgb(var(--color-primary))",
        }}
        strokeWidth="3"
        strokeLinejoin="round"
      />
      {/* Subtle inner bevel */}
      <path
        d="M32 9.5L15 16.2V29.2C15 40.5 22.3 50.1 32 54.1C41.7 50.1 49 40.5 49 29.2V16.2L32 9.5Z"
        style={{ stroke: "rgb(var(--color-primary-hover))" }}
        strokeOpacity="0.32"
        strokeWidth="1.2"
        strokeLinejoin="round"
      />
      {/* AI circuit / neural node traces */}
      <path
        d="M21 23H26M38 23H43M21 36L25 32M32 18V22"
        style={{ stroke: "rgb(var(--color-primary))" }}
        strokeWidth="1.8"
        strokeLinecap="round"
      />
      <circle cx="20" cy="23" r="2" style={{ fill: "rgb(var(--color-primary-hover))" }} />
      <circle cx="44" cy="23" r="2" style={{ fill: "rgb(var(--color-primary-hover))" }} />
      <circle cx="32" cy="17" r="2" style={{ fill: "rgb(var(--color-primary-hover))" }} />
      <circle cx="20" cy="37" r="1.8" style={{ fill: "rgb(var(--color-primary))" }} />
      {/* Forensic lens motif */}
      <circle
        cx="32"
        cy="29.5"
        r="7.5"
        style={{
          fill: "rgb(var(--color-background))",
          stroke: "rgb(var(--color-text-primary))",
        }}
        strokeWidth="2.4"
      />
      <circle cx="32" cy="29.5" r="3" style={{ fill: "rgb(var(--color-primary))" }} />
      <path
        d="M37.6 35.1L44 41.5"
        style={{ stroke: "rgb(var(--color-primary-hover))" }}
        strokeWidth="3"
        strokeLinecap="round"
      />
    </svg>
  );
}

export default function ForensiAILogo({
  variant = "horizontal", // "horizontal" | "compact" | "stacked"
  size = "md", // "sm" | "md" | "lg"
  showTagline = false,
  className = "",
}) {
  const iconSize = size === "lg" ? 44 : size === "sm" ? 26 : 32;
  const wordSize =
    size === "lg"
      ? "text-2xl tracking-[0.14em]"
      : size === "sm"
      ? "text-sm tracking-[0.1em]"
      : "text-base tracking-[0.12em]";

  if (variant === "compact") {
    return <ForensiAIMark size={iconSize} className={className} />;
  }

  if (variant === "stacked") {
    return (
      <div className={`flex flex-col items-center gap-3 select-none ${className}`}>
        <ForensiAIMark size={iconSize + 10} />
        <div className="text-center">
          <div className={`font-mono font-bold text-text-primary leading-none ${wordSize}`}>
            FORENSI<span className="text-primary">AI</span>
          </div>
          {showTagline && (
            <p className="mt-2 text-[0.7rem] font-mono uppercase tracking-[0.18em] text-text-secondary">
              Intelligent Threat Detection &amp; Digital Investigation
            </p>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className={`flex items-center gap-2.5 select-none ${className}`}>
      <ForensiAIMark size={iconSize} />
      <div className="flex flex-col leading-none">
        <span className={`font-mono font-bold text-text-primary whitespace-nowrap ${wordSize}`}>
          FORENSI<span className="text-primary">AI</span>
        </span>
        {showTagline && (
          <span className="mt-1 text-[0.6rem] font-mono uppercase tracking-[0.16em] text-text-secondary whitespace-nowrap">
            Threat Detection &amp; Forensics
          </span>
        )}
      </div>
    </div>
  );
}

