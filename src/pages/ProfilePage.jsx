import React from "react";
import { useAuth } from "../context/AuthContext.jsx";
import { useTheme } from "../context/ThemeContext.jsx";
import ThemeToggle from "../components/ThemeToggle.jsx";
import { FiUser, FiShield, FiMail, FiMapPin, FiClock, FiEdit3, FiKey, FiCpu, FiSun, FiMoon } from "react-icons/fi";

const ProfileStat = ({ label, value, icon: Icon }) => (
  <div className="flex items-center gap-4 p-4 bg-elevated border border-divider rounded-sm">
    <div className="h-10 w-10 rounded-sm bg-primary/10 flex items-center justify-center text-primary">
      <Icon size={20} />
    </div>
    <div>
      <div className="label-mono mb-1">{label}</div>
      <div className="text-sm font-bold text-text-primary font-mono">{value}</div>
    </div>
  </div>
);

export default function ProfilePage() {
  const { user } = useAuth();
  const { theme } = useTheme();

  return (
    <div className="max-w-5xl mx-auto space-y-8 animate-fade-in pb-12">
      <div className="flex justify-between items-center border-b border-divider pb-4">
        <div>
          <h1 className="text-2xl font-bold text-text-primary tracking-tight">Analyst Profile</h1>
          <p className="text-xs text-text-secondary mt-1">Manage analyst credentials and access credentials.</p>
        </div>
        <button className="btn-outline flex items-center gap-2 text-xs">
          <FiEdit3 size={14} /> Edit Identity
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Profile Identity Card */}
        <div className="lg:col-span-1 space-y-6">
          <div className="soc-card p-8 flex flex-col items-center text-center bg-surface">
            <div className="relative">
              <div className="h-28 w-28 rounded-2xl bg-primary/10 border-2 border-primary/20 flex items-center justify-center text-primary text-4xl font-bold shadow-xs">
                {user?.username?.[0]?.toUpperCase()}
              </div>
              <div className="absolute -bottom-1.5 -right-1.5 h-6 w-6 bg-success rounded-full border-2 border-surface flex items-center justify-center" title="Active">
                <div className="h-2 w-2 bg-surface rounded-full" />
              </div>
            </div>

            <div className="mt-6">
              <h2 className="text-xl font-bold text-text-primary tracking-tight">{user?.username}</h2>
              <p className="text-primary font-mono text-xs font-semibold uppercase tracking-wider mt-1">{user?.role} // LEVEL_4</p>
            </div>

            <div className="w-full mt-8 pt-6 border-t border-divider space-y-3 text-left">
              <div className="flex items-center gap-3 text-text-secondary text-xs">
                <FiMail className="shrink-0 text-text-muted" />
                <span>{user?.username}@forensiai.internal</span>
              </div>
              <div className="flex items-center gap-3 text-text-secondary text-xs">
                <FiMapPin className="shrink-0 text-text-muted" />
                <span>Terminal: ST-042 (Primary Node)</span>
              </div>
              <div className="flex items-center gap-3 text-text-secondary text-xs">
                <FiClock className="shrink-0 text-text-muted" />
                <span>Session Active: Live Authenticated</span>
              </div>
            </div>
          </div>

          <div className="soc-card p-5 border-l-4 border-l-primary bg-surface">
            <div className="flex items-center gap-2 text-primary mb-2">
              <FiShield size={16} />
              <h3 className="text-xs font-bold uppercase tracking-wider">Tactical Clearance</h3>
            </div>
            <p className="text-xs text-text-secondary leading-relaxed">
              Operating under <strong>Tier-2 SOC Authorization</strong>. Forensic data ingestion, model telemetry inference, and incident review are enabled.
            </p>
          </div>
        </div>

        {/* Detailed Info & Settings */}
        <div className="lg:col-span-2 space-y-6">
          <div className="soc-card p-6 bg-surface">
            <h3 className="text-sm font-bold text-text-primary uppercase tracking-wider mb-6 flex items-center gap-2">
              <FiUser className="text-primary" /> Analyst Metadata
            </h3>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <ProfileStat label="Deployment ID" value="AX-992-SEC" icon={FiCpu} />
              <ProfileStat label="Authorization" value="SOC_ANALYST_v2" icon={FiShield} />
              <ProfileStat label="Access Level" value="Level 4 (Tactical)" icon={FiShield} />
              <ProfileStat label="Session Sync" value={new Date().toLocaleDateString()} icon={FiClock} />
            </div>
          </div>

          <div className="soc-card p-6 bg-surface">
            <h3 className="text-sm font-bold text-text-primary uppercase tracking-wider mb-6 flex items-center gap-2">
              <FiKey className="text-primary" /> Security & Access Controls
            </h3>
            <div className="space-y-4">
              <div className="flex items-center justify-between p-4 bg-elevated/70 border border-divider rounded-sm">
                <div>
                  <div className="text-sm font-semibold text-text-primary">Multifactor Authentication</div>
                  <div className="text-xs text-text-secondary mt-0.5">Identity verification is active via node session token.</div>
                </div>
                <span className="badge badge-success">Enabled</span>
              </div>

              <div className="flex items-center justify-between p-4 bg-elevated/70 border border-divider rounded-sm">
                <div>
                  <div className="text-sm font-semibold text-text-primary">Session Cryptography</div>
                  <div className="text-xs text-text-secondary mt-0.5">JWT token authentication with SHA-256 session rotation.</div>
                </div>
                <span className="badge badge-neutral">Active</span>
              </div>

              <button className="btn-outline w-full flex items-center justify-center gap-2 text-xs py-2.5">
                <FiKey size={14} /> Update Access Passphrase
              </button>
            </div>
          </div>

          <div className="soc-card p-6 bg-surface">
            <h3 className="text-sm font-bold text-text-primary uppercase tracking-wider mb-4 flex items-center gap-2">
              {theme === "dark" ? <FiMoon className="text-primary" /> : <FiSun className="text-primary" />} Interface Appearance
            </h3>
            <div className="flex items-center justify-between gap-4 p-4 bg-elevated/70 border border-divider rounded-sm">
              <div>
                <div className="text-sm font-semibold text-text-primary">
                  Active Theme: <span className="capitalize text-primary">{theme} Mode</span>
                </div>
                <div className="text-xs text-text-secondary mt-0.5">
                  Preference is saved automatically and restored on your next visit.
                </div>
              </div>
              <ThemeToggle />
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
