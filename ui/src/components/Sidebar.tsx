import {
  FolderLock,
  FolderSync,
  LayoutDashboard,
  Lock,
  Monitor,
  Moon,
  RefreshCw,
  Settings,
  ShieldCheck,
  Sun,
} from "lucide-react";
import { formatProviderName } from "../lib/helpers";
import type { ProviderPreset, ThemeMode } from "../lib/ipc";

export type NavTab = "dashboard" | "vault" | "rules" | "settings";

interface SidebarProps {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  bucketName: string;
  preset?: ProviderPreset | null;
  syncing: boolean;
  onSyncNow: () => void;
  onLock: () => void;
  themeMode: ThemeMode;
  onCycleTheme: () => void;
}

const NAV_ITEMS: { id: NavTab; label: string; icon: typeof LayoutDashboard }[] =
  [
    { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
    { id: "vault", label: "Vault", icon: FolderLock },
    { id: "rules", label: "Sync Rules", icon: FolderSync },
    { id: "settings", label: "Settings", icon: Settings },
  ];

export function Sidebar({
  activeTab,
  onSelectTab,
  bucketName,
  preset,
  syncing,
  onSyncNow,
  onLock,
  themeMode,
  onCycleTheme,
}: SidebarProps) {
  const ThemeIcon =
    themeMode === "dark" ? Moon : themeMode === "light" ? Sun : Monitor;
  const themeLabel =
    themeMode === "dark" ? "Dark" : themeMode === "light" ? "Light" : "System";
  const bucketLabel = preset
    ? `${formatProviderName(preset)} • ${bucketName}`
    : bucketName;

  return (
    <aside className="sidebar">
      <div className="sidebar-brand">
        <div className="brand-mark brand-mark--sm">
          <ShieldCheck size={18} />
        </div>
        <div>
          <strong>CipherSilo</strong>
          <span>Zero-Knowledge Vault</span>
        </div>
      </div>

      <div className="bucket-pill" title={bucketLabel}>
        <FolderLock size={14} style={{ flexShrink: 0, color: "var(--primary)" }} />
        <span className="mono">{bucketLabel}</span>
      </div>

      <nav className="nav-list" aria-label="Main navigation">
        {NAV_ITEMS.map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            type="button"
            className={`nav-item ${activeTab === id ? "active" : ""}`}
            onClick={() => onSelectTab(id)}
          >
            <Icon size={17} />
            <span>{label}</span>
          </button>
        ))}
      </nav>

      <div className="sidebar-footer">
        <button
          type="button"
          className="btn btn-secondary btn-sm"
          style={{ width: "100%", justifyContent: "flex-start" }}
          onClick={onSyncNow}
          disabled={syncing}
        >
          <RefreshCw size={14} className={syncing ? "spin" : ""} />
          <span>{syncing ? "Syncing..." : "Sync Now"}</span>
        </button>

        <div style={{ display: "flex", gap: "0.4rem" }}>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            style={{ flex: 1, justifyContent: "flex-start" }}
            onClick={onLock}
          >
            <Lock size={14} />
            <span>Lock</span>
          </button>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={onCycleTheme}
            title={`Theme: ${themeLabel}`}
            aria-label={`Cycle theme (current: ${themeLabel})`}
          >
            <ThemeIcon size={14} />
          </button>
        </div>
      </div>
    </aside>
  );
}
