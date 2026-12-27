import { useEffect, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import {
  AlertTriangle,
  Check,
  Copy,
  Download,
  ExternalLink,
  FolderOpen,
  ImagePlus,
  KeyRound,
  Laptop,
  Loader2,
  RefreshCw,
  ShieldCheck,
  Smartphone,
  Trash2,
  Unplug,
  X,
} from "lucide-react";
import {
  errorMessage,
  formatBytes,
  formatCompactRelativeActivity,
  formatNextScheduledSync,
  formatProviderName,
  formatShortDeviceId,
  sortConnectedDevices,
} from "../lib/helpers";
import {
  ipc,
  type AppInfo,
  type BootstrapState,
  type DeviceProfileDto,
  type PassphraseStrengthDto,
  type ThemeMode,
  type ThumbCacheStatsDto,
  type ThumbnailBackfillProgressDto,
} from "../lib/ipc";
import { PasswordInput } from "./PasswordInput";

const SYNC_INTERVAL_OPTIONS: {
  hours: number;
  label: string;
  note: string;
}[] = [
  { hours: 1, label: "Every 1 hour", note: "Frequent background sync" },
  { hours: 6, label: "Every 6 hours", note: "Recommended" },
  { hours: 24, label: "Every 24 hours", note: "Low S3 request usage" },
  { hours: 0, label: "Manual only", note: "Sync only when triggered" },
];

const EXTERNAL_LINKS: {
  label: string;
  subtitle: string;
  url: string;
}[] = [
  {
    label: "GitHub Repository",
    subtitle: "Source code and release builds",
    url: "https://github.com/caleb-ms/ciphersilo-desktop",
  },
  {
    label: "Star on GitHub",
    subtitle: "Support open-source development",
    url: "https://github.com/caleb-ms/ciphersilo-desktop",
  },
  {
    label: "Website & Setup Guides",
    subtitle: "ciphersilo.calebms.com",
    url: "https://ciphersilo.calebms.com",
  },
  {
    label: "Privacy Policy",
    subtitle: "Zero telemetry & local-first guarantees",
    url: "https://ciphersilo.calebms.com/privacy",
  },
  {
    label: "Report an Issue",
    subtitle: "Bug reports and feature requests",
    url: "https://github.com/caleb-ms/ciphersilo-desktop/issues",
  },
];

const OPEN_SOURCE_CREDITS: { name: string; role: string }[] = [
  { name: "chacha20poly1305", role: "XChaCha20-Poly1305 AEAD" },
  { name: "argon2", role: "Argon2id key derivation" },
  { name: "blake3", role: "Content hashing & chunk IDs" },
  { name: "bip39", role: "24-word recovery mnemonics" },
  { name: "hkdf", role: "Domain-separated subkeys" },
  { name: "rusqlite", role: "Local SQLite metadata cache" },
  { name: "reqwest & rustls", role: "Pure-Rust HTTPS / S3 client" },
  { name: "image & webp", role: "Client-side WebP thumbnails" },
  { name: "keyring", role: "OS credential storage" },
  { name: "tauri", role: "Native desktop shell" },
  { name: "react", role: "Desktop user interface" },
  { name: "lucide-react", role: "UI icon set" },
];

interface SettingsViewProps {
  bootstrap: BootstrapState;
  appInfo: AppInfo | null;
  onUpdateBootstrap: (next: Partial<BootstrapState>) => void;
  onDisconnected: () => void;
  onToast: (message: string, kind?: "info" | "success" | "error") => void;
}

export function SettingsView({
  bootstrap,
  appInfo,
  onUpdateBootstrap,
  onDisconnected,
  onToast,
}: SettingsViewProps) {
  const [devices, setDevices] = useState<DeviceProfileDto[]>([]);
  const [devicesModalOpen, setDevicesModalOpen] = useState(false);
  const [loadingDevices, setLoadingDevices] = useState(false);
  const [removeDeviceTarget, setRemoveDeviceTarget] =
    useState<DeviceProfileDto | null>(null);

  const [passModalOpen, setPassModalOpen] = useState(false);
  const [currentPass, setCurrentPass] = useState("");
  const [newPass, setNewPass] = useState("");
  const [confirmPass, setConfirmPass] = useState("");
  const [strength, setStrength] = useState<PassphraseStrengthDto | null>(null);
  const [busy, setBusy] = useState(false);
  const [disconnectConfirmOpen, setDisconnectConfirmOpen] = useState(false);
  const [creditsModalOpen, setCreditsModalOpen] = useState(false);

  const [thumbBackfillRunning, setThumbBackfillRunning] = useState(false);
  const [thumbBackfillCancelling, setThumbBackfillCancelling] = useState(false);
  const [thumbProgress, setThumbProgress] =
    useState<ThumbnailBackfillProgressDto | null>(null);
  const [thumbCacheStats, setThumbCacheStats] =
    useState<ThumbCacheStatsDto | null>(null);
  const [clearingThumbCache, setClearingThumbCache] = useState(false);
  const [reportCopied, setReportCopied] = useState(false);
  const [reportBusy, setReportBusy] = useState(false);
  const thumbUnlistenRef = useRef<(() => void) | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (thumbUnlistenRef.current) {
        thumbUnlistenRef.current();
        thumbUnlistenRef.current = null;
      }
    };
  }, []);

  const closePassModal = () => {
    setPassModalOpen(false);
    setCurrentPass("");
    setNewPass("");
    setConfirmPass("");
    setStrength(null);
  };

  const loadDevices = async (refresh = false) => {
    setLoadingDevices(true);
    try {
      const list = await ipc.listConnectedDevices(refresh);
      setDevices(sortConnectedDevices(list, bootstrap.deviceId ?? ""));
    } catch (err) {
      onToast(errorMessage(err), "error");
    } finally {
      setLoadingDevices(false);
    }
  };

  const loadThumbCacheStats = async () => {
    try {
      const stats = await ipc.getThumbnailCacheStats();
      if (mountedRef.current) {
        setThumbCacheStats(stats);
      }
    } catch {
      // Ignore transient stats errors on initial mount.
    }
  };

  useEffect(() => {
    void loadDevices(false);
    void loadThumbCacheStats();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [bootstrap.deviceId]);

  useEffect(() => {
    if (!newPass) {
      setStrength(null);
      return;
    }
    let cancelled = false;
    void ipc
      .evaluatePassphrase(newPass)
      .then((res) => {
        if (!cancelled) setStrength(res);
      })
      .catch(() => {
        if (!cancelled) setStrength(null);
      });
    return () => {
      cancelled = true;
    };
  }, [newPass]);

  const handlePickDownloadDir = async () => {
    const dir = await ipc.pickDirectory("Choose default download folder");
    if (!dir) return;
    try {
      const updated = await ipc.updateSettings({ downloadDir: dir });
      onUpdateBootstrap({ downloadDir: updated.downloadDir });
      onToast("Updated download folder", "success");
    } catch (err) {
      onToast(errorMessage(err), "error");
    }
  };

  const handleThemeChange = async (mode: ThemeMode) => {
    onUpdateBootstrap({ themeMode: mode });
    try {
      await ipc.updateSettings({ themeMode: mode });
    } catch (err) {
      onToast(errorMessage(err), "error");
    }
  };

  const handleToggleMinimizeToTray = async () => {
    const next = !bootstrap.minimizeToTray;
    onUpdateBootstrap({ minimizeToTray: next });
    try {
      const updated = await ipc.updateSettings({ minimizeToTray: next });
      onUpdateBootstrap({ minimizeToTray: updated.minimizeToTray });
    } catch (err) {
      onUpdateBootstrap({ minimizeToTray: bootstrap.minimizeToTray });
      onToast(errorMessage(err), "error");
    }
  };

  const handleToggleNotifications = async () => {
    const next = !bootstrap.notificationsEnabled;
    onUpdateBootstrap({ notificationsEnabled: next });
    try {
      const updated = await ipc.updateSettings({ notificationsEnabled: next });
      onUpdateBootstrap({ notificationsEnabled: updated.notificationsEnabled });
    } catch (err) {
      onUpdateBootstrap({
        notificationsEnabled: bootstrap.notificationsEnabled,
      });
      onToast(errorMessage(err), "error");
    }
  };

  const handleSyncIntervalChange = async (hours: number) => {
    const previous = bootstrap.syncIntervalHours;
    if (previous === hours) return;
    onUpdateBootstrap({ syncIntervalHours: hours });
    try {
      const updated = await ipc.updateSettings({ syncIntervalHours: hours });
      onUpdateBootstrap({
        syncIntervalHours: updated.syncIntervalHours,
        lastSyncEpochMs: updated.lastSyncEpochMs,
      });
    } catch (err) {
      onUpdateBootstrap({ syncIntervalHours: previous });
      onToast(errorMessage(err), "error");
    }
  };

  const handleRotatePassphrase = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!currentPass) {
      onToast("Enter your current vault passphrase.", "error");
      return;
    }
    if (newPass.length < 8) {
      onToast("Passphrase must be at least 8 characters.", "error");
      return;
    }
    if (newPass !== confirmPass) {
      onToast("Passphrases do not match.", "error");
      return;
    }
    setBusy(true);
    try {
      await ipc.rotatePassphrase(currentPass, newPass);
      closePassModal();
      onToast("Vault passphrase updated successfully", "success");
    } catch (err) {
      onToast(errorMessage(err), "error");
    } finally {
      setBusy(false);
    }
  };

  const handleGenerateMissingThumbnails = async () => {
    setThumbBackfillRunning(true);
    setThumbBackfillCancelling(false);
    setThumbProgress({
      total: 0,
      processed: 0,
      generated: 0,
      skipped: 0,
      failed: 0,
      cancelled: false,
    });

    try {
      const unlisten = await listen<ThumbnailBackfillProgressDto>(
        "ciphersilo://thumb-backfill-progress",
        (event) => {
          if (mountedRef.current) {
            setThumbProgress(event.payload);
          }
        },
      );
      if (!mountedRef.current) {
        unlisten();
      } else {
        thumbUnlistenRef.current = unlisten;
      }
    } catch {
      // Ignore event listener errors outside Tauri runtime.
    }

    try {
      const result = await ipc.generateMissingThumbnails();
      if (!mountedRef.current) return;
      setThumbProgress(result);
      if (result.cancelled) {
        onToast(
          `Thumbnail generation cancelled (${result.generated} generated, ${result.processed}/${result.total} processed)`,
          "info",
        );
      } else if (result.total === 0) {
        onToast("All supported media files already have thumbnails", "success");
      } else if (result.failed > 0) {
        onToast(
          `Generated ${result.generated} thumbnail${result.generated === 1 ? "" : "s"} (${result.failed} failed)`,
          "info",
        );
      } else {
        onToast(
          `Generated ${result.generated} thumbnail${result.generated === 1 ? "" : "s"}`,
          "success",
        );
      }
    } catch (err) {
      if (mountedRef.current) {
        onToast(errorMessage(err), "error");
      }
    } finally {
      if (thumbUnlistenRef.current) {
        thumbUnlistenRef.current();
        thumbUnlistenRef.current = null;
      }
      if (mountedRef.current) {
        setThumbBackfillRunning(false);
        setThumbBackfillCancelling(false);
        void loadThumbCacheStats();
      }
    }
  };

  const handleClearThumbnailCache = async () => {
    setClearingThumbCache(true);
    try {
      const res = await ipc.clearThumbnailCache();
      await loadThumbCacheStats();
      onToast(
        `Cleared ${res.removedFiles} cached thumbnail${res.removedFiles === 1 ? "" : "s"} (${formatBytes(res.freedBytes)} freed)`,
        "success",
      );
    } catch (err) {
      onToast(errorMessage(err), "error");
    } finally {
      setClearingThumbCache(false);
    }
  };

  const handleCancelThumbnailBackfill = async () => {
    setThumbBackfillCancelling(true);
    try {
      await ipc.cancelThumbnailBackfill();
    } catch (err) {
      setThumbBackfillCancelling(false);
      onToast(errorMessage(err), "error");
    }
  };

  const handleCopyUsageReport = async () => {
    setReportBusy(true);
    try {
      const report = await ipc.getRedactedUsageReport();
      await navigator.clipboard.writeText(report);
      setReportCopied(true);
      window.setTimeout(() => setReportCopied(false), 2000);
      onToast("Copied redacted usage report to clipboard", "success");
    } catch (err) {
      onToast(errorMessage(err), "error");
    } finally {
      setReportBusy(false);
    }
  };

  const handleSaveUsageReport = async () => {
    const path = await ipc.pickSaveReportPath();
    if (!path) return;
    setReportBusy(true);
    try {
      await ipc.saveRedactedUsageReport(path);
      onToast("Saved redacted usage report", "success");
    } catch (err) {
      onToast(errorMessage(err), "error");
    } finally {
      setReportBusy(false);
    }
  };

  const handleOpenExternal = async (url: string) => {
    try {
      await ipc.openExternalUrl(url);
    } catch (err) {
      onToast(errorMessage(err), "error");
    }
  };

  const handleRebuildIndex = async () => {
    setBusy(true);
    try {
      const res = await ipc.rebuildLocalIndex();
      onToast(
        `Rebuilt index (${res.appliedOpCount} ops replayed)`,
        "success",
      );
    } catch (err) {
      onToast(errorMessage(err), "error");
    } finally {
      setBusy(false);
    }
  };

  const handleRemoveDevice = async () => {
    if (!removeDeviceTarget) return;
    setBusy(true);
    try {
      await ipc.removeConnectedDevice(removeDeviceTarget.deviceId);
      setRemoveDeviceTarget(null);
      await loadDevices();
      onToast("Removed remote device profile", "info");
    } catch (err) {
      onToast(errorMessage(err), "error");
    } finally {
      setBusy(false);
    }
  };

  const handleDisconnect = async () => {
    setBusy(true);
    try {
      await ipc.disconnectBucket();
      setDisconnectConfirmOpen(false);
      onDisconnected();
    } catch (err) {
      onToast(errorMessage(err), "error");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="section-stack">
      <div className="page-header" style={{ marginBottom: 0 }}>
        <div>
          <h1>Settings</h1>
          <p>Manage devices, downloads, appearance, and vault security.</p>
        </div>
      </div>

      {/* Connected Devices summary card */}
      <section className="card">
        <div className="card-header">
          <div>
            <h2>Connected Devices</h2>
            <p className="muted" style={{ margin: "0.2rem 0 0", fontSize: "0.82rem" }}>
              {devices.length} device{devices.length === 1 ? "" : "s"} registered
              with this vault across Linux, Android, Windows, and macOS.
            </p>
          </div>
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => {
              setDevicesModalOpen(true);
              void loadDevices(false);
            }}
          >
            <Laptop size={15} />
            View Connected Devices
          </button>
        </div>
      </section>

      {/* Storage Provider summary */}
      <section className="card">
        <h2>Storage Provider</h2>
        <dl className="form-grid" style={{ margin: "0.75rem 0 0" }}>
          <div>
            <dt className="muted" style={{ fontSize: "0.75rem" }}>Provider</dt>
            <dd style={{ margin: "0.15rem 0 0", fontWeight: 600 }}>
              {formatProviderName(bootstrap.preset)}
            </dd>
          </div>
          <div>
            <dt className="muted" style={{ fontSize: "0.75rem" }}>Bucket</dt>
            <dd className="mono" style={{ margin: "0.15rem 0 0" }}>
              {bootstrap.bucketName ?? "—"}
            </dd>
          </div>
          <div>
            <dt className="muted" style={{ fontSize: "0.75rem" }}>Region</dt>
            <dd className="mono" style={{ margin: "0.15rem 0 0" }}>
              {bootstrap.region || "—"}
            </dd>
          </div>
          <div>
            <dt className="muted" style={{ fontSize: "0.75rem" }}>Addressing Style</dt>
            <dd style={{ margin: "0.15rem 0 0" }}>
              {bootstrap.addressingStyle === "PathStyle"
                ? "Path-style"
                : bootstrap.addressingStyle === "VirtualHosted"
                  ? "Virtual-hosted"
                  : "—"}
            </dd>
          </div>
        </dl>
      </section>

      {/* Preferences */}
      <section className="card">
        <h2>Preferences</h2>

        <div className="setting-row">
          <div>
            <strong>Download Folder</strong>
            <div className="muted mono" style={{ fontSize: "0.78rem", marginTop: "0.15rem" }}>
              {bootstrap.downloadDir}
            </div>
          </div>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => void handlePickDownloadDir()}
          >
            <FolderOpen size={14} />
            Change Folder
          </button>
        </div>

        <div className="setting-row">
          <div>
            <strong>Appearance</strong>
            <div className="muted" style={{ fontSize: "0.8rem" }}>
              Choose your preferred app theme.
            </div>
          </div>
          <div className="pill-row">
            {(["system", "dark", "light"] as ThemeMode[]).map((mode) => (
              <button
                key={mode}
                type="button"
                className={`pill ${bootstrap.themeMode === mode ? "active" : ""}`}
                onClick={() => void handleThemeChange(mode)}
              >
                {mode[0].toUpperCase() + mode.slice(1)}
              </button>
            ))}
          </div>
        </div>
      </section>

      {/* Sync Schedule */}
      <section className="card">
        <h2>Sync Schedule</h2>
        <div
          className="schedule-grid"
          role="radiogroup"
          aria-label="Background sync interval"
        >
          {SYNC_INTERVAL_OPTIONS.map((opt) => {
            const active = bootstrap.syncIntervalHours === opt.hours;
            return (
              <button
                key={opt.hours}
                type="button"
                role="radio"
                aria-checked={active}
                className={`schedule-option ${active ? "active" : ""}`}
                onClick={() => void handleSyncIntervalChange(opt.hours)}
              >
                <strong>{opt.label}</strong>
                <span>{opt.note}</span>
              </button>
            );
          })}
        </div>
        <div
          className="muted tabular"
          style={{
            display: "flex",
            gap: "1.25rem",
            flexWrap: "wrap",
            fontSize: "0.8rem",
            marginTop: "0.8rem",
          }}
        >
          <span>
            Last sync:{" "}
            <strong style={{ color: "var(--on-surface)" }}>
              {formatCompactRelativeActivity(bootstrap.lastSyncEpochMs ?? 0)}
            </strong>
          </span>
          <span>
            Next scheduled:{" "}
            <strong style={{ color: "var(--on-surface)" }}>
              {formatNextScheduledSync(
                bootstrap.lastSyncEpochMs,
                bootstrap.syncIntervalHours,
              )}
            </strong>
          </span>
        </div>
      </section>

      {/* Desktop & Tray */}
      <section className="card">
        <h2>Desktop &amp; Tray</h2>

        <div className="setting-row">
          <div>
            <strong>Minimize to system tray on close</strong>
            <div className="muted" style={{ fontSize: "0.8rem" }}>
              Keep CipherSilo running in the background for automatic sync when you
              close the window.
            </div>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={bootstrap.minimizeToTray}
            aria-label="Minimize to system tray on close"
            className={`toggle-switch ${bootstrap.minimizeToTray ? "on" : ""}`}
            onClick={() => void handleToggleMinimizeToTray()}
          >
            <span className="toggle-thumb" />
          </button>
        </div>

        <div className="setting-row">
          <div>
            <strong>Desktop notifications</strong>
            <div className="muted" style={{ fontSize: "0.8rem" }}>
              Show summary alerts for background sync, errors, and locking.
              Notifications never display filenames, folders, or credentials.
            </div>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={bootstrap.notificationsEnabled}
            aria-label="Desktop notifications"
            className={`toggle-switch ${bootstrap.notificationsEnabled ? "on" : ""}`}
            onClick={() => void handleToggleNotifications()}
          >
            <span className="toggle-thumb" />
          </button>
        </div>
      </section>

      {/* Security & Maintenance */}
      <section className="card">
        <h2>Security &amp; Maintenance</h2>

        <div className="setting-row">
          <div>
            <strong>Change Vault Passphrase</strong>
            <div className="muted" style={{ fontSize: "0.8rem" }}>
              Re-wraps the same Master Key in <span className="mono">vault.json</span>{" "}
              without re-uploading files or clearing devices.
            </div>
          </div>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => setPassModalOpen(true)}
          >
            <KeyRound size={14} />
            Change Passphrase
          </button>
        </div>

        <div className="setting-row">
          <div>
            <strong>Generate Missing Thumbnails</strong>
            <div className="muted" style={{ fontSize: "0.8rem" }}>
              Creates encrypted WebP previews for existing vault images that do not
              yet have thumbnails.
            </div>
            {thumbBackfillRunning && thumbProgress && (
              <div style={{ marginTop: "0.55rem", maxWidth: "360px" }}>
                <div className="progress-track">
                  <div
                    className="progress-fill"
                    style={{
                      width: `${
                        thumbProgress.total > 0
                          ? Math.min(
                              100,
                              Math.round(
                                (thumbProgress.processed / thumbProgress.total) *
                                  100,
                              ),
                            )
                          : 0
                      }%`,
                    }}
                  />
                </div>
                <div
                  className="muted tabular"
                  style={{ fontSize: "0.75rem", marginTop: "0.3rem" }}
                >
                  {thumbProgress.processed} / {thumbProgress.total} ·{" "}
                  {thumbProgress.generated} generated · {thumbProgress.failed}{" "}
                  failed
                </div>
              </div>
            )}
          </div>
          <div style={{ display: "flex", gap: "0.45rem", flexWrap: "wrap" }}>
            {thumbBackfillRunning ? (
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => void handleCancelThumbnailBackfill()}
                disabled={thumbBackfillCancelling}
              >
                {thumbBackfillCancelling && (
                  <Loader2 size={14} className="spin" />
                )}
                Cancel
              </button>
            ) : (
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => void handleGenerateMissingThumbnails()}
              >
                <ImagePlus size={14} />
                Generate Missing Thumbnails
              </button>
            )}
          </div>
        </div>

        <div className="setting-row">
          <div>
            <strong>Clear thumbnail cache</strong>
            <div className="muted tabular" style={{ fontSize: "0.8rem" }}>
              {thumbCacheStats
                ? `${thumbCacheStats.fileCount} file(s) · ${formatBytes(thumbCacheStats.totalBytes)}`
                : "Encrypted local cache for fast Vault scrolling."}
            </div>
          </div>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => void handleClearThumbnailCache()}
            disabled={clearingThumbCache}
          >
            {clearingThumbCache ? (
              <Loader2 size={14} className="spin" />
            ) : (
              <Trash2 size={14} />
            )}
            Clear thumbnail cache
          </button>
        </div>

        <div className="setting-row">
          <div>
            <strong>Export Redacted Usage Report</strong>
            <div className="muted" style={{ fontSize: "0.8rem" }}>
              Contains version, OS, counts, and byte totals — zero keys, filenames,
              or bucket URLs.
            </div>
          </div>
          <div style={{ display: "flex", gap: "0.45rem", flexWrap: "wrap" }}>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => void handleCopyUsageReport()}
              disabled={reportBusy}
            >
              {reportCopied ? <Check size={14} /> : <Copy size={14} />}
              {reportCopied ? "Copied" : "Copy Report"}
            </button>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => void handleSaveUsageReport()}
              disabled={reportBusy}
            >
              <Download size={14} />
              Save .txt
            </button>
          </div>
        </div>

        <div className="setting-row">
          <div>
            <strong>Rebuild Local Index</strong>
            <div className="muted" style={{ fontSize: "0.8rem" }}>
              Clears local metadata cache and replays snapshots and journals from S3.
            </div>
          </div>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => void handleRebuildIndex()}
            disabled={busy}
          >
            <RefreshCw size={14} className={busy ? "spin" : ""} />
            Rebuild Index
          </button>
        </div>

        <div className="setting-row">
          <div>
            <strong>Disconnect Bucket</strong>
            <div className="muted" style={{ fontSize: "0.8rem" }}>
              Removes stored credentials from your OS keyring and returns to onboarding.
              Cloud vault data is never deleted.
            </div>
          </div>
          <button
            type="button"
            className="btn btn-danger btn-sm"
            onClick={() => setDisconnectConfirmOpen(true)}
          >
            <Unplug size={14} />
            Disconnect Bucket
          </button>
        </div>
      </section>

      {/* About */}
      <section className="card">
        <div style={{ display: "flex", alignItems: "center", gap: "0.75rem", marginBottom: "0.9rem" }}>
          <div className="brand-mark brand-mark--sm">
            <ShieldCheck size={18} />
          </div>
          <div>
            <h2 style={{ margin: 0 }}>About CipherSilo Desktop</h2>
            <p className="muted" style={{ margin: 0, fontSize: "0.8rem" }}>
              True zero-knowledge encrypted cloud storage · MIT License
            </p>
          </div>
        </div>
        <dl className="form-grid" style={{ margin: 0 }}>
          <div>
            <dt className="muted" style={{ fontSize: "0.75rem" }}>Version</dt>
            <dd className="mono" style={{ margin: "0.15rem 0 0" }}>
              {appInfo?.version ?? "0.1.0"} ({appInfo?.platform ?? "Desktop"})
            </dd>
          </div>
          <div>
            <dt className="muted" style={{ fontSize: "0.75rem" }}>Vault Format</dt>
            <dd className="mono" style={{ margin: "0.15rem 0 0" }}>
              v{appInfo?.formatVersion ?? 1}
            </dd>
          </div>
          <div>
            <dt className="muted" style={{ fontSize: "0.75rem" }}>Developer</dt>
            <dd style={{ margin: "0.15rem 0 0" }}>
              Caleb MS Group (<span className="mono">@caleb-ms</span>)
            </dd>
          </div>
          <div>
            <dt className="muted" style={{ fontSize: "0.75rem" }}>License &amp; Credits</dt>
            <dd style={{ margin: "0.15rem 0 0", display: "flex", alignItems: "center", gap: "0.5rem", flexWrap: "wrap" }}>
              <span>MIT License</span>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => setCreditsModalOpen(true)}
              >
                View Open-Source Credits
              </button>
            </dd>
          </div>
          <div className="field-full">
            <dt className="muted" style={{ fontSize: "0.75rem" }}>Cipher Suite</dt>
            <dd className="mono" style={{ margin: "0.15rem 0 0", color: "var(--primary)" }}>
              {appInfo?.cipherSuite ?? "xchacha20poly1305-argon2id-blake3-v1"}
            </dd>
          </div>
        </dl>

        <div className="link-list">
          {EXTERNAL_LINKS.map((link) => (
            <button
              key={link.label}
              type="button"
              className="link-row"
              onClick={() => void handleOpenExternal(link.url)}
            >
              <div>
                <div style={{ fontWeight: 600, fontSize: "0.85rem" }}>
                  {link.label}
                </div>
                <div className="muted" style={{ fontSize: "0.76rem" }}>
                  {link.subtitle}
                </div>
              </div>
              <ExternalLink size={15} className="muted" />
            </button>
          ))}
        </div>
      </section>

      {/* Connected Devices Modal */}
      {devicesModalOpen && (
        <div className="modal-backdrop" onClick={() => setDevicesModalOpen(false)}>
          <div className="modal modal-wide" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Connected Devices</h3>
              <div style={{ display: "flex", alignItems: "center", gap: "0.35rem" }}>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => void loadDevices(true)}
                  disabled={loadingDevices}
                >
                  <RefreshCw size={14} className={loadingDevices ? "spin" : ""} />
                  Refresh
                </button>
                <button
                  type="button"
                  className="btn btn-ghost btn-icon"
                  onClick={() => setDevicesModalOpen(false)}
                >
                  <X size={16} />
                </button>
              </div>
            </div>

            {loadingDevices ? (
              <div className="empty-state">
                <Loader2 size={20} className="spin" />
              </div>
            ) : devices.length === 0 ? (
              <div className="empty-state">No device profiles found.</div>
            ) : (
              <div className="section-stack" style={{ gap: "0.6rem" }}>
                {devices.map((device) => {
                  const isLocal = device.deviceId === bootstrap.deviceId;
                  const isMobile = device.platform.toLowerCase() === "android";
                  return (
                    <div key={device.deviceId} className="row-card">
                      <div style={{ display: "flex", alignItems: "center", gap: "0.7rem", minWidth: 0 }}>
                        {isMobile ? (
                          <Smartphone size={18} style={{ color: "var(--primary)" }} />
                        ) : (
                          <Laptop size={18} style={{ color: "var(--primary)" }} />
                        )}
                        <div style={{ minWidth: 0 }}>
                          <div style={{ display: "flex", alignItems: "center", gap: "0.45rem", flexWrap: "wrap" }}>
                            <strong>{device.friendlyName}</strong>
                            <span className="badge badge-neutral">{device.platform}</span>
                            {isLocal && (
                              <span className="badge badge-primary">This device</span>
                            )}
                            <span className="muted mono" style={{ fontSize: "0.75rem" }}>
                              #{formatShortDeviceId(device.deviceId)}
                            </span>
                          </div>
                          <div className="muted tabular" style={{ fontSize: "0.76rem", marginTop: "0.18rem" }}>
                            Last sync: {formatCompactRelativeActivity(device.lastSyncEpochMs)} · ↑{" "}
                            {formatBytes(device.totalBytesUp)} · ↓{" "}
                            {formatBytes(device.totalBytesDown)}
                          </div>
                        </div>
                      </div>

                      {!isLocal && (
                        <button
                          type="button"
                          className="btn btn-ghost btn-icon"
                          title="Remove stale device profile"
                          onClick={() => setRemoveDeviceTarget(device)}
                        >
                          <Trash2 size={15} />
                        </button>
                      )}
                    </div>
                  );
                })}
              </div>
            )}

            <div className="banner banner-warning" style={{ marginTop: "1rem" }}>
              <AlertTriangle size={16} style={{ flexShrink: 0, marginTop: 2 }} />
              <div style={{ fontSize: "0.8rem" }}>
                <strong>Think your bucket is compromised?</strong>
                <div style={{ marginTop: "0.25rem" }}>
                  <strong>Step 1:</strong> Revoke the API / application key in
                  your provider&apos;s dashboard (Backblaze B2 / Cloudflare R2 /
                  AWS S3), create a new bucket-scoped key, and reconnect.
                </div>
                <div style={{ marginTop: "0.2rem" }}>
                  <strong>Step 2:</strong> Rotate your Vault Passphrase in
                  Settings (use your 24-word Recovery Key if the passphrase may
                  have been exposed).
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Confirm Remove Device Modal */}
      {removeDeviceTarget && (
        <div className="modal-backdrop" onClick={() => setRemoveDeviceTarget(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Remove Device Profile?</h3>
              <button
                type="button"
                className="btn btn-ghost btn-icon"
                onClick={() => setRemoveDeviceTarget(null)}
              >
                <X size={16} />
              </button>
            </div>
            <p className="muted" style={{ marginTop: 0 }}>
              Remove <strong>{removeDeviceTarget.friendlyName}</strong> (
              <span className="mono">
                #{formatShortDeviceId(removeDeviceTarget.deviceId)}
              </span>
              ) from connected devices? Its previously synced files remain intact.
            </p>
            <div className="modal-footer">
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => setRemoveDeviceTarget(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn btn-danger"
                onClick={() => void handleRemoveDevice()}
                disabled={busy}
              >
                Remove Device
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Change Vault Passphrase Modal */}
      {passModalOpen && (
        <div className="modal-backdrop" onClick={closePassModal}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Change Vault Passphrase</h3>
              <button
                type="button"
                className="btn btn-ghost btn-icon"
                onClick={closePassModal}
              >
                <X size={16} />
              </button>
            </div>
            <form onSubmit={(e) => void handleRotatePassphrase(e)}>
              <div className="section-stack" style={{ gap: "0.9rem" }}>
                <div className="field">
                  <label htmlFor="rotate-current-pass">Current Passphrase</label>
                  <PasswordInput
                    id="rotate-current-pass"
                    className="input"
                    value={currentPass}
                    onChange={(e) => setCurrentPass(e.target.value)}
                    autoFocus
                    required
                  />
                </div>

                <div className="field">
                  <label htmlFor="rotate-new-pass">New Passphrase</label>
                  <PasswordInput
                    id="rotate-new-pass"
                    className="input"
                    value={newPass}
                    onChange={(e) => setNewPass(e.target.value)}
                    required
                  />
                  {strength && (
                    <div className="strength-meter">
                      <div className="strength-bars">
                        {[1, 2, 3, 4].map((idx) => (
                          <div
                            key={idx}
                            className={`strength-bar ${
                              idx <= strength.score ? `filled-${strength.level}` : ""
                            }`}
                          />
                        ))}
                      </div>
                      <span className="muted" style={{ fontSize: "0.75rem" }}>
                        Strength: <strong>{strength.label}</strong>
                      </span>
                    </div>
                  )}
                </div>

                <div className="field">
                  <label htmlFor="rotate-confirm-pass">Confirm New Passphrase</label>
                  <PasswordInput
                    id="rotate-confirm-pass"
                    className="input"
                    value={confirmPass}
                    onChange={(e) => setConfirmPass(e.target.value)}
                    required
                  />
                </div>
              </div>
              <div className="modal-footer">
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={closePassModal}
                >
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary" disabled={busy}>
                  {busy && <Loader2 size={14} className="spin" />}
                  Update Passphrase
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Open-Source Credits Modal */}
      {creditsModalOpen && (
        <div
          className="modal-backdrop"
          onClick={() => setCreditsModalOpen(false)}
        >
          <div className="modal modal-wide" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Open-Source Credits</h3>
              <button
                type="button"
                className="btn btn-ghost btn-icon"
                onClick={() => setCreditsModalOpen(false)}
              >
                <X size={16} />
              </button>
            </div>
            <p className="muted" style={{ marginTop: 0, fontSize: "0.82rem" }}>
              CipherSilo Desktop is built on trusted open-source cryptography,
              storage, and desktop libraries.
            </p>
            <div className="credits-list">
              {OPEN_SOURCE_CREDITS.map((credit) => (
                <div key={credit.name} className="credit-item">
                  <strong className="mono">{credit.name}</strong>
                  <span>{credit.role}</span>
                </div>
              ))}
            </div>
            <div className="modal-footer">
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => setCreditsModalOpen(false)}
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Confirm Disconnect Bucket */}
      {disconnectConfirmOpen && (
        <div className="modal-backdrop" onClick={() => setDisconnectConfirmOpen(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Disconnect Bucket?</h3>
              <button
                type="button"
                className="btn btn-ghost btn-icon"
                onClick={() => setDisconnectConfirmOpen(false)}
              >
                <X size={16} />
              </button>
            </div>
            <p className="muted" style={{ marginTop: 0 }}>
              This removes cached credentials and config from this computer. Your
              encrypted vault in S3 remains untouched.
            </p>
            <div className="modal-footer">
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => setDisconnectConfirmOpen(false)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn btn-danger"
                onClick={() => void handleDisconnect()}
                disabled={busy}
              >
                Disconnect
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
