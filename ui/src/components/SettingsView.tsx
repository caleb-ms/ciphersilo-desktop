import { useEffect, useState } from "react";
import {
  FolderOpen,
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
} from "../lib/ipc";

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
  const [newPass, setNewPass] = useState("");
  const [confirmPass, setConfirmPass] = useState("");
  const [strength, setStrength] = useState<PassphraseStrengthDto | null>(null);
  const [busy, setBusy] = useState(false);
  const [disconnectConfirmOpen, setDisconnectConfirmOpen] = useState(false);

  const loadDevices = async () => {
    setLoadingDevices(true);
    try {
      const list = await ipc.listConnectedDevices();
      setDevices(sortConnectedDevices(list, bootstrap.deviceId ?? ""));
    } catch (err) {
      onToast(errorMessage(err), "error");
    } finally {
      setLoadingDevices(false);
    }
  };

  useEffect(() => {
    void loadDevices();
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

  const handleRotatePassphrase = async (e: React.FormEvent) => {
    e.preventDefault();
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
      await ipc.rotatePassphrase(newPass);
      setNewPass("");
      setConfirmPass("");
      setPassModalOpen(false);
      onToast("Vault passphrase updated successfully", "success");
    } catch (err) {
      onToast(errorMessage(err), "error");
    } finally {
      setBusy(false);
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
              void loadDevices();
            }}
          >
            <Laptop size={15} />
            View Connected Devices
          </button>
        </div>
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
              Emerald/Teal palette matching CipherSilo Android.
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
          <div className="field-full">
            <dt className="muted" style={{ fontSize: "0.75rem" }}>Cipher Suite</dt>
            <dd className="mono" style={{ margin: "0.15rem 0 0", color: "var(--primary)" }}>
              {appInfo?.cipherSuite ?? "xchacha20poly1305-argon2id-blake3-v1"}
            </dd>
          </div>
        </dl>
      </section>

      {/* Connected Devices Modal */}
      {devicesModalOpen && (
        <div className="modal-backdrop" onClick={() => setDevicesModalOpen(false)}>
          <div className="modal modal-wide" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Connected Devices</h3>
              <button
                type="button"
                className="btn btn-ghost btn-icon"
                onClick={() => setDevicesModalOpen(false)}
              >
                <X size={16} />
              </button>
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
        <div className="modal-backdrop" onClick={() => setPassModalOpen(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Change Vault Passphrase</h3>
              <button
                type="button"
                className="btn btn-ghost btn-icon"
                onClick={() => setPassModalOpen(false)}
              >
                <X size={16} />
              </button>
            </div>
            <form onSubmit={(e) => void handleRotatePassphrase(e)}>
              <div className="section-stack" style={{ gap: "0.9rem" }}>
                <div className="field">
                  <label htmlFor="rotate-new-pass">New Passphrase</label>
                  <input
                    id="rotate-new-pass"
                    type="password"
                    className="input"
                    value={newPass}
                    onChange={(e) => setNewPass(e.target.value)}
                    autoFocus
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
                  <input
                    id="rotate-confirm-pass"
                    type="password"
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
                  onClick={() => setPassModalOpen(false)}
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
