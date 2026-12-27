import { useCallback, useEffect, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { Loader2, ShieldCheck, X } from "lucide-react";
import { DashboardView } from "./components/DashboardView";
import { OnboardingView } from "./components/OnboardingView";
import { Sidebar, type NavTab } from "./components/Sidebar";
import { SettingsView } from "./components/SettingsView";
import { SyncRulesView } from "./components/SyncRulesView";
import { UnlockGateView } from "./components/UnlockGateView";
import { VaultView } from "./components/VaultView";
import { errorMessage } from "./lib/helpers";
import { ipc, type AppInfo, type BootstrapState, type ThemeMode } from "./lib/ipc";

type Screen = "loading" | "onboarding" | "locked" | "unlocked";

interface ToastState {
  message: string;
  kind: "info" | "success" | "error";
  action?: { label: string; onClick: () => void };
}

export function App() {
  const [screen, setScreen] = useState<Screen>("loading");
  const [bootstrap, setBootstrap] = useState<BootstrapState | null>(null);
  const [appInfo, setAppInfo] = useState<AppInfo | null>(null);
  const [activeTab, setActiveTab] = useState<NavTab>("dashboard");
  const [syncing, setSyncing] = useState(false);
  const [syncVersion, setSyncVersion] = useState(0);
  const [toast, setToast] = useState<ToastState | null>(null);
  const toastTimerRef = useRef<number | null>(null);

  const showToast = useCallback(
    (
      message: string,
      kind: "info" | "success" | "error" = "info",
      action?: { label: string; onClick: () => void },
    ) => {
      if (toastTimerRef.current !== null) {
        window.clearTimeout(toastTimerRef.current);
      }
      setToast({ message, kind, action });
      toastTimerRef.current = window.setTimeout(() => {
        setToast(null);
        toastTimerRef.current = null;
      }, action ? 6000 : 4000);
    },
    [],
  );

  // Apply data-theme attribute whenever themeMode changes.
  useEffect(() => {
    const mode = bootstrap?.themeMode ?? "system";
    document.documentElement.setAttribute("data-theme", mode);
  }, [bootstrap?.themeMode]);

  const refreshBootstrap = useCallback(async () => {
    const [info, state] = await Promise.all([
      ipc.appInfo(),
      ipc.getBootstrapState(),
    ]);
    setAppInfo(info);
    setBootstrap(state);
    if (!state.configured) {
      setScreen("onboarding");
    } else if (state.unlocked) {
      setScreen("unlocked");
    } else {
      setScreen("locked");
    }
    return state;
  }, []);

  useEffect(() => {
    let mounted = true;
    void (async () => {
      try {
        const [info, state] = await Promise.all([
          ipc.appInfo(),
          ipc.getBootstrapState(),
        ]);
        if (!mounted) return;
        setAppInfo(info);
        setBootstrap(state);
        if (!state.configured) {
          setScreen("onboarding");
          return;
        }
        if (state.unlocked) {
          setScreen("unlocked");
          return;
        }
        if (state.hasCachedMasterKey) {
          const auto = await ipc.tryAutoUnlock();
          if (!mounted) return;
          if (auto) {
            const refreshed = await ipc.getBootstrapState();
            setBootstrap(refreshed);
            setScreen("unlocked");
            return;
          }
        }
        setScreen("locked");
      } catch (err) {
        if (!mounted) return;
        setScreen("onboarding");
        showToast(errorMessage(err), "error");
      }
    })();
    return () => {
      mounted = false;
    };
  }, [showToast]);

  const handleSyncNow = useCallback(async () => {
    setSyncing(true);
    try {
      const res = await ipc.syncNow();
      setBootstrap((prev) =>
        prev ? { ...prev, lastSyncEpochMs: res.syncedAtEpochMs } : prev,
      );
      setSyncVersion((v) => v + 1);
      showToast(
        res.appliedOpCount > 0
          ? `Synced (${res.appliedOpCount} remote update${res.appliedOpCount === 1 ? "" : "s"})`
          : "Vault is up to date",
        "success",
      );
    } catch (err) {
      showToast(errorMessage(err), "error");
    } finally {
      setSyncing(false);
    }
  }, [showToast]);

  const handleLock = useCallback(async () => {
    try {
      await ipc.lockVault();
      const next = await ipc.getBootstrapState();
      setBootstrap(next);
      setScreen("locked");
      setActiveTab("dashboard");
    } catch (err) {
      showToast(errorMessage(err), "error");
    }
  }, [showToast]);

  const handleCycleTheme = useCallback(async () => {
    const order: ThemeMode[] = ["system", "dark", "light"];
    const current = bootstrap?.themeMode ?? "system";
    const next = order[(order.indexOf(current) + 1) % order.length];
    setBootstrap((prev) => (prev ? { ...prev, themeMode: next } : prev));
    try {
      await ipc.updateSettings({ themeMode: next });
    } catch (err) {
      showToast(errorMessage(err), "error");
    }
  }, [bootstrap?.themeMode, showToast]);

  // Keep UI synchronized with system tray actions and background sync events.
  useEffect(() => {
    let disposed = false;
    const unlisteners: Array<() => void> = [];

    const register = async () => {
      try {
        const unSync = await listen("ciphersilo://sync-updated", () => {
          if (!disposed) {
            setSyncVersion((v) => v + 1);
          }
        });
        if (disposed) {
          unSync();
          return;
        }
        unlisteners.push(unSync);

        const unLocked = await listen("ciphersilo://locked", () => {
          if (!disposed) {
            setScreen("locked");
            setActiveTab("dashboard");
            void refreshBootstrap();
          }
        });
        if (disposed) {
          unLocked();
          return;
        }
        unlisteners.push(unLocked);

        const unState = await listen("ciphersilo://state-changed", () => {
          if (!disposed) {
            void refreshBootstrap();
          }
        });
        if (disposed) {
          unState();
          return;
        }
        unlisteners.push(unState);
      } catch {
        // Ignore when running outside the Tauri runtime.
      }
    };

    void register();

    return () => {
      disposed = true;
      for (const unlisten of unlisteners) {
        unlisten();
      }
    };
  }, [refreshBootstrap]);

  const renderToast = () =>
    toast ? (
      <div className={`toast ${toast.kind}`} role="status">
        <span style={{ flex: 1, fontSize: "0.85rem" }}>{toast.message}</span>
        {toast.action && (
          <button
            type="button"
            className="btn btn-primary btn-sm"
            onClick={() => {
              toast.action?.onClick();
              setToast(null);
            }}
          >
            {toast.action.label}
          </button>
        )}
        <button
          type="button"
          className="btn btn-ghost btn-icon"
          onClick={() => setToast(null)}
          aria-label="Dismiss notification"
        >
          <X size={14} />
        </button>
      </div>
    ) : null;

  if (screen === "loading") {
    return (
      <main className="centered-shell">
        <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: "0.75rem" }}>
          <div className="brand-mark">
            <ShieldCheck size={22} />
          </div>
          <Loader2 size={18} className="spin muted" />
        </div>
      </main>
    );
  }

  if (screen === "onboarding") {
    return (
      <>
        <OnboardingView
          platform={appInfo?.platform}
          onVaultInitialized={async () => {
            await refreshBootstrap();
            setActiveTab("dashboard");
          }}
          onExistingVaultDetected={async () => {
            await refreshBootstrap();
          }}
          onBackToLocked={
            bootstrap?.configured ? () => setScreen("locked") : undefined
          }
        />
        {renderToast()}
      </>
    );
  }

  if (screen === "locked" && bootstrap) {
    return (
      <>
        <UnlockGateView
          bootstrap={bootstrap}
          onUnlocked={(next) => {
            setBootstrap(next);
            setScreen("unlocked");
            setSyncVersion((v) => v + 1);
          }}
          onSwitchBucket={() => setScreen("onboarding")}
        />
        {renderToast()}
      </>
    );
  }

  if (!bootstrap) {
    return null;
  }

  return (
    <div className="app-layout">
      <Sidebar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        bucketName={bootstrap.bucketName ?? "CipherSilo"}
        preset={bootstrap.preset}
        syncing={syncing}
        onSyncNow={() => void handleSyncNow()}
        onLock={() => void handleLock()}
        themeMode={bootstrap.themeMode}
        onCycleTheme={() => void handleCycleTheme()}
      />

      <main className="main-content">
        {activeTab === "dashboard" && (
          <DashboardView
            syncVersion={syncVersion}
            syncing={syncing}
            onSyncNow={handleSyncNow}
            onToast={showToast}
          />
        )}
        {activeTab === "vault" && (
          <VaultView syncVersion={syncVersion} onToast={showToast} />
        )}
        {activeTab === "rules" && (
          <SyncRulesView
            syncVersion={syncVersion}
            platform={appInfo?.platform}
            onToast={showToast}
          />
        )}
        {activeTab === "settings" && (
          <SettingsView
            bootstrap={bootstrap}
            appInfo={appInfo}
            onUpdateBootstrap={(partial) =>
              setBootstrap((prev) => (prev ? { ...prev, ...partial } : prev))
            }
            onDisconnected={() => {
              setBootstrap((prev) =>
                prev ? { ...prev, configured: false, unlocked: false } : null,
              );
              setScreen("onboarding");
            }}
            onToast={showToast}
          />
        )}
      </main>

      {renderToast()}
    </div>
  );
}
