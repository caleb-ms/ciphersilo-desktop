import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  ArrowDownLeft,
  ArrowUpRight,
  HardDrive,
  Pause,
  Play,
  RefreshCw,
  Trash2,
} from "lucide-react";
import {
  errorMessage,
  formatBytes,
  formatCompactRelativeActivity,
} from "../lib/helpers";
import {
  ipc,
  type DashboardSnapshotDto,
  type TransferTaskDto,
  type UsageTimeframe,
} from "../lib/ipc";

interface DashboardViewProps {
  syncVersion: number;
  syncing: boolean;
  onSyncNow: () => Promise<void>;
  onToast: (message: string, kind?: "info" | "success" | "error") => void;
}

const TIMEFRAMES: { id: UsageTimeframe; label: string }[] = [
  { id: "Today", label: "Today" },
  { id: "Last7Days", label: "7 Days" },
  { id: "Last30Days", label: "30 Days" },
  { id: "AllTime", label: "All Time" },
];

export function DashboardView({
  syncVersion,
  syncing,
  onSyncNow,
  onToast,
}: DashboardViewProps) {
  const [timeframe, setTimeframe] = useState<UsageTimeframe>("AllTime");
  const [snapshot, setSnapshot] = useState<DashboardSnapshotDto | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    try {
      const data = await ipc.getDashboardSnapshot(timeframe);
      setSnapshot(data);
    } catch (err) {
      onToast(errorMessage(err), "error");
    } finally {
      setLoading(false);
    }
  }, [timeframe, onToast]);

  useEffect(() => {
    void load();
  }, [load, syncVersion]);

  const handleTogglePause = async () => {
    if (!snapshot) return;
    try {
      const paused = await ipc.setSyncPaused(!snapshot.syncPaused);
      setSnapshot({ ...snapshot, syncPaused: paused });
      onToast(paused ? "Background watching paused" : "Background watching resumed");
    } catch (err) {
      onToast(errorMessage(err), "error");
    }
  };

  const handleClearCompleted = async () => {
    try {
      const count = await ipc.clearCompletedTransfers();
      await load();
      onToast(
        count > 0
          ? `Cleared ${count} completed transfer${count === 1 ? "" : "s"}`
          : "No completed transfers to clear",
      );
    } catch (err) {
      onToast(errorMessage(err), "error");
    }
  };

  const usage = snapshot?.usage;
  const totalOps = usage
    ? usage.classAOps + usage.classBOps + usage.freeOps
    : 0;

  return (
    <div className="section-stack">
      <div className="page-header" style={{ marginBottom: 0 }}>
        <div>
          <h1>Dashboard</h1>
          <p>
            {snapshot ? (
              <>
                Device: <strong>{snapshot.friendlyName}</strong> · Last sync:{" "}
                <span className="tabular">
                  {snapshot.lastSyncEpochMs
                    ? formatCompactRelativeActivity(snapshot.lastSyncEpochMs)
                    : "Pending"}
                </span>
              </>
            ) : (
              "Loading vault overview..."
            )}
          </p>
        </div>

        <div className="header-actions">
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => void handleTogglePause()}
            disabled={!snapshot}
          >
            {snapshot?.syncPaused ? <Play size={15} /> : <Pause size={15} />}
            {snapshot?.syncPaused ? "Resume Sync" : "Pause Sync"}
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => void onSyncNow()}
            disabled={syncing}
          >
            <RefreshCw size={15} className={syncing ? "spin" : ""} />
            {syncing ? "Syncing..." : "Sync Now"}
          </button>
        </div>
      </div>

      {/* 2x2 Usage Summary Card */}
      <section className="card">
        <div className="card-header">
          <h2>Usage Summary</h2>
          <div className="pill-row">
            {TIMEFRAMES.map((tf) => (
              <button
                key={tf.id}
                type="button"
                className={`pill ${timeframe === tf.id ? "active" : ""}`}
                onClick={() => setTimeframe(tf.id)}
              >
                {tf.label}
              </button>
            ))}
          </div>
        </div>

        <div className="usage-grid">
          <div className="usage-tile">
            <span className="usage-tile-label">
              <HardDrive size={14} style={{ color: "var(--primary)" }} />
              Vault Storage
            </span>
            <strong className="usage-tile-value tabular">
              {usage ? formatBytes(usage.totalVaultEncryptedBytes) : "—"}
            </strong>
            <span className="usage-tile-sub tabular">
              {usage
                ? `${formatBytes(usage.totalVaultPlainBytes)} plaintext · ${usage.totalFiles} files · ${snapshot?.folderCount ?? 0} folders`
                : "Encrypted footprint"}
            </span>
          </div>

          <div className="usage-tile">
            <span className="usage-tile-label">
              <Activity size={14} style={{ color: "var(--tertiary)" }} />
              API Operations
            </span>
            <strong className="usage-tile-value tabular">
              {usage ? totalOps.toLocaleString() : "—"}
            </strong>
            <span className="usage-tile-sub tabular">
              {usage
                ? `Class A: ${usage.classAOps} · Class B: ${usage.classBOps} · Free: ${usage.freeOps}`
                : "Local S3 ledger"}
            </span>
          </div>

          <div className="usage-tile">
            <span className="usage-tile-label">
              <ArrowUpRight size={14} style={{ color: "var(--secondary)" }} />
              Uploaded Traffic
            </span>
            <strong className="usage-tile-value tabular">
              {usage ? formatBytes(usage.bytesUploaded) : "—"}
            </strong>
            <span className="usage-tile-sub">Encrypted bytes sent</span>
          </div>

          <div className="usage-tile">
            <span className="usage-tile-label">
              <ArrowDownLeft size={14} style={{ color: "var(--primary)" }} />
              Downloaded Traffic
            </span>
            <strong className="usage-tile-value tabular">
              {usage ? formatBytes(usage.bytesDownloaded) : "—"}
            </strong>
            <span className="usage-tile-sub">Encrypted bytes received</span>
          </div>
        </div>
      </section>

      {/* Transfer Queue */}
      <section className="card">
        <div className="card-header">
          <h2>Transfer Queue</h2>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => void handleClearCompleted()}
            disabled={
              !snapshot?.transfers.some((t) => t.status === "Completed")
            }
          >
            <Trash2 size={14} />
            Clear Completed
          </button>
        </div>

        {loading ? (
          <div className="empty-state">Loading transfers...</div>
        ) : !snapshot || snapshot.transfers.length === 0 ? (
          <div className="empty-state">
            <p style={{ margin: 0 }}>No recent uploads or downloads yet.</p>
          </div>
        ) : (
          <div className="transfer-list">
            {snapshot.transfers.map((task) => (
              <TransferRow key={task.taskId} task={task} />
            ))}
          </div>
        )}
      </section>
    </div>
  );
}

function TransferRow({ task }: { task: TransferTaskDto }) {
  const pct =
    task.totalBytes > 0
      ? Math.min(100, Math.round((task.bytesTransferred / task.totalBytes) * 100))
      : task.status === "Completed"
        ? 100
        : 0;

  const badgeClass =
    task.status === "Completed"
      ? "badge-secondary"
      : task.status === "Failed"
        ? "badge-error"
        : task.status === "Running"
          ? "badge-primary"
          : "badge-neutral";

  return (
    <div className="transfer-row">
      <div className="transfer-row-top">
        <div style={{ display: "flex", alignItems: "center", gap: "0.55rem", minWidth: 0 }}>
          {task.direction === "Upload" ? (
            <ArrowUpRight size={15} style={{ color: "var(--secondary)", flexShrink: 0 }} />
          ) : (
            <ArrowDownLeft size={15} style={{ color: "var(--primary)", flexShrink: 0 }} />
          )}
          <span
            style={{
              fontWeight: 600,
              whiteSpace: "nowrap",
              overflow: "hidden",
              textOverflow: "ellipsis",
            }}
          >
            {task.displayName}
          </span>
          <span className={`badge ${badgeClass}`}>{task.status}</span>
        </div>
        <span className="muted tabular" style={{ fontSize: "0.78rem" }}>
          {formatBytes(task.bytesTransferred)} / {formatBytes(task.totalBytes)}
        </span>
      </div>
      <div className="progress-track">
        <div
          className={`progress-fill ${task.status === "Failed" ? "error" : ""}`}
          style={{ width: `${pct}%` }}
        />
      </div>
      {task.lastError && (
        <span style={{ color: "var(--error)", fontSize: "0.78rem" }}>
          {task.lastError}
        </span>
      )}
    </div>
  );
}
