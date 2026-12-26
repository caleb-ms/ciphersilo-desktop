import { useCallback, useEffect, useMemo, useState } from "react";
import {
  FolderPlus,
  FolderSearch,
  Loader2,
  Play,
  Trash2,
} from "lucide-react";
import {
  buildFolderTree,
  defaultLocalFolderPlaceholder,
  errorMessage,
  getFolderPath,
} from "../lib/helpers";
import {
  ipc,
  type BackupRuleDto,
  type ReconciliationResultDto,
  type RuleBackupResultDto,
  type VaultFolderDto,
} from "../lib/ipc";

interface SyncRulesViewProps {
  syncVersion: number;
  platform?: string | null;
  onToast: (message: string, kind?: "info" | "success" | "error") => void;
}

const MAIN_ROOT_FOLDER_ID = "main-root";

export function SyncRulesView({ syncVersion, platform, onToast }: SyncRulesViewProps) {
  const [rules, setRules] = useState<BackupRuleDto[]>([]);
  const [folders, setFolders] = useState<VaultFolderDto[]>([]);
  const [selectedFolderPath, setSelectedFolderPath] = useState("");
  const [targetFolderId, setTargetFolderId] = useState(MAIN_ROOT_FOLDER_ID);
  const [includeVideos, setIncludeVideos] = useState(false);

  const [runningBackup, setRunningBackup] = useState(false);
  const [backupResult, setBackupResult] = useState<RuleBackupResultDto | null>(null);

  const [reconciling, setReconciling] = useState(false);
  const [reconcileResult, setReconcileResult] = useState<ReconciliationResultDto | null>(null);

  const load = useCallback(async () => {
    try {
      const [ruleList, contents] = await Promise.all([
        ipc.listBackupRules(),
        ipc.listVaultContents(null),
      ]);
      setRules(ruleList);
      setFolders(contents.allFolders);
    } catch (err) {
      onToast(errorMessage(err), "error");
    }
  }, [onToast]);

  useEffect(() => {
    void load();
  }, [load, syncVersion]);

  const folderTree = useMemo(() => buildFolderTree(folders), [folders]);

  const folderNameById = (id: string) => getFolderPath(id, folders);

  const handlePickRuleDir = async () => {
    const dir = await ipc.pickDirectory("Choose local folder to watch");
    if (dir) setSelectedFolderPath(dir);
  };

  const handleAddRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFolderPath.trim()) {
      onToast("Select a local folder first.", "error");
      return;
    }
    try {
      await ipc.addBackupRule(selectedFolderPath.trim(), targetFolderId, includeVideos);
      setSelectedFolderPath("");
      setIncludeVideos(false);
      await load();
      onToast("Added watched folder rule", "success");
    } catch (err) {
      onToast(errorMessage(err), "error");
    }
  };

  const handleToggle = async (rule: BackupRuleDto) => {
    try {
      await ipc.toggleBackupRule(rule.ruleId, !rule.enabled);
      await load();
    } catch (err) {
      onToast(errorMessage(err), "error");
    }
  };

  const handleDelete = async (ruleId: string) => {
    try {
      await ipc.deleteBackupRule(ruleId);
      await load();
      onToast("Removed backup rule", "info");
    } catch (err) {
      onToast(errorMessage(err), "error");
    }
  };

  const handleRunBackupNow = async () => {
    setRunningBackup(true);
    setBackupResult(null);
    try {
      const summary = await ipc.runBackupRulesNow();
      setBackupResult(summary);
      onToast(
        `Backed up ${summary.uploadedCount} new file${summary.uploadedCount === 1 ? "" : "s"}`,
        "success",
      );
    } catch (err) {
      onToast(errorMessage(err), "error");
    } finally {
      setRunningBackup(false);
    }
  };

  const handleReconcile = async () => {
    const dir = await ipc.pickDirectory("Select directory for read-only BLAKE3 matching");
    if (!dir) return;
    setReconciling(true);
    setReconcileResult(null);
    try {
      const summary = await ipc.runLocalReconciliation(dir);
      setReconcileResult(summary);
      onToast(`Matched ${summary.matchedCount} local file(s)`, "success");
    } catch (err) {
      onToast(errorMessage(err), "error");
    } finally {
      setReconciling(false);
    }
  };

  return (
    <div className="section-stack">
      <div className="page-header" style={{ marginBottom: 0 }}>
        <div>
          <h1>Sync Rules</h1>
          <p>
            Automatically watch local directories and back up new files with
            BLAKE3-256 deduplication.
          </p>
        </div>

        <button
          type="button"
          className="btn btn-primary"
          onClick={() => void handleRunBackupNow()}
          disabled={runningBackup || rules.every((r) => !r.enabled)}
        >
          {runningBackup ? (
            <Loader2 size={15} className="spin" />
          ) : (
            <Play size={15} />
          )}
          Sync Watched Folders Now
        </button>
      </div>

      {backupResult && (
        <div className="banner banner-success">
          <div>
            Scanned <strong>{backupResult.scannedCount}</strong> file(s) ·
            Uploaded <strong>{backupResult.uploadedCount}</strong> ·
            Deduplicated <strong>{backupResult.deduplicatedCount}</strong> ·
            Failed <strong>{backupResult.failedCount}</strong>
          </div>
        </div>
      )}

      {/* Add watched folder rule */}
      <section className="card">
        <div className="card-header">
          <h2>Add Watched Folder</h2>
        </div>

        <form onSubmit={(e) => void handleAddRule(e)}>
          <div className="form-grid">
            <div className="field field-full">
              <label htmlFor="rule-path">Local Folder</label>
              <div style={{ display: "flex", gap: "0.5rem" }}>
                <input
                  id="rule-path"
                  className="input mono"
                  value={selectedFolderPath}
                  onChange={(e) => setSelectedFolderPath(e.target.value)}
                  placeholder={defaultLocalFolderPlaceholder(platform)}
                />
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => void handlePickRuleDir()}
                >
                  Browse...
                </button>
              </div>
            </div>

            <div className="field">
              <label htmlFor="rule-target">Target Vault Folder</label>
              <select
                id="rule-target"
                className="select"
                value={targetFolderId}
                onChange={(e) => setTargetFolderId(e.target.value)}
              >
                {folderTree.map((entry) => (
                  <option key={entry.folder.folderId} value={entry.folder.folderId}>
                    {entry.fullPath}
                  </option>
                ))}
              </select>
            </div>

            <div
              className="field"
              style={{ justifyContent: "flex-end", paddingBottom: "0.35rem" }}
            >
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={includeVideos}
                  onChange={(e) => setIncludeVideos(e.target.checked)}
                />
                <span>Include videos</span>
              </label>
            </div>
          </div>

          <div style={{ marginTop: "1rem", display: "flex", justifyContent: "flex-end" }}>
            <button type="submit" className="btn btn-primary">
              <FolderPlus size={15} />
              Add Rule
            </button>
          </div>
        </form>
      </section>

      {/* Active Rules List */}
      <section className="card">
        <div className="card-header">
          <h2>Configured Rules ({rules.length})</h2>
        </div>

        {rules.length === 0 ? (
          <div className="empty-state">No watched folders configured yet.</div>
        ) : (
          <div className="section-stack" style={{ gap: "0.6rem" }}>
            {rules.map((rule) => (
              <div key={rule.ruleId} className="row-card">
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
                    <strong>{rule.sourceLabel}</strong>
                    <span className={`badge ${rule.enabled ? "badge-secondary" : "badge-neutral"}`}>
                      {rule.enabled ? "Enabled" : "Paused"}
                    </span>
                    {rule.includeVideos && (
                      <span className="badge badge-primary">Videos</span>
                    )}
                  </div>
                  <div className="muted mono" style={{ fontSize: "0.78rem", marginTop: "0.2rem" }}>
                    {rule.sourceIdentifier} → {folderNameById(rule.targetFolderId)}
                  </div>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => void handleToggle(rule)}
                  >
                    {rule.enabled ? "Disable" : "Enable"}
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost btn-icon"
                    title="Delete rule"
                    onClick={() => void handleDelete(rule.ruleId)}
                  >
                    <Trash2 size={15} />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Read-Only Local Reconciliation */}
      <section className="card">
        <div className="card-header">
          <div>
            <h2>Read-Only Local Reconciliation</h2>
            <p className="muted" style={{ margin: "0.2rem 0 0", fontSize: "0.82rem" }}>
              Scan any local folder by exact size + streaming BLAKE3-256 to detect
              files already backed up from another device. Never uploads or modifies
              local files.
            </p>
          </div>
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => void handleReconcile()}
            disabled={reconciling}
          >
            {reconciling ? (
              <Loader2 size={15} className="spin" />
            ) : (
              <FolderSearch size={15} />
            )}
            Pick Folder &amp; Scan
          </button>
        </div>

        {reconcileResult && (
          <div className="banner banner-info">
            <div>
              Matched <strong>{reconcileResult.matchedCount}</strong> local file(s) ·
              Downgraded <strong>{reconcileResult.downgradedCount}</strong> ·
              Remaining cloud-only{" "}
              <strong>{reconcileResult.remainingCloudOnlyCount}</strong>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
