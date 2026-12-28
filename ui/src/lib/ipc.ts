import { invoke } from "@tauri-apps/api/core";
import { open, save } from "@tauri-apps/plugin-dialog";

export type ProviderPreset =
  | "CloudflareR2"
  | "AwsS3"
  | "BackblazeB2"
  | "CustomS3";

export type AddressingStyle = "PathStyle" | "VirtualHosted";

export type ThemeMode = "system" | "dark" | "light";

export type UsageTimeframe = "Today" | "Last7Days" | "Last30Days" | "AllTime";

export interface AppInfo {
  version: string;
  cipherSuite: string;
  formatVersion: number;
  platform: string;
}

export interface BootstrapState {
  configured: boolean;
  unlocked: boolean;
  hasCachedCredentials: boolean;
  hasCachedMasterKey: boolean;
  vaultId: string | null;
  bucketName: string | null;
  endpointUrl: string | null;
  preset: ProviderPreset | null;
  region: string | null;
  addressingStyle: AddressingStyle | null;
  deviceId: string | null;
  friendlyName: string | null;
  downloadDir: string;
  themeMode: ThemeMode;
  minimizeToTray: boolean;
  notificationsEnabled: boolean;
  syncIntervalHours: number;
  lastSyncEpochMs: number | null;
}

export interface ConnectRequest {
  preset: ProviderPreset;
  endpointUrl: string;
  accountId: string | null;
  region: string;
  bucketName: string;
  addressingStyle: AddressingStyle;
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken: string | null;
  friendlyName: string;
}

export interface ProbeResultDto {
  bucketReachable: boolean;
  existingVaultDetected: boolean;
  vaultId: string | null;
  formatVersion: number | null;
  cipherSuite: string | null;
  createdAtEpochMs: number | null;
  bucketName: string;
  endpointUrl: string;
  preset: ProviderPreset;
  region: string;
  addressingStyle: AddressingStyle;
}

export interface VaultFolderDto {
  folderId: string;
  parentId: string | null;
  name: string;
  isMainRoot: boolean;
  createdAtEpochMs: number;
  updatedAtEpochMs: number;
}

export interface InitVaultResultDto {
  vaultId: string;
  recoveryMnemonicWords: string[];
  mainRootFolder: VaultFolderDto;
}

export interface PassphraseStrengthDto {
  level: "weak" | "fair" | "strong" | "veryStrong";
  score: number;
  label: string;
}

export interface UsageSummaryDto {
  timeframe: string;
  totalVaultPlainBytes: number;
  totalVaultEncryptedBytes: number;
  totalFiles: number;
  classAOps: number;
  classBOps: number;
  freeOps: number;
  bytesUploaded: number;
  bytesDownloaded: number;
}

export interface TransferTaskDto {
  taskId: string;
  direction: "Upload" | "Download";
  fileId: string | null;
  targetFolderId: string;
  status: "Queued" | "Running" | "Paused" | "Completed" | "Failed";
  bytesTransferred: number;
  totalBytes: number;
  retryCount: number;
  lastError: string | null;
  createdAtEpochMs: number;
  displayName: string;
  mimeType: string;
}

export interface DashboardSnapshotDto {
  usage: UsageSummaryDto;
  transfers: TransferTaskDto[];
  folderCount: number;
  syncPaused: boolean;
  lastSyncEpochMs: number | null;
  bucketName: string;
  deviceId: string;
  friendlyName: string;
}

export interface SyncCycleResultDto {
  appliedSnapshotId: string | null;
  appliedJournalCount: number;
  appliedOpCount: number;
  flushedSeq: number | null;
  createdSnapshotId: string | null;
  syncedAtEpochMs: number;
}

export interface VaultFileDto {
  fileId: string;
  folderId: string;
  blobId: string;
  displayName: string;
  mimeType: string;
  plainSizeBytes: number;
  encryptedSizeBytes: number;
  contentHashHex: string;
  originalCreatedAtEpochMs: number;
  updatedAtEpochMs: number;
  localPresenceState: string;
  hasThumbnail: boolean;
}

export interface VaultContentsDto {
  folders: VaultFolderDto[];
  files: VaultFileDto[];
  allFolders: VaultFolderDto[];
}

export interface MoveFileResultDto {
  file: VaultFileDto;
  previousFolderId: string;
}

export interface DownloadResultDto {
  fileId: string;
  displayName: string;
  destination: string;
  plainSizeBytes: number;
}

export interface PreparedMediaDto {
  previewId: string;
  fileId: string;
  displayName: string;
  mimeType: string;
  kind: "image" | "video" | "audio";
  url: string;
  plainSizeBytes: number;
  isEphemeral: boolean;
}

export interface PreviewProgressDto {
  fileId: string;
  bytesDecrypted: number;
  totalBytes: number;
}

export interface OpenWithResultDto {
  fileId: string;
  isEphemeral: boolean;
}

export interface BackupRuleDto {
  ruleId: string;
  sourceType: string;
  sourceIdentifier: string;
  sourceLabel: string;
  targetFolderId: string;
  enabled: boolean;
  includeVideos: boolean;
  createdAtEpochMs: number;
  lastScanCursor: string | null;
}

export interface DeviceProfileDto {
  deviceId: string;
  friendlyName: string;
  appVersion: string;
  lastSyncEpochMs: number;
  totalClassAOps: number;
  totalClassBOps: number;
  totalBytesUp: number;
  totalBytesDown: number;
  platform: string;
  firstConnectedAtEpochMs: number;
}

export interface SettingsDto {
  preset: ProviderPreset | null;
  endpointUrl: string | null;
  bucketName: string | null;
  region: string | null;
  addressingStyle: AddressingStyle | null;
  deviceId: string | null;
  friendlyName: string | null;
  vaultId: string | null;
  downloadDir: string;
  themeMode: ThemeMode;
  minimizeToTray: boolean;
  notificationsEnabled: boolean;
  syncIntervalHours: number;
  lastSyncEpochMs: number | null;
}

export interface ReconciliationResultDto {
  matchedCount: number;
  downgradedCount: number;
  remainingCloudOnlyCount: number;
}

export interface RuleBackupResultDto {
  scannedCount: number;
  deduplicatedCount: number;
  uploadedCount: number;
  failedCount: number;
}

export interface ThumbnailBackfillProgressDto {
  total: number;
  processed: number;
  generated: number;
  skipped: number;
  failed: number;
  cancelled: boolean;
}

export interface ThumbCacheStatsDto {
  fileCount: number;
  totalBytes: number;
  maxBytes: number;
}

export interface ThumbCacheClearDto {
  removedFiles: number;
  freedBytes: number;
}

export const ipc = {
  appInfo: () => invoke<AppInfo>("app_info"),
  getBootstrapState: () => invoke<BootstrapState>("get_bootstrap_state"),
  tryAutoUnlock: () => invoke<boolean>("try_auto_unlock"),
  evaluatePassphrase: (passphrase: string) =>
    invoke<PassphraseStrengthDto>("evaluate_passphrase", { passphrase }),

  probeAndConnect: (request: ConnectRequest) =>
    invoke<ProbeResultDto>("probe_and_connect", { request }),
  initVault: (passphrase: string, rememberInKeyring: boolean) =>
    invoke<InitVaultResultDto>("init_vault", {
      passphrase,
      rememberInKeyring,
    }),
  unlockWithPassphrase: (
    passphrase: string,
    rememberInKeyring: boolean,
    rebuildIndex: boolean,
  ) =>
    invoke<BootstrapState>("unlock_with_passphrase", {
      passphrase,
      rememberInKeyring,
      rebuildIndex,
    }),
  unlockWithRecovery: (
    mnemonic: string,
    rememberInKeyring: boolean,
    rebuildIndex: boolean,
  ) =>
    invoke<BootstrapState>("unlock_with_recovery", {
      mnemonic,
      rememberInKeyring,
      rebuildIndex,
    }),
  lockVault: () => invoke<void>("lock_vault"),
  disconnectBucket: () => invoke<void>("disconnect_bucket"),

  getDashboardSnapshot: (timeframe: UsageTimeframe) =>
    invoke<DashboardSnapshotDto>("get_dashboard_snapshot", { timeframe }),
  syncNow: () => invoke<SyncCycleResultDto>("sync_now"),
  setSyncPaused: (paused: boolean) =>
    invoke<boolean>("set_sync_paused", { paused }),
  clearCompletedTransfers: () => invoke<number>("clear_completed_transfers"),

  listVaultContents: (parentFolderId: string | null) =>
    invoke<VaultContentsDto>("list_vault_contents", { parentFolderId }),
  searchVault: (query: string) =>
    invoke<VaultContentsDto>("search_vault", { query }),
  createFolder: (parentId: string | null, name: string) =>
    invoke<VaultFolderDto>("create_folder", { parentId, name }),
  renameFolder: (folderId: string, newName: string) =>
    invoke<VaultFolderDto>("rename_folder", { folderId, newName }),
  deleteFolder: (folderId: string) =>
    invoke<void>("delete_folder", { folderId }),
  uploadFiles: (paths: string[], targetFolderId: string) =>
    invoke<VaultFileDto[]>("upload_files", { paths, targetFolderId }),
  downloadFile: (fileId: string) =>
    invoke<DownloadResultDto>("download_file", { fileId }),
  moveFile: (fileId: string, targetFolderId: string) =>
    invoke<MoveFileResultDto>("move_file", { fileId, targetFolderId }),
  deleteFile: (fileId: string) => invoke<void>("delete_file", { fileId }),
  getThumbnailDataUrl: (fileId: string) =>
    invoke<string | null>("get_thumbnail_data_url", { fileId }),
  prepareMediaPreview: (fileId: string) =>
    invoke<PreparedMediaDto>("prepare_media_preview", { fileId }),
  cancelMediaPreview: (fileId: string) =>
    invoke<void>("cancel_media_preview", { fileId }),
  closeMediaPreview: (previewId: string) =>
    invoke<void>("close_media_preview", { previewId }),
  openFileWithSystem: (fileId: string) =>
    invoke<OpenWithResultDto>("open_file_with_system", { fileId }),

  listBackupRules: () => invoke<BackupRuleDto[]>("list_backup_rules"),
  addBackupRule: (
    path: string,
    targetFolderId: string,
    includeVideos: boolean,
  ) =>
    invoke<BackupRuleDto>("add_backup_rule", {
      path,
      targetFolderId,
      includeVideos,
    }),
  toggleBackupRule: (ruleId: string, enabled: boolean) =>
    invoke<BackupRuleDto>("toggle_backup_rule", { ruleId, enabled }),
  deleteBackupRule: (ruleId: string) =>
    invoke<void>("delete_backup_rule", { ruleId }),
  runBackupRulesNow: () => invoke<RuleBackupResultDto>("run_backup_rules_now"),
  runLocalReconciliation: (directory: string) =>
    invoke<ReconciliationResultDto>("run_local_reconciliation", { directory }),

  listConnectedDevices: (refresh = false) =>
    invoke<DeviceProfileDto[]>("list_connected_devices", { refresh }),
  removeConnectedDevice: (deviceId: string) =>
    invoke<void>("remove_connected_device", { deviceId }),
  updateSettings: (settings: {
    downloadDir?: string;
    themeMode?: ThemeMode;
    friendlyName?: string;
    minimizeToTray?: boolean;
    notificationsEnabled?: boolean;
    syncIntervalHours?: number;
  }) => invoke<SettingsDto>("update_settings", settings),
  rotatePassphrase: (currentPassphrase: string, newPassphrase: string) =>
    invoke<void>("rotate_passphrase", { currentPassphrase, newPassphrase }),
  rebuildLocalIndex: () => invoke<SyncCycleResultDto>("rebuild_local_index"),
  generateMissingThumbnails: () =>
    invoke<ThumbnailBackfillProgressDto>("generate_missing_thumbnails"),
  cancelThumbnailBackfill: () => invoke<void>("cancel_thumbnail_backfill"),
  getThumbnailCacheStats: () =>
    invoke<ThumbCacheStatsDto>("get_thumbnail_cache_stats"),
  clearThumbnailCache: () =>
    invoke<ThumbCacheClearDto>("clear_thumbnail_cache"),
  getRedactedUsageReport: () => invoke<string>("get_redacted_usage_report"),
  saveRedactedUsageReport: (path: string) =>
    invoke<void>("save_redacted_usage_report", { path }),
  openExternalUrl: (url: string) => invoke<void>("open_external_url", { url }),

  pickSaveReportPath: async (): Promise<string | null> => {
    const selected = await save({
      defaultPath: "ciphersilo-usage-report.txt",
      filters: [{ name: "Text Report", extensions: ["txt"] }],
      title: "Save Redacted Usage Report",
    });
    return selected ?? null;
  },

  pickFiles: async (): Promise<string[]> => {
    const selected = await open({
      multiple: true,
      directory: false,
      title: "Select files to encrypt and upload",
    });
    if (!selected) return [];
    return Array.isArray(selected) ? selected : [selected];
  },

  pickDirectory: async (title = "Select folder"): Promise<string | null> => {
    const selected = await open({
      multiple: false,
      directory: true,
      title,
    });
    if (!selected || Array.isArray(selected)) return null;
    return selected;
  },
};
