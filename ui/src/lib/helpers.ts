import type { DeviceProfileDto, VaultFolderDto } from "./ipc";

export type MediaFilter = "All" | "Photos" | "Videos" | "Audio" | "Files";

const PHOTO_EXTS = new Set([
  "jpg",
  "jpeg",
  "png",
  "webp",
  "gif",
  "heic",
  "heif",
  "bmp",
  "avif",
  "svg",
  "tif",
  "tiff",
]);

const VIDEO_EXTS = new Set([
  "mp4",
  "mov",
  "webm",
  "mkv",
  "avi",
  "m4v",
  "3gp",
  "wmv",
  "flv",
  "ts",
]);

const AUDIO_EXTS = new Set([
  "mp3",
  "wav",
  "flac",
  "ogg",
  "opus",
  "m4a",
  "aac",
  "wma",
]);

function getExtension(displayName: string): string {
  const idx = displayName.lastIndexOf(".");
  if (idx < 0 || idx === displayName.length - 1) return "";
  return displayName.slice(idx + 1).toLowerCase();
}

/**
 * Classifies a vault file into a media filter bucket matching Android `VaultMediaFilter.kt`.
 */
export function classifyMedia(
  mimeType: string,
  displayName: string,
): Exclude<MediaFilter, "All"> {
  const mime = mimeType.trim().toLowerCase();
  if (mime.startsWith("image/")) return "Photos";
  if (mime.startsWith("video/")) return "Videos";
  if (mime.startsWith("audio/")) return "Audio";

  const ext = getExtension(displayName);
  if (PHOTO_EXTS.has(ext)) return "Photos";
  if (VIDEO_EXTS.has(ext)) return "Videos";
  if (AUDIO_EXTS.has(ext)) return "Audio";
  return "Files";
}

/**
 * Sorts connected devices matching Android `ConnectedDevicesHelpers.kt`:
 * current device pinned first, then `lastSyncEpochMs` descending, then `deviceId` ascending.
 */
export function sortConnectedDevices(
  devices: DeviceProfileDto[],
  localDeviceId: string,
): DeviceProfileDto[] {
  return [...devices].sort((a, b) => {
    const aLocal = a.deviceId === localDeviceId;
    const bLocal = b.deviceId === localDeviceId;
    if (aLocal !== bLocal) return aLocal ? -1 : 1;
    if (a.lastSyncEpochMs !== b.lastSyncEpochMs) {
      return b.lastSyncEpochMs - a.lastSyncEpochMs;
    }
    return a.deviceId.localeCompare(b.deviceId);
  });
}

/**
 * Returns a short 4-character suffix for displaying a device ID compactly.
 */
export function formatShortDeviceId(deviceId: string): string {
  const cleaned = deviceId.trim();
  if (cleaned.length <= 4) return cleaned;
  return cleaned.slice(-4);
}

/**
 * Formats a compact relative activity timestamp (e.g., "Just now", "5m ago", "2h ago", "3d ago").
 */
export function formatCompactRelativeActivity(
  epochMs: number,
  nowEpochMs: number = Date.now(),
): string {
  if (!epochMs || epochMs <= 0) return "Never";
  const diffSec = Math.max(0, Math.floor((nowEpochMs - epochMs) / 1000));
  if (diffSec < 60) return "Just now";
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDays = Math.floor(diffHr / 24);
  if (diffDays < 30) return `${diffDays}d ago`;
  const diffMonths = Math.floor(diffDays / 30);
  if (diffMonths < 12) return `${diffMonths}mo ago`;
  const diffYears = Math.floor(diffDays / 365);
  return `${diffYears}y ago`;
}

/**
 * Formats a byte count using binary IEC units (B, KiB, MiB, GiB, TiB).
 */
export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  const idx = Math.min(
    Math.floor(Math.log(bytes) / Math.log(1024)),
    units.length - 1,
  );
  const value = bytes / 1024 ** idx;
  return idx === 0
    ? `${Math.round(value)} B`
    : `${value.toFixed(value >= 100 ? 0 : value >= 10 ? 1 : 2)} ${units[idx]}`;
}

/**
 * Formats an epoch millisecond timestamp as a locale-aware date/time string.
 */
export function formatDateTime(epochMs: number): string {
  if (!epochMs || epochMs <= 0) return "—";
  return new Date(epochMs).toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function errorMessage(err: unknown): string {
  if (typeof err === "string") return err;
  if (err instanceof Error) return err.message;
  return "An unexpected error occurred.";
}

export function formatPresenceState(state: string): {
  label: string;
  tone: "saved" | "cloud" | "pending" | "conflict";
} {
  switch (state) {
    case "LocalAndBackedUp":
      return { label: "Locally saved", tone: "saved" };
    case "CloudOnly":
      return { label: "Cloud only", tone: "cloud" };
    case "PendingUpload":
      return { label: "Pending upload", tone: "pending" };
    case "Conflict":
      return { label: "Conflict", tone: "conflict" };
    default:
      return { label: state, tone: "cloud" };
  }
}

export interface FolderTreeEntry {
  folder: VaultFolderDto;
  depth: number;
  fullPath: string;
}

function compareFolders(a: VaultFolderDto, b: VaultFolderDto): number {
  if (a.isMainRoot !== b.isMainRoot) return a.isMainRoot ? -1 : 1;
  const nameCmp = a.name.toLowerCase().localeCompare(b.name.toLowerCase());
  if (nameCmp !== 0) return nameCmp;
  return a.folderId.localeCompare(b.folderId);
}

/**
 * Builds a deterministic, cycle-safe DFS folder tree ordering `isMainRoot` first,
 * then alphabetical case-insensitive siblings (tie-breaking on `folderId`).
 * Any unreachable orphan folders are appended at depth 0 along with their descendants.
 */
export function buildFolderTree(folders: VaultFolderDto[]): FolderTreeEntry[] {
  const childrenByParent = new Map<string, VaultFolderDto[]>();
  const roots: VaultFolderDto[] = [];

  for (const folder of folders) {
    if (folder.isMainRoot || folder.parentId === null) {
      roots.push(folder);
    } else {
      const list = childrenByParent.get(folder.parentId);
      if (list) {
        list.push(folder);
      } else {
        childrenByParent.set(folder.parentId, [folder]);
      }
    }
  }

  roots.sort(compareFolders);
  for (const list of childrenByParent.values()) {
    list.sort(compareFolders);
  }

  const visited = new Set<string>();
  const result: FolderTreeEntry[] = [];

  const visit = (folder: VaultFolderDto, depth: number, parentPath: string) => {
    if (visited.has(folder.folderId)) return;
    visited.add(folder.folderId);
    const fullPath = parentPath ? `${parentPath} / ${folder.name}` : folder.name;
    result.push({ folder, depth, fullPath });
    const children = childrenByParent.get(folder.folderId);
    if (children) {
      for (const child of children) {
        visit(child, depth + 1, fullPath);
      }
    }
  };

  for (const root of roots) {
    visit(root, 0, "");
  }

  // Prefer true orphan roots (whose parentId does not exist) before cycle nodes
  // so descendants remain nested under their orphan parent.
  const knownIds = new Set(folders.map((f) => f.folderId));
  const orphanRoots = folders
    .filter(
      (f) => !visited.has(f.folderId) && f.parentId !== null && !knownIds.has(f.parentId),
    )
    .sort(compareFolders);
  for (const orphan of orphanRoots) {
    visit(orphan, 0, "");
  }

  const remaining = folders
    .filter((f) => !visited.has(f.folderId))
    .sort(compareFolders);
  for (const node of remaining) {
    visit(node, 0, "");
  }

  return result;
}

/**
 * Resolves a folder ID to its `" / "`-joined display path, guarded against cycles.
 * Returns `"Main"` when `folderId` is null, undefined, or missing.
 */
export function getFolderPath(
  folderId: string | null | undefined,
  folders: VaultFolderDto[],
): string {
  if (!folderId) return "Main";
  const byId = new Map(folders.map((f) => [f.folderId, f]));
  let cursor = byId.get(folderId);
  if (!cursor) return "Main";

  const seen = new Set<string>();
  const segments: string[] = [];
  while (cursor && !seen.has(cursor.folderId)) {
    seen.add(cursor.folderId);
    segments.unshift(cursor.name);
    cursor = cursor.parentId ? byId.get(cursor.parentId) : undefined;
  }
  return segments.join(" / ");
}

/**
 * Returns an OS-appropriate example path for the local folder rule input placeholder.
 */
export function defaultLocalFolderPlaceholder(
  platform?: string | null,
): string {
  const normalized = platform?.trim().toLowerCase();
  if (normalized === "windows") {
    return "C:\\Users\\you\\Pictures";
  }
  if (
    !normalized &&
    typeof navigator !== "undefined" &&
    /win/i.test(navigator.userAgent)
  ) {
    return "C:\\Users\\you\\Pictures";
  }
  return "~/Pictures";
}
