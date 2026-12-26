import type { DeviceProfileDto } from "./ipc";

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
