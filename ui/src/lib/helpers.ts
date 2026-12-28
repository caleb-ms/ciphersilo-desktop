import type { DeviceProfileDto, ProviderPreset, VaultFolderDto } from "./ipc";

export type MediaFilter = "All" | "Photos" | "Videos" | "Audio" | "Files";
export type PreviewMediaKind = "image" | "video" | "audio";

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

const UNSAFE_PREVIEW_EXTS = new Set([
  "svg",
  "svgz",
  "html",
  "htm",
  "xhtml",
  "xml",
  "pdf",
  "doc",
  "docx",
  "ppt",
  "pptx",
  "xls",
  "xlsx",
  "js",
  "mjs",
  "cjs",
  "css",
]);

const SAFE_PREVIEW_IMAGE_MIMES = new Set([
  "image/jpeg",
  "image/jpg",
  "image/png",
  "image/webp",
  "image/gif",
  "image/bmp",
  "image/avif",
  "image/tiff",
]);

const SAFE_PREVIEW_IMAGE_EXTS = new Set([
  "jpg",
  "jpeg",
  "png",
  "webp",
  "gif",
  "bmp",
  "avif",
  "tiff",
  "tif",
]);

const SAFE_PREVIEW_VIDEO_EXTS = new Set(["mp4", "m4v", "webm", "mov", "ogv"]);

const SAFE_PREVIEW_AUDIO_EXTS = new Set([
  "mp3",
  "wav",
  "flac",
  "ogg",
  "oga",
  "m4a",
  "aac",
  "opus",
]);

const MEDIA_SUBTYPE_RE = /^[a-z0-9\-+.]+$/;

function normalizeMimeType(mimeType: string): string {
  return (mimeType.split(";")[0] ?? "").trim().toLowerCase();
}

function getExtension(displayName: string): string {
  const idx = displayName.lastIndexOf(".");
  if (idx < 0 || idx === displayName.length - 1) return "";
  return displayName.slice(idx + 1).toLowerCase();
}

/**
 * Classifies a vault file for safe in-app WebView playback matching backend `webview_media_kind`.
 * Strictly rejects active/document types such as SVG, HTML, XHTML, PDF, and Office documents.
 */
export function canPreviewInApp(
  mimeType: string,
  displayName: string,
): PreviewMediaKind | null {
  const ext = getExtension(displayName);
  if (ext && UNSAFE_PREVIEW_EXTS.has(ext)) {
    return null;
  }

  const normalized = normalizeMimeType(mimeType);
  if (SAFE_PREVIEW_IMAGE_MIMES.has(normalized)) {
    return "image";
  }
  if (normalized.startsWith("video/")) {
    const subtype = normalized.slice("video/".length);
    return MEDIA_SUBTYPE_RE.test(subtype) ? "video" : null;
  }
  if (normalized.startsWith("audio/")) {
    const subtype = normalized.slice("audio/".length);
    return MEDIA_SUBTYPE_RE.test(subtype) ? "audio" : null;
  }

  if (
    !normalized ||
    normalized === "application/octet-stream" ||
    normalized === "binary/octet-stream"
  ) {
    if (SAFE_PREVIEW_IMAGE_EXTS.has(ext)) return "image";
    if (SAFE_PREVIEW_VIDEO_EXTS.has(ext)) return "video";
    if (SAFE_PREVIEW_AUDIO_EXTS.has(ext)) return "audio";
  }

  return null;
}

/**
 * Formats media playback duration as `M:SS` under 1 hour and `H:MM:SS` for 1 hour or longer.
 * Returns `"0:00"` for invalid, negative, NaN, or infinite values.
 */
export function formatMediaDuration(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return "0:00";
  const total = Math.floor(seconds);
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const secs = total % 60;
  const paddedSecs = String(secs).padStart(2, "0");
  if (hours > 0) {
    return `${hours}:${String(minutes).padStart(2, "0")}:${paddedSecs}`;
  }
  return `${minutes}:${paddedSecs}`;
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

export const AWS_S3_REGIONS: { code: string; label: string }[] = [
  { code: "us-east-1", label: "US East (N. Virginia)" },
  { code: "us-east-2", label: "US East (Ohio)" },
  { code: "us-west-1", label: "US West (N. California)" },
  { code: "us-west-2", label: "US West (Oregon)" },
  { code: "eu-west-1", label: "Europe (Ireland)" },
  { code: "eu-west-2", label: "Europe (London)" },
  { code: "eu-west-3", label: "Europe (Paris)" },
  { code: "eu-central-1", label: "Europe (Frankfurt)" },
  { code: "eu-north-1", label: "Europe (Stockholm)" },
  { code: "ap-south-1", label: "Asia Pacific (Mumbai)" },
  { code: "ap-southeast-1", label: "Asia Pacific (Singapore)" },
  { code: "ap-southeast-2", label: "Asia Pacific (Sydney)" },
  { code: "ap-northeast-1", label: "Asia Pacific (Tokyo)" },
  { code: "ap-northeast-2", label: "Asia Pacific (Seoul)" },
  { code: "ca-central-1", label: "Canada (Central)" },
  { code: "sa-east-1", label: "South America (São Paulo)" },
];

/**
 * Parses a Backblaze B2 S3-compatible endpoint URL (`https://s3.<region>.backblazeb2.com`)
 * and returns the lowercase region string, or `null` if invalid.
 */
export function deriveBackblazeRegion(endpointUrl: string): string | null {
  const trimmed = endpointUrl.trim();
  if (!trimmed) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:") return null;
  const host = parsed.hostname.toLowerCase();
  const match = /^s3\.([a-z0-9-]+)\.backblazeb2\.com$/.exec(host);
  if (!match) return null;
  const region = match[1];
  return region.length > 0 && !region.includes(".") ? region : null;
}

/**
 * Builds the Cloudflare R2 S3-compatible endpoint URL for an Account ID.
 */
export function buildCloudflareR2Endpoint(accountId: string): string {
  const trimmed = accountId.trim();
  return trimmed ? `https://${trimmed}.r2.cloudflarestorage.com` : "";
}

/**
 * Builds the standard AWS S3 regional endpoint URL.
 */
export function buildAwsS3Endpoint(region: string): string {
  const trimmed = region.trim();
  return trimmed ? `https://s3.${trimmed}.amazonaws.com` : "";
}

/**
 * Generates a minimal bucket-scoped AWS IAM policy JSON for CipherSilo.
 */
export function buildAwsIamPolicyJson(bucketName: string): string {
  const bucket = bucketName.trim() || "your-bucket-name";
  return JSON.stringify(
    {
      Version: "2012-10-17",
      Statement: [
        {
          Effect: "Allow",
          Action: ["s3:ListBucket"],
          Resource: `arn:aws:s3:::${bucket}`,
        },
        {
          Effect: "Allow",
          Action: [
            "s3:GetObject",
            "s3:PutObject",
            "s3:DeleteObject",
            "s3:ListMultipartUploadParts",
            "s3:AbortMultipartUpload",
          ],
          Resource: `arn:aws:s3:::${bucket}/*`,
        },
      ],
    },
    null,
    2,
  );
}

/**
 * Returns a human-readable display name for a storage provider preset.
 */
export function formatProviderName(preset?: ProviderPreset | null): string {
  switch (preset) {
    case "CloudflareR2":
      return "Cloudflare R2";
    case "BackblazeB2":
      return "Backblaze B2";
    case "AwsS3":
      return "AWS S3";
    case "CustomS3":
      return "Custom S3";
    default:
      return "S3 Storage";
  }
}

/**
 * Formats the time remaining until the next scheduled background sync.
 */
export function formatNextScheduledSync(
  lastSyncEpochMs: number | null,
  intervalHours: number,
  nowEpochMs: number = Date.now(),
): string {
  if (intervalHours === 0) return "Manual only";
  if (!lastSyncEpochMs || lastSyncEpochMs <= 0) {
    return "Pending first sync";
  }
  const remainingMs = lastSyncEpochMs + intervalHours * 3_600_000 - nowEpochMs;
  if (remainingMs <= 0) return "Due shortly";
  if (remainingMs < 60_000) return "~<1m";
  if (remainingMs < 3_600_000) {
    return `~${Math.ceil(remainingMs / 60_000)}m`;
  }
  const totalMinutes = Math.round(remainingMs / 60_000);
  const hours = Math.floor(totalMinutes / 60);
  const minutes = totalMinutes % 60;
  return minutes === 0 ? `~${hours}h` : `~${hours}h ${minutes}m`;
}
