import { describe, expect, it } from "vitest";
import {
  buildFolderTree,
  classifyMedia,
  defaultLocalFolderPlaceholder,
  formatBytes,
  formatCompactRelativeActivity,
  formatPresenceState,
  formatShortDeviceId,
  getFolderPath,
  sortConnectedDevices,
} from "./helpers";
import type { DeviceProfileDto, VaultFolderDto } from "./ipc";

describe("classifyMedia", () => {
  it("classifies by MIME type first", () => {
    expect(classifyMedia("image/webp", "blob.bin")).toBe("Photos");
    expect(classifyMedia("video/mp4", "clip.unknown")).toBe("Videos");
    expect(classifyMedia("audio/flac", "track.dat")).toBe("Audio");
  });

  it("falls back to file extension for generic MIME types", () => {
    expect(classifyMedia("application/octet-stream", "IMG_001.HEIC")).toBe(
      "Photos",
    );
    expect(classifyMedia("application/octet-stream", "movie.mkv")).toBe(
      "Videos",
    );
    expect(classifyMedia("application/octet-stream", "podcast.m4a")).toBe(
      "Audio",
    );
    expect(classifyMedia("application/pdf", "statement.pdf")).toBe("Files");
    expect(classifyMedia("", "README")).toBe("Files");
  });
});

describe("sortConnectedDevices", () => {
  const makeDevice = (
    deviceId: string,
    lastSyncEpochMs: number,
  ): DeviceProfileDto => ({
    deviceId,
    friendlyName: deviceId,
    appVersion: "0.1.0",
    lastSyncEpochMs,
    totalClassAOps: 0,
    totalClassBOps: 0,
    totalBytesUp: 0,
    totalBytesDown: 0,
    platform: "Linux",
    firstConnectedAtEpochMs: 1000,
  });

  it("pins local device first, then sorts by lastSync desc and deviceId asc", () => {
    const devices = [
      makeDevice("dev-b", 5000),
      makeDevice("dev-local", 100),
      makeDevice("dev-a", 5000),
      makeDevice("dev-c", 9000),
    ];
    const sorted = sortConnectedDevices(devices, "dev-local");
    expect(sorted.map((d) => d.deviceId)).toEqual([
      "dev-local",
      "dev-c",
      "dev-a",
      "dev-b",
    ]);
  });
});

describe("formatShortDeviceId", () => {
  it("returns last 4 chars for long IDs and full string for short IDs", () => {
    expect(formatShortDeviceId("550e8400-e29b-41d4-a716-44665544abcd")).toBe(
      "abcd",
    );
    expect(formatShortDeviceId("xy")).toBe("xy");
  });
});

describe("formatCompactRelativeActivity", () => {
  const now = 1_800_000_000_000;

  it("formats compact intervals accurately", () => {
    expect(formatCompactRelativeActivity(0, now)).toBe("Never");
    expect(formatCompactRelativeActivity(now - 20_000, now)).toBe("Just now");
    expect(formatCompactRelativeActivity(now - 5 * 60_000, now)).toBe("5m ago");
    expect(formatCompactRelativeActivity(now - 3 * 3600_000, now)).toBe(
      "3h ago",
    );
    expect(formatCompactRelativeActivity(now - 4 * 86_400_000, now)).toBe(
      "4d ago",
    );
    expect(formatCompactRelativeActivity(now - 65 * 86_400_000, now)).toBe(
      "2mo ago",
    );
  });
});

describe("formatBytes", () => {
  it("formats byte sizes cleanly", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(1024)).toBe("1.00 KiB");
    expect(formatBytes(5 * 1024 * 1024)).toBe("5.00 MiB");
    expect(formatBytes(2 * 1024 * 1024 * 1024)).toBe("2.00 GiB");
  });
});

describe("formatPresenceState", () => {
  it("maps known states and falls back cleanly", () => {
    expect(formatPresenceState("LocalAndBackedUp")).toEqual({
      label: "Locally saved",
      tone: "saved",
    });
    expect(formatPresenceState("CloudOnly")).toEqual({
      label: "Cloud only",
      tone: "cloud",
    });
    expect(formatPresenceState("PendingUpload")).toEqual({
      label: "Pending upload",
      tone: "pending",
    });
    expect(formatPresenceState("Conflict")).toEqual({
      label: "Conflict",
      tone: "conflict",
    });
    expect(formatPresenceState("UnknownState")).toEqual({
      label: "UnknownState",
      tone: "cloud",
    });
  });
});

describe("buildFolderTree and getFolderPath", () => {
  const makeFolder = (
    folderId: string,
    name: string,
    parentId: string | null,
    isMainRoot = false,
  ): VaultFolderDto => ({
    folderId,
    parentId,
    name,
    isMainRoot,
    createdAtEpochMs: 1000,
    updatedAtEpochMs: 2000,
  });

  it("orders Main root first, nests children alphabetically, and handles tie-breaking", () => {
    const folders: VaultFolderDto[] = [
      makeFolder("sub-b", "Beta", "docs"),
      makeFolder("photos", "photos", "main-root"),
      makeFolder("docs", "Documents", "main-root"),
      makeFolder("sub-a2", "alpha", "docs"),
      makeFolder("sub-a1", "Alpha", "docs"),
      makeFolder("other-root", "Archive", null),
      makeFolder("main-root", "Main", null, true),
    ];

    const tree = buildFolderTree(folders);
    expect(
      tree.map((e) => ({ id: e.folder.folderId, depth: e.depth, path: e.fullPath })),
    ).toEqual([
      { id: "main-root", depth: 0, path: "Main" },
      { id: "docs", depth: 1, path: "Main / Documents" },
      { id: "sub-a1", depth: 2, path: "Main / Documents / Alpha" },
      { id: "sub-a2", depth: 2, path: "Main / Documents / alpha" },
      { id: "sub-b", depth: 2, path: "Main / Documents / Beta" },
      { id: "photos", depth: 1, path: "Main / photos" },
      { id: "other-root", depth: 0, path: "Archive" },
    ]);

    expect(getFolderPath("sub-b", folders)).toBe("Main / Documents / Beta");
    expect(getFolderPath("main-root", folders)).toBe("Main");
    expect(getFolderPath(null, folders)).toBe("Main");
    expect(getFolderPath(undefined, folders)).toBe("Main");
    expect(getFolderPath("missing", folders)).toBe("Main");
  });

  it("appends unreachable orphans and guards against cycles", () => {
    const folders: VaultFolderDto[] = [
      makeFolder("main-root", "Main", null, true),
      makeFolder("orphan", "Orphan", "missing-parent"),
      makeFolder("orphan-child", "Child", "orphan"),
      makeFolder("cyc-a", "CycleA", "cyc-b"),
      makeFolder("cyc-b", "CycleB", "cyc-a"),
    ];

    const tree = buildFolderTree(folders);
    expect(tree.map((e) => ({ id: e.folder.folderId, depth: e.depth }))).toEqual([
      { id: "main-root", depth: 0 },
      { id: "orphan", depth: 0 },
      { id: "orphan-child", depth: 1 },
      { id: "cyc-a", depth: 0 },
      { id: "cyc-b", depth: 1 },
    ]);

    expect(getFolderPath("cyc-a", folders)).toBe("CycleB / CycleA");
    expect(getFolderPath("orphan-child", folders)).toBe("Orphan / Child");
  });
});

describe("defaultLocalFolderPlaceholder", () => {
  it("returns Windows or POSIX placeholder based on platform", () => {
    expect(defaultLocalFolderPlaceholder("Windows")).toBe(
      "C:\\Users\\you\\Pictures",
    );
    expect(defaultLocalFolderPlaceholder("windows")).toBe(
      "C:\\Users\\you\\Pictures",
    );
    expect(defaultLocalFolderPlaceholder("Linux")).toBe("~/Pictures");
    expect(defaultLocalFolderPlaceholder("macOS")).toBe("~/Pictures");
    expect(defaultLocalFolderPlaceholder(undefined)).toBe("~/Pictures");
  });
});
