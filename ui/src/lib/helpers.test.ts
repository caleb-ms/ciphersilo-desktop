import { describe, expect, it } from "vitest";
import {
  classifyMedia,
  formatBytes,
  formatCompactRelativeActivity,
  formatShortDeviceId,
  sortConnectedDevices,
} from "./helpers";
import type { DeviceProfileDto } from "./ipc";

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
