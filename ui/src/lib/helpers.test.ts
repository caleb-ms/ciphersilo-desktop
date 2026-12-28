import { describe, expect, it } from "vitest";
import {
  AWS_S3_REGIONS,
  buildAwsIamPolicyJson,
  buildAwsS3Endpoint,
  buildCloudflareR2Endpoint,
  buildFolderTree,
  canPreviewInApp,
  classifyMedia,
  defaultLocalFolderPlaceholder,
  deriveBackblazeRegion,
  formatBytes,
  formatCompactRelativeActivity,
  formatMediaDuration,
  formatNextScheduledSync,
  formatPresenceState,
  formatProviderName,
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

describe("deriveBackblazeRegion", () => {
  it("parses valid Backblaze B2 HTTPS endpoints case-insensitively", () => {
    expect(deriveBackblazeRegion("https://s3.us-west-004.backblazeb2.com")).toBe(
      "us-west-004",
    );
    expect(
      deriveBackblazeRegion(
        "  HTTPS://S3.EU-CENTRAL-003.BACKBLAZEB2.COM:443/some/path  ",
      ),
    ).toBe("eu-central-003");
    expect(deriveBackblazeRegion("https://s3.us-east-005.backblazeb2.com/")).toBe(
      "us-east-005",
    );
  });

  it("rejects invalid, non-HTTPS, or multi-label endpoints", () => {
    expect(deriveBackblazeRegion("")).toBeNull();
    expect(deriveBackblazeRegion("   ")).toBeNull();
    expect(deriveBackblazeRegion("http://s3.us-west-004.backblazeb2.com")).toBeNull();
    expect(deriveBackblazeRegion("https://s3..backblazeb2.com")).toBeNull();
    expect(
      deriveBackblazeRegion("https://s3.us.west.backblazeb2.com"),
    ).toBeNull();
    expect(deriveBackblazeRegion("https://s3.us-east-1.amazonaws.com")).toBeNull();
    expect(deriveBackblazeRegion("not a url")).toBeNull();
  });
});

describe("endpoint builders and AWS_S3_REGIONS", () => {
  it("builds Cloudflare R2 endpoints when account ID is non-empty", () => {
    expect(buildCloudflareR2Endpoint("  abc123  ")).toBe(
      "https://abc123.r2.cloudflarestorage.com",
    );
    expect(buildCloudflareR2Endpoint("   ")).toBe("");
  });

  it("builds AWS S3 endpoints when region is non-empty", () => {
    expect(buildAwsS3Endpoint("  eu-central-1 ")).toBe(
      "https://s3.eu-central-1.amazonaws.com",
    );
    expect(buildAwsS3Endpoint("")).toBe("");
  });

  it("includes expected common AWS S3 regions", () => {
    const codes = AWS_S3_REGIONS.map((r) => r.code);
    expect(codes).toEqual([
      "us-east-1",
      "us-east-2",
      "us-west-1",
      "us-west-2",
      "eu-west-1",
      "eu-west-2",
      "eu-west-3",
      "eu-central-1",
      "eu-north-1",
      "ap-south-1",
      "ap-southeast-1",
      "ap-southeast-2",
      "ap-northeast-1",
      "ap-northeast-2",
      "ca-central-1",
      "sa-east-1",
    ]);
  });
});

describe("buildAwsIamPolicyJson", () => {
  it("generates a valid minimal bucket-scoped policy", () => {
    const parsed = JSON.parse(buildAwsIamPolicyJson(" my-vault-bucket "));
    expect(parsed.Version).toBe("2012-10-17");
    expect(parsed.Statement).toEqual([
      {
        Effect: "Allow",
        Action: ["s3:ListBucket"],
        Resource: "arn:aws:s3:::my-vault-bucket",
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
        Resource: "arn:aws:s3:::my-vault-bucket/*",
      },
    ]);
  });

  it("falls back to placeholder bucket name when blank", () => {
    const parsed = JSON.parse(buildAwsIamPolicyJson("   "));
    expect(parsed.Statement[0].Resource).toBe("arn:aws:s3:::your-bucket-name");
    expect(parsed.Statement[1].Resource).toBe("arn:aws:s3:::your-bucket-name/*");
  });
});

describe("formatProviderName", () => {
  it("maps known presets and falls back cleanly", () => {
    expect(formatProviderName("CloudflareR2")).toBe("Cloudflare R2");
    expect(formatProviderName("BackblazeB2")).toBe("Backblaze B2");
    expect(formatProviderName("AwsS3")).toBe("AWS S3");
    expect(formatProviderName("CustomS3")).toBe("Custom S3");
    expect(formatProviderName(null)).toBe("S3 Storage");
    expect(formatProviderName(undefined)).toBe("S3 Storage");
  });
});

describe("formatNextScheduledSync", () => {
  const now = 1_800_000_000_000;

  it("handles manual, pending, due, sub-minute, minutes, and hours", () => {
    expect(formatNextScheduledSync(now, 0, now)).toBe("Manual only");
    expect(formatNextScheduledSync(null, 6, now)).toBe("Pending first sync");
    expect(formatNextScheduledSync(0, 6, now)).toBe("Pending first sync");
    expect(formatNextScheduledSync(now - 7 * 3_600_000, 6, now)).toBe(
      "Due shortly",
    );
    expect(formatNextScheduledSync(now - 6 * 3_600_000, 6, now)).toBe(
      "Due shortly",
    );
    expect(
      formatNextScheduledSync(now - 6 * 3_600_000 + 30_000, 6, now),
    ).toBe("~<1m");
    expect(
      formatNextScheduledSync(now - 6 * 3_600_000 + 15 * 60_000, 6, now),
    ).toBe("~15m");
    expect(
      formatNextScheduledSync(now - 2 * 3_600_000, 6, now),
    ).toBe("~4h");
    expect(
      formatNextScheduledSync(now - 4.5 * 3_600_000, 6, now),
    ).toBe("~1h 30m");
  });
});

describe("canPreviewInApp", () => {
  it("allows safe raster images, video/*, and audio/* MIME types", () => {
    expect(canPreviewInApp("image/jpeg", "photo.jpg")).toBe("image");
    expect(canPreviewInApp("image/jpg", "photo.jpeg")).toBe("image");
    expect(canPreviewInApp("image/png; charset=utf-8", "shot.png")).toBe("image");
    expect(canPreviewInApp("image/webp", "pic.bin")).toBe("image");
    expect(canPreviewInApp("image/gif", "anim.gif")).toBe("image");
    expect(canPreviewInApp("image/bmp", "bitmap.bmp")).toBe("image");
    expect(canPreviewInApp("image/avif", "modern.avif")).toBe("image");
    expect(canPreviewInApp("image/tiff", "scan.tif")).toBe("image");
    expect(canPreviewInApp("video/mp4", "clip.mp4")).toBe("video");
    expect(canPreviewInApp("video/webm", "clip.unknown")).toBe("video");
    expect(canPreviewInApp("audio/mpeg", "song.mp3")).toBe("audio");
    expect(canPreviewInApp("audio/flac", "lossless.dat")).toBe("audio");
  });

  it("falls back to safe extensions for generic octet-stream or empty MIME types", () => {
    expect(canPreviewInApp("application/octet-stream", "IMG.JPG")).toBe("image");
    expect(canPreviewInApp("binary/octet-stream", "photo.tiff")).toBe("image");
    expect(canPreviewInApp("", "poster.avif")).toBe("image");
    expect(canPreviewInApp("application/octet-stream", "movie.mp4")).toBe("video");
    expect(canPreviewInApp("application/octet-stream", "clip.mov")).toBe("video");
    expect(canPreviewInApp("", "clip.ogv")).toBe("video");
    expect(canPreviewInApp("application/octet-stream", "podcast.m4a")).toBe("audio");
    expect(canPreviewInApp("binary/octet-stream", "voice.opus")).toBe("audio");
    expect(canPreviewInApp("", "README")).toBeNull();
    expect(canPreviewInApp("application/octet-stream", "archive.zip")).toBeNull();
  });

  it("strictly rejects SVG, HTML, XHTML, PDF, Office docs, and scripts", () => {
    expect(canPreviewInApp("image/svg+xml", "vector.svg")).toBeNull();
    expect(canPreviewInApp("image/png", "disguised.svg")).toBeNull();
    expect(canPreviewInApp("image/svg+xml", "vector.svgz")).toBeNull();
    expect(canPreviewInApp("text/html", "index.html")).toBeNull();
    expect(canPreviewInApp("text/html", "page.htm")).toBeNull();
    expect(canPreviewInApp("application/xhtml+xml", "page.xhtml")).toBeNull();
    expect(canPreviewInApp("application/xml", "data.xml")).toBeNull();
    expect(canPreviewInApp("application/pdf", "doc.pdf")).toBeNull();
    expect(canPreviewInApp("image/jpeg", "fake.pdf")).toBeNull();
    expect(canPreviewInApp("application/msword", "legacy.doc")).toBeNull();
    expect(
      canPreviewInApp(
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "report.docx",
      ),
    ).toBeNull();
    expect(canPreviewInApp("application/vnd.ms-powerpoint", "deck.ppt")).toBeNull();
    expect(
      canPreviewInApp(
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "deck.pptx",
      ),
    ).toBeNull();
    expect(canPreviewInApp("application/vnd.ms-excel", "sheet.xls")).toBeNull();
    expect(
      canPreviewInApp(
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "sheet.xlsx",
      ),
    ).toBeNull();
    expect(canPreviewInApp("video/mp4", "script.js")).toBeNull();
    expect(canPreviewInApp("video/", "empty-subtype.mp4")).toBeNull();
    expect(canPreviewInApp("audio/bad subtype", "bad.mp3")).toBeNull();
  });
});

describe("formatMediaDuration", () => {
  it("returns 0:00 for invalid, negative, NaN, or infinite inputs", () => {
    expect(formatMediaDuration(Number.NaN)).toBe("0:00");
    expect(formatMediaDuration(Number.POSITIVE_INFINITY)).toBe("0:00");
    expect(formatMediaDuration(Number.NEGATIVE_INFINITY)).toBe("0:00");
    expect(formatMediaDuration(-5)).toBe("0:00");
    expect(formatMediaDuration(0)).toBe("0:00");
  });

  it("formats M:SS under 1 hour and H:MM:SS for 1 hour or longer", () => {
    expect(formatMediaDuration(9.9)).toBe("0:09");
    expect(formatMediaDuration(65)).toBe("1:05");
    expect(formatMediaDuration(3599)).toBe("59:59");
    expect(formatMediaDuration(3600)).toBe("1:00:00");
    expect(formatMediaDuration(3661)).toBe("1:01:01");
    expect(formatMediaDuration(12 * 3600 + 34 * 60 + 5)).toBe("12:34:05");
  });
});
