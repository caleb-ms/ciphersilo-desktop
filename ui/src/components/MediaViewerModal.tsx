import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import {
  AlertCircle,
  ChevronLeft,
  ChevronRight,
  Download,
  ExternalLink,
  Folder,
  FolderInput,
  Info,
  Loader2,
  Maximize2,
  Minus,
  Music,
  Pause,
  Play,
  Plus,
  RotateCcw,
  RotateCw,
  Trash2,
  X,
} from "lucide-react";
import {
  errorMessage,
  formatBytes,
  formatMediaDuration,
} from "../lib/helpers";
import {
  ipc,
  type PreparedMediaDto,
  type PreviewProgressDto,
  type VaultFileDto,
} from "../lib/ipc";

const MIN_ZOOM = 0.25;
const MAX_ZOOM = 5;
const ZOOM_STEP = 0.25;
const PLAYBACK_RATES = [1, 1.25, 1.5, 2] as const;

type ZoomState = "fit" | number;

function clampZoom(value: number): number {
  return Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, Math.round(value * 100) / 100));
}

function isEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  return (
    tag === "INPUT" ||
    tag === "TEXTAREA" ||
    tag === "SELECT" ||
    target.isContentEditable
  );
}

export interface MediaViewerModalProps {
  file: VaultFileDto;
  imageList: VaultFileDto[];
  folderPath: string;
  onSelectFile: (next: VaultFileDto) => void;
  onClose: () => void;
  onDownload: (file: VaultFileDto) => void;
  onMove: (file: VaultFileDto) => void;
  onInfo: (file: VaultFileDto) => void;
  onOpenWith: (file: VaultFileDto) => void;
  onDelete: (file: VaultFileDto) => void;
}

export function MediaViewerModal({
  file,
  imageList,
  folderPath,
  onSelectFile,
  onClose,
  onDownload,
  onMove,
  onInfo,
  onOpenWith,
  onDelete,
}: MediaViewerModalProps) {
  const [prepared, setPrepared] = useState<PreparedMediaDto | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [codecError, setCodecError] = useState(false);
  const [progress, setProgress] = useState<PreviewProgressDto | null>(null);
  const [retryNonce, setRetryNonce] = useState(0);

  // Image state
  const [zoom, setZoom] = useState<ZoomState>("fit");
  const [naturalSize, setNaturalSize] = useState<{ w: number; h: number } | null>(
    null,
  );
  const imageStageRef = useRef<HTMLDivElement | null>(null);

  // Audio state
  const [isPlaying, setIsPlaying] = useState(false);
  const [currentTime, setCurrentTime] = useState(0);
  const [duration, setDuration] = useState(0);
  const [playbackRate, setPlaybackRate] =
    useState<(typeof PLAYBACK_RATES)[number]>(1);

  const videoRef = useRef<HTMLVideoElement | null>(null);
  const audioRef = useRef<HTMLAudioElement | null>(null);
  const activePreviewIdRef = useRef<string | null>(null);
  const inFlightFileIdRef = useRef<string | null>(null);

  const releaseActiveMedia = useCallback(() => {
    const videoEl = videoRef.current;
    if (videoEl) {
      videoEl.pause();
      videoEl.removeAttribute("src");
      videoEl.load();
    }
    const audioEl = audioRef.current;
    if (audioEl) {
      audioEl.pause();
      audioEl.removeAttribute("src");
      audioEl.load();
    }
  }, []);

  const closeActivePreview = useCallback(() => {
    const previewId = activePreviewIdRef.current;
    if (previewId) {
      activePreviewIdRef.current = null;
      void ipc.closeMediaPreview(previewId).catch(() => {});
    }
  }, []);

  // Image gallery navigation indices
  const currentImageIndex = useMemo(
    () => imageList.findIndex((item) => item.fileId === file.fileId),
    [file.fileId, imageList],
  );
  const canNavigateImages =
    prepared?.kind === "image" &&
    imageList.length > 1 &&
    currentImageIndex >= 0;

  const goPrevImage = useCallback(() => {
    if (!canNavigateImages) return;
    const prevIdx = (currentImageIndex - 1 + imageList.length) % imageList.length;
    onSelectFile(imageList[prevIdx]);
  }, [canNavigateImages, currentImageIndex, imageList, onSelectFile]);

  const goNextImage = useCallback(() => {
    if (!canNavigateImages) return;
    const nextIdx = (currentImageIndex + 1) % imageList.length;
    onSelectFile(imageList[nextIdx]);
  }, [canNavigateImages, currentImageIndex, imageList, onSelectFile]);

  const zoomIn = useCallback(() => {
    setZoom((prev) => clampZoom((prev === "fit" ? 1 : prev) + ZOOM_STEP));
  }, []);

  const zoomOut = useCallback(() => {
    setZoom((prev) => clampZoom((prev === "fit" ? 1 : prev) - ZOOM_STEP));
  }, []);

  const zoomResetOne = useCallback(() => {
    setZoom(1);
  }, []);

  const zoomFit = useCallback(() => {
    setZoom("fit");
  }, []);

  const handleCancelPreparation = useCallback(() => {
    const targetFileId = file.fileId;
    if (inFlightFileIdRef.current === targetFileId) {
      inFlightFileIdRef.current = null;
    }
    void ipc.cancelMediaPreview(targetFileId).catch(() => {});
    releaseActiveMedia();
    closeActivePreview();
    onClose();
  }, [closeActivePreview, file.fileId, onClose, releaseActiveMedia]);

  // Prepare preview and clean up strictly on fileId change / unmount.
  useEffect(() => {
    let cancelled = false;
    const targetFileId = file.fileId;

    // Immediately tear down any previous media element and preview registration.
    releaseActiveMedia();
    closeActivePreview();

    setPrepared(null);
    setLoading(true);
    setError(null);
    setCodecError(false);
    setProgress(null);
    setZoom("fit");
    setNaturalSize(null);
    setIsPlaying(false);
    setCurrentTime(0);
    setDuration(0);
    setPlaybackRate(1);

    inFlightFileIdRef.current = targetFileId;

    void ipc
      .prepareMediaPreview(targetFileId)
      .then((res) => {
        if (cancelled) {
          void ipc.closeMediaPreview(res.previewId).catch(() => {});
          return;
        }
        if (inFlightFileIdRef.current === targetFileId) {
          inFlightFileIdRef.current = null;
        }
        activePreviewIdRef.current = res.previewId;
        setPrepared(res);
        setLoading(false);
      })
      .catch((err) => {
        if (cancelled) return;
        if (inFlightFileIdRef.current === targetFileId) {
          inFlightFileIdRef.current = null;
        }
        setError(errorMessage(err));
        setLoading(false);
      });

    return () => {
      cancelled = true;
      releaseActiveMedia();
      if (inFlightFileIdRef.current === targetFileId) {
        inFlightFileIdRef.current = null;
        void ipc.cancelMediaPreview(targetFileId).catch(() => {});
      }
      closeActivePreview();
    };
  }, [closeActivePreview, file.fileId, releaseActiveMedia, retryNonce]);

  // Subscribe to preview decryption progress strictly for the active fileId.
  useEffect(() => {
    let active = true;
    let unlistenFn: (() => void) | null = null;
    const targetFileId = file.fileId;

    void listen<PreviewProgressDto>("ciphersilo://preview-progress", (event) => {
      if (!active) return;
      if (event.payload.fileId !== targetFileId) return;
      setProgress(event.payload);
    }).then((unlisten) => {
      if (!active) {
        unlisten();
      } else {
        unlistenFn = unlisten;
      }
    });

    return () => {
      active = false;
      if (unlistenFn) {
        unlistenFn();
      }
    };
  }, [file.fileId]);

  // Sync audio playback rate whenever it changes.
  useEffect(() => {
    if (audioRef.current) {
      audioRef.current.playbackRate = playbackRate;
    }
  }, [playbackRate, prepared?.url]);

  // Native non-passive wheel listener for smooth image zoom.
  useEffect(() => {
    const stage = imageStageRef.current;
    if (!stage || prepared?.kind !== "image") return;
    const onWheel = (e: WheelEvent) => {
      if (e.deltaY === 0) return;
      e.preventDefault();
      const delta = e.deltaY < 0 ? ZOOM_STEP : -ZOOM_STEP;
      setZoom((prev) => clampZoom((prev === "fit" ? 1 : prev) + delta));
    };
    stage.addEventListener("wheel", onWheel, { passive: false });
    return () => {
      stage.removeEventListener("wheel", onWheel);
    };
  }, [prepared?.kind]);

  // Keyboard shortcuts
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (isEditableTarget(e.target)) return;
      if (document.querySelector(".modal-backdrop")) return;

      if (e.key === "Escape") {
        e.preventDefault();
        handleCancelPreparation();
        return;
      }

      if (prepared?.kind !== "image") return;

      if (e.key === "ArrowLeft" && canNavigateImages) {
        e.preventDefault();
        goPrevImage();
      } else if (e.key === "ArrowRight" && canNavigateImages) {
        e.preventDefault();
        goNextImage();
      } else if (e.key === "+" || e.key === "=") {
        e.preventDefault();
        zoomIn();
      } else if (e.key === "-") {
        e.preventDefault();
        zoomOut();
      } else if (e.key === "0") {
        e.preventDefault();
        zoomFit();
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [
    canNavigateImages,
    goNextImage,
    goPrevImage,
    handleCancelPreparation,
    prepared?.kind,
    zoomFit,
    zoomIn,
    zoomOut,
  ]);

  const toggleAudioPlayback = () => {
    const el = audioRef.current;
    if (!el) return;
    if (el.paused) {
      void el.play().catch(() => {
        setCodecError(true);
      });
    } else {
      el.pause();
    }
  };

  const skipAudioBy = (deltaSeconds: number) => {
    const el = audioRef.current;
    if (!el) return;
    const max = Number.isFinite(el.duration) ? el.duration : duration;
    const next = Math.max(0, Math.min(max || 0, el.currentTime + deltaSeconds));
    el.currentTime = next;
    setCurrentTime(next);
  };

  const handleAudioSeek = (value: number) => {
    const el = audioRef.current;
    if (!el) return;
    el.currentTime = value;
    setCurrentTime(value);
  };

  const cyclePlaybackRate = () => {
    setPlaybackRate((prev) => {
      const idx = PLAYBACK_RATES.indexOf(prev);
      return PLAYBACK_RATES[(idx + 1) % PLAYBACK_RATES.length];
    });
  };

  const progressTotal = progress?.totalBytes || file.plainSizeBytes || 0;
  const progressCurrent = progress?.bytesDecrypted || 0;
  const progressPercent =
    progressTotal > 0
      ? Math.min(100, Math.round((progressCurrent / progressTotal) * 100))
      : 0;

  const zoomLabel = zoom === "fit" ? "Fit" : `${Math.round(zoom * 100)}%`;

  const imageStyle: React.CSSProperties | undefined =
    zoom === "fit"
      ? undefined
      : naturalSize && naturalSize.w > 0
        ? {
            width: `${Math.round(naturalSize.w * zoom)}px`,
            height: `${Math.round(naturalSize.h * zoom)}px`,
            maxWidth: "none",
            maxHeight: "none",
          }
        : {
            transform: `scale(${zoom})`,
            transformOrigin: "center center",
          };

  return (
    <div
      className="media-viewer-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label={`Media viewer: ${file.displayName}`}
    >
      {/* Header Toolbar */}
      <header className="media-viewer-header">
        <div className="media-viewer-title-group">
          <div className="media-viewer-title" title={file.displayName}>
            {file.displayName}
          </div>
          <div className="media-viewer-subtitle">
            <span className="media-viewer-folder-badge" title={folderPath}>
              <Folder size={12} />
              <span>{folderPath}</span>
            </span>
            <span className="tabular">{formatBytes(file.plainSizeBytes)}</span>
            {canNavigateImages && (
              <span className="media-viewer-counter tabular">
                {currentImageIndex + 1} / {imageList.length}
              </span>
            )}
          </div>
        </div>

        <div className="media-viewer-actions">
          {prepared?.kind === "image" && !loading && !error && (
            <div className="media-viewer-zoom-bar" aria-label="Zoom controls">
              <button
                type="button"
                className={`media-viewer-tool-btn ${zoom === "fit" ? "active" : ""}`}
                onClick={zoomFit}
                title="Fit to screen (0)"
              >
                <Maximize2 size={14} />
                <span>Fit</span>
              </button>
              <button
                type="button"
                className="media-viewer-tool-btn media-viewer-icon-btn"
                onClick={zoomOut}
                disabled={typeof zoom === "number" && zoom <= MIN_ZOOM}
                aria-label="Zoom out"
                title="Zoom out (-)"
              >
                <Minus size={14} />
              </button>
              <button
                type="button"
                className="media-viewer-tool-btn tabular media-viewer-zoom-readout"
                onClick={zoomResetOne}
                title="Actual size (1x)"
              >
                {zoom === 1 ? "1x" : zoomLabel}
              </button>
              <button
                type="button"
                className="media-viewer-tool-btn media-viewer-icon-btn"
                onClick={zoomIn}
                disabled={typeof zoom === "number" && zoom >= MAX_ZOOM}
                aria-label="Zoom in"
                title="Zoom in (+)"
              >
                <Plus size={14} />
              </button>
            </div>
          )}

          <button
            type="button"
            className="media-viewer-tool-btn"
            onClick={() => onDownload(file)}
            title="Download verified file"
          >
            <Download size={15} />
            <span className="media-viewer-btn-label">Download</span>
          </button>
          <button
            type="button"
            className="media-viewer-tool-btn"
            onClick={() => onMove(file)}
            title="Move to folder"
          >
            <FolderInput size={15} />
            <span className="media-viewer-btn-label">Move</span>
          </button>
          <button
            type="button"
            className="media-viewer-tool-btn"
            onClick={() => onInfo(file)}
            title="File info"
          >
            <Info size={15} />
            <span className="media-viewer-btn-label">Info</span>
          </button>
          <button
            type="button"
            className="media-viewer-tool-btn"
            onClick={() => onOpenWith(file)}
            title="Open with system app"
          >
            <ExternalLink size={15} />
            <span className="media-viewer-btn-label">Open with...</span>
          </button>
          <button
            type="button"
            className="media-viewer-tool-btn danger"
            onClick={() => onDelete(file)}
            title="Delete file"
          >
            <Trash2 size={15} />
            <span className="media-viewer-btn-label">Delete</span>
          </button>
          <button
            type="button"
            className="media-viewer-tool-btn media-viewer-close-btn"
            onClick={handleCancelPreparation}
            aria-label="Close viewer"
            title="Close (Esc)"
          >
            <X size={17} />
          </button>
        </div>
      </header>

      {/* Main Content Stage */}
      <main className="media-viewer-body">
        {loading ? (
          <div className="media-viewer-state-card">
            <Loader2 size={30} className="spin media-viewer-accent" />
            <h3>
              {file.localPresenceState === "CloudOnly"
                ? "Decrypting encrypted cloud preview..."
                : "Preparing secure preview..."}
            </h3>
            {progressTotal > 0 && (
              <div className="media-viewer-progress-wrap">
                <div className="progress-track">
                  <div
                    className="progress-fill"
                    style={{ width: `${progressPercent}%` }}
                  />
                </div>
                <div className="media-viewer-progress-text tabular">
                  <span>
                    {formatBytes(progressCurrent)} / {formatBytes(progressTotal)}
                  </span>
                  <span>{progressPercent}%</span>
                </div>
              </div>
            )}
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={handleCancelPreparation}
            >
              Cancel
            </button>
          </div>
        ) : error ? (
          <div className="media-viewer-state-card">
            <AlertCircle size={32} className="media-viewer-error-icon" />
            <h3>Unable to open preview</h3>
            <p className="media-viewer-state-desc">{error}</p>
            <div className="media-viewer-state-actions">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => setRetryNonce((n) => n + 1)}
              >
                Retry
              </button>
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => onOpenWith(file)}
              >
                <ExternalLink size={15} />
                Open with System App
              </button>
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => onDownload(file)}
              >
                <Download size={15} />
                Download
              </button>
            </div>
          </div>
        ) : prepared?.kind === "image" ? (
          <div className="media-viewer-image-wrapper">
            {canNavigateImages && (
              <button
                type="button"
                className="media-viewer-nav-arrow left"
                onClick={goPrevImage}
                aria-label="Previous image"
                title="Previous image (←)"
              >
                <ChevronLeft size={26} />
              </button>
            )}
            <div
              ref={imageStageRef}
              className={`media-viewer-image-stage ${zoom === "fit" ? "is-fit" : "is-zoomed"}`}
            >
              <img
                src={prepared.url}
                alt={prepared.displayName}
                className="media-viewer-img"
                style={imageStyle}
                draggable={false}
                onLoad={(e) => {
                  const img = e.currentTarget;
                  if (img.naturalWidth > 0 && img.naturalHeight > 0) {
                    setNaturalSize({
                      w: img.naturalWidth,
                      h: img.naturalHeight,
                    });
                  }
                }}
                onError={() =>
                  setError(
                    "This image format can't be rendered inside the built-in viewer.",
                  )
                }
              />
            </div>
            {canNavigateImages && (
              <button
                type="button"
                className="media-viewer-nav-arrow right"
                onClick={goNextImage}
                aria-label="Next image"
                title="Next image (→)"
              >
                <ChevronRight size={26} />
              </button>
            )}
          </div>
        ) : prepared?.kind === "video" ? (
          codecError ? (
            <div className="media-viewer-state-card">
              <AlertCircle size={32} className="media-viewer-error-icon" />
              <h3>Codec not supported</h3>
              <p className="media-viewer-state-desc">
                This video format or codec can&apos;t be played inside the built-in
                viewer.
              </p>
              <div className="media-viewer-state-actions">
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => onOpenWith(file)}
                >
                  <ExternalLink size={15} />
                  Open with System Player
                </button>
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => onDownload(file)}
                >
                  <Download size={15} />
                  Download
                </button>
              </div>
            </div>
          ) : (
            <div className="media-viewer-video-stage">
              <video
                ref={videoRef}
                src={prepared.url}
                className="media-viewer-video"
                controls
                playsInline
                onError={() => setCodecError(true)}
              />
            </div>
          )
        ) : prepared?.kind === "audio" ? (
          codecError ? (
            <div className="media-viewer-state-card">
              <AlertCircle size={32} className="media-viewer-error-icon" />
              <h3>Audio codec not supported</h3>
              <p className="media-viewer-state-desc">
                This audio format or codec can&apos;t be played inside the built-in
                viewer.
              </p>
              <div className="media-viewer-state-actions">
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => onOpenWith(file)}
                >
                  <ExternalLink size={15} />
                  Open with System Player
                </button>
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => onDownload(file)}
                >
                  <Download size={15} />
                  Download
                </button>
              </div>
            </div>
          ) : (
            <div className="media-viewer-audio-card">
              <div className="media-viewer-audio-art">
                <Music size={42} />
              </div>
              <div className="media-viewer-audio-meta">
                <h2 title={prepared.displayName}>{prepared.displayName}</h2>
                <span className="media-viewer-folder-badge" title={folderPath}>
                  <Folder size={12} />
                  <span>{folderPath}</span>
                </span>
              </div>

              <audio
                ref={audioRef}
                src={prepared.url}
                preload="metadata"
                onLoadedMetadata={(e) => {
                  const el = e.currentTarget;
                  el.playbackRate = playbackRate;
                  if (Number.isFinite(el.duration)) {
                    setDuration(el.duration);
                  }
                }}
                onDurationChange={(e) => {
                  if (Number.isFinite(e.currentTarget.duration)) {
                    setDuration(e.currentTarget.duration);
                  }
                }}
                onTimeUpdate={(e) => {
                  setCurrentTime(e.currentTarget.currentTime);
                }}
                onPlay={() => setIsPlaying(true)}
                onPause={() => setIsPlaying(false)}
                onEnded={() => {
                  setIsPlaying(false);
                }}
                onError={() => setCodecError(true)}
              />

              <div className="media-viewer-audio-scrubber">
                <input
                  type="range"
                  className="media-viewer-range"
                  min={0}
                  max={duration > 0 ? duration : 0}
                  step={0.1}
                  value={Math.min(currentTime, duration > 0 ? duration : 0)}
                  onChange={(e) => handleAudioSeek(Number(e.target.value))}
                  aria-label="Seek audio position"
                />
                <div className="media-viewer-audio-times tabular">
                  <span>{formatMediaDuration(currentTime)}</span>
                  <span>{formatMediaDuration(duration)}</span>
                </div>
              </div>

              <div className="media-viewer-audio-controls">
                <button
                  type="button"
                  className="media-viewer-tool-btn"
                  onClick={() => skipAudioBy(-10)}
                  aria-label="Rewind 10 seconds"
                  title="Back 10s"
                >
                  <RotateCcw size={16} />
                  <span>-10s</span>
                </button>
                <button
                  type="button"
                  className="media-viewer-play-btn"
                  onClick={toggleAudioPlayback}
                  aria-label={isPlaying ? "Pause" : "Play"}
                  title={isPlaying ? "Pause" : "Play"}
                >
                  {isPlaying ? <Pause size={22} /> : <Play size={22} style={{ marginLeft: 2 }} />}
                </button>
                <button
                  type="button"
                  className="media-viewer-tool-btn"
                  onClick={() => skipAudioBy(10)}
                  aria-label="Skip forward 10 seconds"
                  title="Forward 10s"
                >
                  <span>+10s</span>
                  <RotateCw size={16} />
                </button>
                <button
                  type="button"
                  className="media-viewer-tool-btn tabular media-viewer-speed-btn"
                  onClick={cyclePlaybackRate}
                  aria-label={`Playback speed ${playbackRate}x`}
                  title="Toggle playback speed"
                >
                  {playbackRate}x
                </button>
              </div>
            </div>
          )
        ) : null}
      </main>
    </div>
  );
}
