import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ChevronRight,
  CornerDownRight,
  Download,
  ExternalLink,
  File,
  Film,
  Folder,
  FolderInput,
  FolderPlus,
  Grid2x2,
  Image as ImageIcon,
  Info,
  List,
  Music,
  Pencil,
  Search,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import {
  buildFolderTree,
  canPreviewInApp,
  classifyMedia,
  errorMessage,
  formatBytes,
  formatDateTime,
  formatPresenceState,
  getFolderPath,
  type FolderTreeEntry,
  type MediaFilter,
} from "../lib/helpers";
import {
  ipc,
  type VaultContentsDto,
  type VaultFileDto,
  type VaultFolderDto,
} from "../lib/ipc";
import { MediaViewerModal } from "./MediaViewerModal";

const MAIN_ROOT_FOLDER_ID = "main-root";
const FILTER_CHIPS: MediaFilter[] = ["All", "Photos", "Videos", "Audio", "Files"];
const MAX_THUMB_CACHE_ENTRIES = 200;

function thumbCacheGet(cache: Map<string, string>, fileId: string): string | null {
  const value = cache.get(fileId);
  if (value === undefined) return null;
  cache.delete(fileId);
  cache.set(fileId, value);
  return value;
}

function thumbCacheSet(cache: Map<string, string>, fileId: string, dataUrl: string): void {
  if (cache.has(fileId)) {
    cache.delete(fileId);
  } else if (cache.size >= MAX_THUMB_CACHE_ENTRIES) {
    const oldestKey = cache.keys().next().value;
    if (oldestKey !== undefined) {
      cache.delete(oldestKey);
    }
  }
  cache.set(fileId, dataUrl);
}

interface VaultViewProps {
  syncVersion: number;
  onToast: (
    message: string,
    kind?: "info" | "success" | "error",
    action?: { label: string; onClick: () => void },
  ) => void;
}

function presenceBadgeClass(tone: "saved" | "cloud" | "pending" | "conflict"): string {
  switch (tone) {
    case "saved":
      return "badge-primary";
    case "pending":
      return "badge-secondary";
    case "conflict":
      return "badge-warning";
    case "cloud":
    default:
      return "badge-neutral";
  }
}

function PresenceBadge({ state }: { state: string }) {
  const { label, tone } = formatPresenceState(state);
  return <span className={`badge ${presenceBadgeClass(tone)}`}>{label}</span>;
}

function FileIcon({ mimeType, displayName, size = 28 }: { mimeType: string; displayName: string; size?: number }) {
  const cat = classifyMedia(mimeType, displayName);
  if (cat === "Photos") return <ImageIcon size={size} />;
  if (cat === "Videos") return <Film size={size} />;
  if (cat === "Audio") return <Music size={size} />;
  return <File size={size} />;
}

function LazyThumb({
  file,
  cacheRef,
}: {
  file: VaultFileDto;
  cacheRef: React.MutableRefObject<Map<string, string>>;
}) {
  const [dataUrl, setDataUrl] = useState<string | null>(() =>
    file.hasThumbnail ? thumbCacheGet(cacheRef.current, file.fileId) : null,
  );

  useEffect(() => {
    if (!file.hasThumbnail) {
      setDataUrl(null);
      return;
    }
    const cached = thumbCacheGet(cacheRef.current, file.fileId);
    if (cached) {
      setDataUrl(cached);
      return;
    }
    let cancelled = false;
    void ipc
      .getThumbnailDataUrl(file.fileId)
      .then((url) => {
        if (!url) return;
        thumbCacheSet(cacheRef.current, file.fileId, url);
        if (!cancelled) setDataUrl(url);
      })
      .catch(() => {
        // Fallback silently to icon if thumbnail cannot be loaded.
      });
    return () => {
      cancelled = true;
    };
  }, [cacheRef, file.fileId, file.hasThumbnail]);

  if (dataUrl) {
    return <img src={dataUrl} alt={file.displayName} loading="lazy" />;
  }
  return <FileIcon mimeType={file.mimeType} displayName={file.displayName} size={32} />;
}

export function VaultView({ syncVersion, onToast }: VaultViewProps) {
  const [currentFolderId, setCurrentFolderId] = useState<string>(MAIN_ROOT_FOLDER_ID);
  const [contents, setContents] = useState<VaultContentsDto>({
    folders: [],
    files: [],
    allFolders: [],
  });
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);

  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<MediaFilter>("All");
  const [viewMode, setViewMode] = useState<"grid" | "list">("grid");
  const requestIdRef = useRef(0);
  const thumbCacheRef = useRef<Map<string, string>>(new Map());

  useEffect(() => {
    const cache = thumbCacheRef.current;
    return () => {
      cache.clear();
    };
  }, []);

  const trimmedSearch = search.trim();
  const isSearching = trimmedSearch.length > 0;

  // Modals
  const [newFolderOpen, setNewFolderOpen] = useState(false);
  const [newFolderName, setNewFolderName] = useState("");
  const [renameTarget, setRenameTarget] = useState<VaultFolderDto | null>(null);
  const [renameValue, setRenameValue] = useState("");
  const [moveTarget, setMoveTarget] = useState<VaultFileDto | null>(null);
  const [infoTarget, setInfoTarget] = useState<VaultFileDto | null>(null);
  const [viewerTarget, setViewerTarget] = useState<VaultFileDto | null>(null);
  const [deleteFileTarget, setDeleteFileTarget] = useState<VaultFileDto | null>(null);
  const [deleteFolderTarget, setDeleteFolderTarget] = useState<VaultFolderDto | null>(null);

  const load = useCallback(async () => {
    const reqId = ++requestIdRef.current;
    try {
      const data = isSearching
        ? await ipc.searchVault(trimmedSearch)
        : await ipc.listVaultContents(currentFolderId);
      if (reqId !== requestIdRef.current) return;
      setContents(data);
    } catch (err) {
      if (reqId !== requestIdRef.current) return;
      onToast(errorMessage(err), "error");
    } finally {
      if (reqId === requestIdRef.current) {
        setLoading(false);
      }
    }
  }, [currentFolderId, isSearching, onToast, trimmedSearch]);

  useEffect(() => {
    void load();
  }, [load, syncVersion]);

  const breadcrumbs = useMemo(() => {
    const map = new Map(contents.allFolders.map((f) => [f.folderId, f]));
    const chain: VaultFolderDto[] = [];
    let cursor = map.get(currentFolderId);
    const seen = new Set<string>();
    while (cursor && !seen.has(cursor.folderId)) {
      seen.add(cursor.folderId);
      chain.unshift(cursor);
      cursor = cursor.parentId ? map.get(cursor.parentId) : undefined;
    }
    if (chain.length === 0) {
      return [
        {
          folderId: MAIN_ROOT_FOLDER_ID,
          parentId: null,
          name: "Main",
          isMainRoot: true,
          createdAtEpochMs: 0,
          updatedAtEpochMs: 0,
        },
      ];
    }
    return chain;
  }, [contents.allFolders, currentFolderId]);

  const folderTree = useMemo(
    () => buildFolderTree(contents.allFolders),
    [contents.allFolders],
  );

  const filteredFolders = useMemo(() => contents.folders, [contents.folders]);

  const filteredFiles = useMemo(() => {
    return contents.files.filter((file) => {
      if (filter !== "All" && classifyMedia(file.mimeType, file.displayName) !== filter) {
        return false;
      }
      return true;
    });
  }, [contents.files, filter]);

  const previewableImages = useMemo(
    () =>
      filteredFiles.filter(
        (f) => canPreviewInApp(f.mimeType, f.displayName) === "image",
      ),
    [filteredFiles],
  );

  const navigateToFolder = (folderId: string) => {
    setCurrentFolderId(folderId);
    if (isSearching) {
      setSearch("");
    }
  };

  const handleUpload = async () => {
    const paths = await ipc.pickFiles();
    if (paths.length === 0) return;
    setBusy(true);
    try {
      const uploaded = await ipc.uploadFiles(paths, currentFolderId);
      await load();
      onToast(
        `Encrypted & uploaded ${uploaded.length} file${uploaded.length === 1 ? "" : "s"}`,
        "success",
      );
    } catch (err) {
      await load();
      onToast(errorMessage(err), "error");
    } finally {
      setBusy(false);
    }
  };

  const handleDownload = async (file: VaultFileDto) => {
    try {
      const res = await ipc.downloadFile(file.fileId);
      await load();
      setInfoTarget((prev) =>
        prev && prev.fileId === file.fileId
          ? { ...prev, localPresenceState: "LocalAndBackedUp" }
          : prev,
      );
      setViewerTarget((prev) =>
        prev && prev.fileId === file.fileId
          ? { ...prev, localPresenceState: "LocalAndBackedUp" }
          : prev,
      );
      onToast(`Saved verified copy to ${res.destination}`, "success");
    } catch (err) {
      onToast(errorMessage(err), "error");
    }
  };

  const handleOpenWith = useCallback(
    async (file: VaultFileDto) => {
      onToast(
        file.localPresenceState === "CloudOnly"
          ? "Decrypting temporary preview — opens in your default app..."
          : "Opening in your default app...",
        "info",
      );
      try {
        await ipc.openFileWithSystem(file.fileId);
      } catch (err) {
        onToast(errorMessage(err), "error");
      }
    },
    [onToast],
  );

  const handleCreateFolder = async (e: React.FormEvent) => {
    e.preventDefault();
    const name = newFolderName.trim();
    if (!name) return;
    setBusy(true);
    try {
      await ipc.createFolder(currentFolderId, name);
      setNewFolderName("");
      setNewFolderOpen(false);
      await load();
      onToast(`Created folder "${name}"`, "success");
    } catch (err) {
      onToast(errorMessage(err), "error");
    } finally {
      setBusy(false);
    }
  };

  const handleRenameFolder = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!renameTarget) return;
    const name = renameValue.trim();
    if (!name) return;
    setBusy(true);
    try {
      await ipc.renameFolder(renameTarget.folderId, name);
      setRenameTarget(null);
      setRenameValue("");
      await load();
      onToast(`Renamed folder to "${name}"`, "success");
    } catch (err) {
      onToast(errorMessage(err), "error");
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteFolder = async () => {
    if (!deleteFolderTarget) return;
    setBusy(true);
    try {
      await ipc.deleteFolder(deleteFolderTarget.folderId);
      const deletedName = deleteFolderTarget.name;
      setDeleteFolderTarget(null);
      await load();
      onToast(`Deleted folder "${deletedName}"`, "info");
    } catch (err) {
      onToast(errorMessage(err), "error");
    } finally {
      setBusy(false);
    }
  };

  const handleMoveFile = async (entry: FolderTreeEntry) => {
    if (!moveTarget) return;
    const file = moveTarget;
    setMoveTarget(null);
    try {
      const result = await ipc.moveFile(file.fileId, entry.folder.folderId);
      setViewerTarget((prev) =>
        prev && prev.fileId === file.fileId
          ? { ...prev, folderId: entry.folder.folderId }
          : prev,
      );
      await load();
      onToast(`Moved "${file.displayName}" to ${entry.fullPath}`, "success", {
        label: "Undo",
        onClick: () => {
          void ipc
            .moveFile(file.fileId, result.previousFolderId)
            .then(() => {
              setViewerTarget((prev) =>
                prev && prev.fileId === file.fileId
                  ? { ...prev, folderId: result.previousFolderId }
                  : prev,
              );
              void load();
              onToast(`Restored "${file.displayName}"`, "info");
            })
            .catch((err) => onToast(errorMessage(err), "error"));
        },
      });
    } catch (err) {
      onToast(errorMessage(err), "error");
    }
  };

  const handleDeleteFile = async () => {
    if (!deleteFileTarget) return;
    setBusy(true);
    try {
      await ipc.deleteFile(deleteFileTarget.fileId);
      const name = deleteFileTarget.displayName;
      const deletedId = deleteFileTarget.fileId;
      setDeleteFileTarget(null);
      setViewerTarget((prev) => (prev && prev.fileId === deletedId ? null : prev));
      setInfoTarget((prev) => (prev && prev.fileId === deletedId ? null : prev));
      await load();
      onToast(`Deleted "${name}"`, "info");
    } catch (err) {
      onToast(errorMessage(err), "error");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="section-stack">
      <div className="page-header" style={{ marginBottom: 0 }}>
        <div>
          <h1>Vault</h1>
          <nav className="breadcrumbs" aria-label="Folder path">
            {breadcrumbs.map((crumb, idx) => (
              <span key={crumb.folderId} style={{ display: "inline-flex", alignItems: "center" }}>
                {idx > 0 && <ChevronRight size={14} className="muted" />}
                <button
                  type="button"
                  className={`crumb ${idx === breadcrumbs.length - 1 ? "current" : ""}`}
                  onClick={() => navigateToFolder(crumb.folderId)}
                >
                  {crumb.name}
                </button>
              </span>
            ))}
          </nav>
        </div>

        <div className="header-actions">
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => setNewFolderOpen(true)}
            disabled={busy}
          >
            <FolderPlus size={15} />
            New Folder
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => void handleUpload()}
            disabled={busy}
          >
            <Upload size={15} />
            Upload Files
          </button>
        </div>
      </div>

      {/* Toolbar: Search + Media Filter Chips + Grid/List toggle */}
      <div className="vault-toolbar">
        <div className="search-box">
          <Search size={15} className="search-icon" />
          <input
            className="input"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search all folders and files..."
            aria-label="Search vault"
          />
          {search.length > 0 && (
            <button
              type="button"
              className="search-clear-btn"
              onClick={() => setSearch("")}
              aria-label="Clear search"
              title="Clear search"
            >
              <X size={14} />
            </button>
          )}
        </div>

        <div className="pill-row">
          {FILTER_CHIPS.map((chip) => (
            <button
              key={chip}
              type="button"
              className={`pill ${filter === chip ? "active" : ""}`}
              onClick={() => setFilter(chip)}
            >
              {chip}
            </button>
          ))}
        </div>

        <div className="pill-row">
          <button
            type="button"
            className={`btn btn-icon ${viewMode === "grid" ? "btn-primary" : "btn-secondary"}`}
            onClick={() => setViewMode("grid")}
            aria-label="Grid view"
            title="Grid view"
          >
            <Grid2x2 size={15} />
          </button>
          <button
            type="button"
            className={`btn btn-icon ${viewMode === "list" ? "btn-primary" : "btn-secondary"}`}
            onClick={() => setViewMode("list")}
            aria-label="List view"
            title="List view"
          >
            <List size={15} />
          </button>
        </div>
      </div>

      {isSearching && (
        <div className="search-banner">
          <span>
            Searching entire vault &middot;{" "}
            <strong>{filteredFolders.length}</strong> folder(s),{" "}
            <strong>{filteredFiles.length}</strong> file(s)
          </span>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => setSearch("")}
          >
            <X size={13} />
            Clear search
          </button>
        </div>
      )}

      {loading ? (
        <div className="card empty-state">Loading encrypted index...</div>
      ) : filteredFolders.length === 0 && filteredFiles.length === 0 ? (
        <div className="card empty-state">
          <Folder size={30} />
          <p style={{ margin: 0 }}>
            {isSearching
              ? "No items across the vault match your search."
              : filter !== "All"
                ? "No items match your current filter."
                : "This folder is empty. Upload files or create a subfolder."}
          </p>
        </div>
      ) : viewMode === "grid" ? (
        <>
          {filteredFolders.length > 0 && (
            <div className="vault-grid">
              {filteredFolders.map((folder) => (
                <div key={folder.folderId} className="item-card">
                  <div
                    className="item-card-folder"
                    onClick={() => navigateToFolder(folder.folderId)}
                    role="button"
                    tabIndex={0}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        navigateToFolder(folder.folderId);
                      }
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", gap: "0.55rem", minWidth: 0 }}>
                      <Folder size={19} style={{ color: "var(--primary)", flexShrink: 0 }} />
                      <div style={{ minWidth: 0 }}>
                        <div className="item-title">{folder.name}</div>
                        {isSearching && (
                          <div className="muted path-hint" title={getFolderPath(folder.parentId, contents.allFolders)}>
                            {getFolderPath(folder.parentId, contents.allFolders)}
                          </div>
                        )}
                      </div>
                    </div>
                    {!folder.isMainRoot && (
                      <div
                        style={{ display: "flex", gap: "0.15rem" }}
                        onClick={(e) => e.stopPropagation()}
                      >
                        <button
                          type="button"
                          className="btn btn-ghost btn-icon"
                          title="Rename folder"
                          onClick={() => {
                            setRenameTarget(folder);
                            setRenameValue(folder.name);
                          }}
                        >
                          <Pencil size={13} />
                        </button>
                        <button
                          type="button"
                          className="btn btn-ghost btn-icon"
                          title="Delete folder"
                          onClick={() => setDeleteFolderTarget(folder)}
                        >
                          <Trash2 size={13} />
                        </button>
                      </div>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}

          {filteredFiles.length > 0 && (
            <div className="vault-grid">
              {filteredFiles.map((file) => {
                const isPreviewable = canPreviewInApp(file.mimeType, file.displayName) !== null;
                return (
                <article key={file.fileId} className="item-card">
                  <div
                    className={`item-thumb ${isPreviewable ? "is-previewable" : ""}`}
                    onClick={isPreviewable ? () => setViewerTarget(file) : undefined}
                    role={isPreviewable ? "button" : undefined}
                    tabIndex={isPreviewable ? 0 : undefined}
                    aria-label={isPreviewable ? `Preview ${file.displayName}` : undefined}
                    title={isPreviewable ? `Preview ${file.displayName}` : undefined}
                    onKeyDown={
                      isPreviewable
                        ? (e) => {
                            if (e.key === "Enter" || e.key === " ") {
                              e.preventDefault();
                              setViewerTarget(file);
                            }
                          }
                        : undefined
                    }
                  >
                    <LazyThumb file={file} cacheRef={thumbCacheRef} />
                  </div>
                  <div className="item-body">
                    {isPreviewable ? (
                      <button
                        type="button"
                        className="item-title item-title-btn"
                        title={`Preview ${file.displayName}`}
                        onClick={() => setViewerTarget(file)}
                      >
                        {file.displayName}
                      </button>
                    ) : (
                      <div className="item-title" title={file.displayName}>
                        {file.displayName}
                      </div>
                    )}
                    {isSearching && (
                      <button
                        type="button"
                        className="path-badge"
                        title={`Open ${getFolderPath(file.folderId, contents.allFolders)}`}
                        onClick={() => navigateToFolder(file.folderId)}
                      >
                        <Folder size={11} />
                        <span>{getFolderPath(file.folderId, contents.allFolders)}</span>
                      </button>
                    )}
                    <div className="item-meta">
                      <span className="tabular">{formatBytes(file.plainSizeBytes)}</span>
                      <span className="badge badge-neutral">
                        {classifyMedia(file.mimeType, file.displayName)}
                      </span>
                    </div>
                    <div className="item-meta">
                      <PresenceBadge state={file.localPresenceState} />
                    </div>
                    <div className="item-actions">
                      <button
                        type="button"
                        className="btn btn-ghost btn-icon"
                        title="Open with..."
                        aria-label="Open with system app"
                        onClick={() => void handleOpenWith(file)}
                      >
                        <ExternalLink size={14} />
                      </button>
                      <button
                        type="button"
                        className="btn btn-ghost btn-icon"
                        title="Download verified file"
                        onClick={() => void handleDownload(file)}
                      >
                        <Download size={14} />
                      </button>
                      <button
                        type="button"
                        className="btn btn-ghost btn-icon"
                        title="Move to folder"
                        onClick={() => setMoveTarget(file)}
                      >
                        <FolderInput size={14} />
                      </button>
                      <button
                        type="button"
                        className="btn btn-ghost btn-icon"
                        title="File info"
                        onClick={() => setInfoTarget(file)}
                      >
                        <Info size={14} />
                      </button>
                      <button
                        type="button"
                        className="btn btn-ghost btn-icon"
                        title="Delete file"
                        onClick={() => setDeleteFileTarget(file)}
                        style={{ marginLeft: "auto" }}
                      >
                        <Trash2 size={14} />
                      </button>
                    </div>
                  </div>
                </article>
                );
              })}
            </div>
          )}
        </>
      ) : (
        <div className="card" style={{ padding: 0, overflow: "hidden" }}>
          <table className="data-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Type</th>
                <th>Status</th>
                <th>Size</th>
                <th>Updated</th>
                <th style={{ textAlign: "right" }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {filteredFolders.map((folder) => (
                <tr key={folder.folderId}>
                  <td>
                    <div style={{ display: "flex", flexDirection: "column", gap: "0.2rem" }}>
                      <button
                        type="button"
                        className="btn btn-ghost btn-sm"
                        style={{ paddingLeft: 0, justifyContent: "flex-start" }}
                        onClick={() => navigateToFolder(folder.folderId)}
                      >
                        <Folder size={16} style={{ color: "var(--primary)" }} />
                        <span>{folder.name}</span>
                      </button>
                      {isSearching && (
                        <span className="muted path-hint" style={{ paddingLeft: "1.45rem" }}>
                          {getFolderPath(folder.parentId, contents.allFolders)}
                        </span>
                      )}
                    </div>
                  </td>
                  <td className="muted">Folder</td>
                  <td className="muted">—</td>
                  <td className="muted">—</td>
                  <td className="muted tabular">{formatDateTime(folder.updatedAtEpochMs)}</td>
                  <td style={{ textAlign: "right" }}>
                    {!folder.isMainRoot && (
                      <div style={{ display: "inline-flex", gap: "0.2rem" }}>
                        <button
                          type="button"
                          className="btn btn-ghost btn-icon"
                          title="Rename folder"
                          onClick={() => {
                            setRenameTarget(folder);
                            setRenameValue(folder.name);
                          }}
                        >
                          <Pencil size={14} />
                        </button>
                        <button
                          type="button"
                          className="btn btn-ghost btn-icon"
                          title="Delete folder"
                          onClick={() => setDeleteFolderTarget(folder)}
                        >
                          <Trash2 size={14} />
                        </button>
                      </div>
                    )}
                  </td>
                </tr>
              ))}
              {filteredFiles.map((file) => {
                const isPreviewable = canPreviewInApp(file.mimeType, file.displayName) !== null;
                return (
                <tr key={file.fileId}>
                  <td>
                    <div style={{ display: "flex", flexDirection: "column", gap: "0.25rem" }}>
                      {isPreviewable ? (
                        <div
                          className="list-file-trigger"
                          role="button"
                          tabIndex={0}
                          title={`Preview ${file.displayName}`}
                          onClick={() => setViewerTarget(file)}
                          onKeyDown={(e) => {
                            if (e.key === "Enter" || e.key === " ") {
                              e.preventDefault();
                              setViewerTarget(file);
                            }
                          }}
                        >
                          <span className="muted">
                            <FileIcon mimeType={file.mimeType} displayName={file.displayName} size={16} />
                          </span>
                          <span>{file.displayName}</span>
                        </div>
                      ) : (
                        <div style={{ display: "flex", alignItems: "center", gap: "0.55rem" }}>
                          <span className="muted">
                            <FileIcon mimeType={file.mimeType} displayName={file.displayName} size={16} />
                          </span>
                          <span style={{ fontWeight: 500 }}>{file.displayName}</span>
                        </div>
                      )}
                      {isSearching && (
                        <button
                          type="button"
                          className="path-badge"
                          style={{ marginLeft: "1.55rem" }}
                          title={`Open ${getFolderPath(file.folderId, contents.allFolders)}`}
                          onClick={() => navigateToFolder(file.folderId)}
                        >
                          <Folder size={11} />
                          <span>{getFolderPath(file.folderId, contents.allFolders)}</span>
                        </button>
                      )}
                    </div>
                  </td>
                  <td className="muted">{classifyMedia(file.mimeType, file.displayName)}</td>
                  <td>
                    <PresenceBadge state={file.localPresenceState} />
                  </td>
                  <td className="tabular">{formatBytes(file.plainSizeBytes)}</td>
                  <td className="muted tabular">{formatDateTime(file.updatedAtEpochMs)}</td>
                  <td style={{ textAlign: "right" }}>
                    <div style={{ display: "inline-flex", gap: "0.2rem" }}>
                      <button
                        type="button"
                        className="btn btn-ghost btn-icon"
                        title="Open with..."
                        aria-label="Open with system app"
                        onClick={() => void handleOpenWith(file)}
                      >
                        <ExternalLink size={14} />
                      </button>
                      <button
                        type="button"
                        className="btn btn-ghost btn-icon"
                        title="Download"
                        onClick={() => void handleDownload(file)}
                      >
                        <Download size={14} />
                      </button>
                      <button
                        type="button"
                        className="btn btn-ghost btn-icon"
                        title="Move"
                        onClick={() => setMoveTarget(file)}
                      >
                        <FolderInput size={14} />
                      </button>
                      <button
                        type="button"
                        className="btn btn-ghost btn-icon"
                        title="Info"
                        onClick={() => setInfoTarget(file)}
                      >
                        <Info size={14} />
                      </button>
                      <button
                        type="button"
                        className="btn btn-ghost btn-icon"
                        title="Delete"
                        onClick={() => setDeleteFileTarget(file)}
                      >
                        <Trash2 size={14} />
                      </button>
                    </div>
                  </td>
                </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {/* New Folder Modal */}
      {newFolderOpen && (
        <div className="modal-backdrop" onClick={() => setNewFolderOpen(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Create New Folder</h3>
              <button type="button" className="btn btn-ghost btn-icon" onClick={() => setNewFolderOpen(false)}>
                <X size={16} />
              </button>
            </div>
            <form onSubmit={(e) => void handleCreateFolder(e)}>
              <div className="field">
                <label htmlFor="new-folder-name">Folder Name</label>
                <input
                  id="new-folder-name"
                  className="input"
                  value={newFolderName}
                  onChange={(e) => setNewFolderName(e.target.value)}
                  placeholder="Documents, Photos, Backups..."
                  autoFocus
                  required
                />
              </div>
              <div className="modal-footer">
                <button type="button" className="btn btn-secondary" onClick={() => setNewFolderOpen(false)}>
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary" disabled={busy}>
                  Create Folder
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Rename Folder Modal */}
      {renameTarget && (
        <div className="modal-backdrop" onClick={() => setRenameTarget(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Rename Folder</h3>
              <button type="button" className="btn btn-ghost btn-icon" onClick={() => setRenameTarget(null)}>
                <X size={16} />
              </button>
            </div>
            <form onSubmit={(e) => void handleRenameFolder(e)}>
              <div className="field">
                <label htmlFor="rename-folder-name">New Folder Name</label>
                <input
                  id="rename-folder-name"
                  className="input"
                  value={renameValue}
                  onChange={(e) => setRenameValue(e.target.value)}
                  autoFocus
                  required
                />
              </div>
              <div className="modal-footer">
                <button type="button" className="btn btn-secondary" onClick={() => setRenameTarget(null)}>
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary" disabled={busy}>
                  Save Name
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Move Destination Modal */}
      {moveTarget && (
        <div className="modal-backdrop" onClick={() => setMoveTarget(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Move &ldquo;{moveTarget.displayName}&rdquo;</h3>
              <button type="button" className="btn btn-ghost btn-icon" onClick={() => setMoveTarget(null)}>
                <X size={16} />
              </button>
            </div>
            <div className="section-stack" style={{ gap: "0.4rem" }}>
              {folderTree.map((entry) => {
                const isCurrent = entry.folder.folderId === moveTarget.folderId;
                return (
                  <button
                    key={entry.folder.folderId}
                    type="button"
                    className={`row-card folder-tree-row ${isCurrent ? "is-current" : ""}`}
                    style={{
                      paddingLeft: `calc(0.85rem + ${entry.depth * 1.15}rem)`,
                    }}
                    disabled={isCurrent}
                    onClick={() => void handleMoveFile(entry)}
                  >
                    <div style={{ display: "flex", alignItems: "center", gap: "0.55rem", minWidth: 0 }}>
                      {entry.depth > 0 && (
                        <CornerDownRight size={13} className="muted" style={{ flexShrink: 0 }} />
                      )}
                      <Folder size={17} style={{ color: "var(--primary)", flexShrink: 0 }} />
                      <div style={{ minWidth: 0 }}>
                        <div style={{ fontWeight: 600 }}>{entry.folder.name}</div>
                        {entry.depth > 0 && (
                          <div className="muted path-hint">{entry.fullPath}</div>
                        )}
                      </div>
                    </div>
                    {isCurrent ? (
                      <span className="badge badge-neutral">Current</span>
                    ) : (
                      <ChevronRight size={15} className="muted" style={{ flexShrink: 0 }} />
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      )}

      {/* File Info Modal */}
      {infoTarget && (
        <div className="modal-backdrop" onClick={() => setInfoTarget(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>File Details</h3>
              <button type="button" className="btn btn-ghost btn-icon" onClick={() => setInfoTarget(null)}>
                <X size={16} />
              </button>
            </div>
            <dl style={{ margin: 0, display: "grid", gap: "0.75rem" }}>
              <div>
                <dt className="muted" style={{ fontSize: "0.75rem" }}>Display Name</dt>
                <dd style={{ margin: "0.15rem 0 0", fontWeight: 600 }}>{infoTarget.displayName}</dd>
              </div>
              <div className="form-grid">
                <div>
                  <dt className="muted" style={{ fontSize: "0.75rem" }}>Plaintext Size</dt>
                  <dd className="tabular" style={{ margin: "0.15rem 0 0" }}>
                    {formatBytes(infoTarget.plainSizeBytes)}
                  </dd>
                </div>
                <div>
                  <dt className="muted" style={{ fontSize: "0.75rem" }}>Encrypted Size</dt>
                  <dd className="tabular" style={{ margin: "0.15rem 0 0" }}>
                    {formatBytes(infoTarget.encryptedSizeBytes)}
                  </dd>
                </div>
              </div>
              <div className="form-grid">
                <div>
                  <dt className="muted" style={{ fontSize: "0.75rem" }}>MIME Type</dt>
                  <dd className="mono" style={{ margin: "0.15rem 0 0", fontSize: "0.8rem" }}>
                    {infoTarget.mimeType}
                  </dd>
                </div>
                <div>
                  <dt className="muted" style={{ fontSize: "0.75rem" }}>Local Presence</dt>
                  <dd style={{ margin: "0.15rem 0 0" }}>
                    <PresenceBadge state={infoTarget.localPresenceState} />
                  </dd>
                </div>
              </div>
              <div>
                <dt className="muted" style={{ fontSize: "0.75rem" }}>BLAKE3-256 Digest</dt>
                <dd className="mono" style={{ margin: "0.15rem 0 0", fontSize: "0.76rem", wordBreak: "break-all" }}>
                  {infoTarget.contentHashHex}
                </dd>
              </div>
              <div>
                <dt className="muted" style={{ fontSize: "0.75rem" }}>Last Updated</dt>
                <dd className="tabular" style={{ margin: "0.15rem 0 0" }}>
                  {formatDateTime(infoTarget.updatedAtEpochMs)}
                </dd>
              </div>
            </dl>
            <div className="modal-footer">
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => void handleOpenWith(infoTarget)}
              >
                <ExternalLink size={15} />
                Open with...
              </button>
              <button type="button" className="btn btn-primary" onClick={() => setInfoTarget(null)}>
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Delete File Confirmation */}
      {deleteFileTarget && (
        <div className="modal-backdrop" onClick={() => setDeleteFileTarget(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Delete File?</h3>
              <button type="button" className="btn btn-ghost btn-icon" onClick={() => setDeleteFileTarget(null)}>
                <X size={16} />
              </button>
            </div>
            <p className="muted" style={{ marginTop: 0 }}>
              Permanently delete <strong>{deleteFileTarget.displayName}</strong> from your vault
              and garbage-collect its encrypted cloud blob? This tombstone cannot be undone.
            </p>
            <div className="modal-footer">
              <button type="button" className="btn btn-secondary" onClick={() => setDeleteFileTarget(null)}>
                Cancel
              </button>
              <button
                type="button"
                className="btn btn-danger"
                onClick={() => void handleDeleteFile()}
                disabled={busy}
              >
                Delete File
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Delete Folder Confirmation */}
      {deleteFolderTarget && (
        <div className="modal-backdrop" onClick={() => setDeleteFolderTarget(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Delete Folder?</h3>
              <button type="button" className="btn btn-ghost btn-icon" onClick={() => setDeleteFolderTarget(null)}>
                <X size={16} />
              </button>
            </div>
            <p className="muted" style={{ marginTop: 0 }}>
              Delete folder <strong>{deleteFolderTarget.name}</strong>? Folder tombstones are
              permanent across synced devices.
            </p>
            <div className="modal-footer">
              <button type="button" className="btn btn-secondary" onClick={() => setDeleteFolderTarget(null)}>
                Cancel
              </button>
              <button
                type="button"
                className="btn btn-danger"
                onClick={() => void handleDeleteFolder()}
                disabled={busy}
              >
                Delete Folder
              </button>
            </div>
          </div>
        </div>
      )}

      {/* In-App Media Viewer Modal */}
      {viewerTarget && (
        <MediaViewerModal
          file={viewerTarget}
          imageList={previewableImages}
          folderPath={getFolderPath(viewerTarget.folderId, contents.allFolders)}
          onSelectFile={setViewerTarget}
          onClose={() => setViewerTarget(null)}
          onDownload={(f) => void handleDownload(f)}
          onMove={setMoveTarget}
          onInfo={setInfoTarget}
          onOpenWith={(f) => void handleOpenWith(f)}
          onDelete={setDeleteFileTarget}
        />
      )}
    </div>
  );
}
