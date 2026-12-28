//! Hardened loopback HTTP/1.1 media preview server bound strictly to `127.0.0.1:0`.
//!
//! Serves only explicitly registered safe raster image, video, and audio files behind a
//! per-session random token (`/<token>/<preview_id>`) with `Range` seeking, `nosniff`, and
//! `no-store`. Refuses SVG, HTML, PDF, Office documents, and all other active content.

use std::collections::HashMap;
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ciphersilo_core::error::CoreError;
use ciphersilo_core::vault::wipe_preview_cache;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

const MAX_HEADER_BYTES: usize = 16 * 1024;
const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(10);

struct RegisteredMedia {
    path: PathBuf,
    mime_type: String,
    is_ephemeral: bool,
    preview_dir: PathBuf,
}

/// Loopback-only HTTP/1.1 byte-range server for WebView media previews.
pub struct MediaPreviewServer {
    port: u16,
    token: String,
    entries: Arc<Mutex<HashMap<String, RegisteredMedia>>>,
}

impl MediaPreviewServer {
    /// Synchronously binds a non-blocking TCP listener on `127.0.0.1:0`.
    pub fn bind() -> Result<(Arc<Self>, std::net::TcpListener), CoreError> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|err| {
            CoreError::Io(format!(
                "failed to bind loopback media preview server: {err}"
            ))
        })?;
        listener.set_nonblocking(true).map_err(|err| {
            CoreError::Io(format!(
                "failed to configure non-blocking media preview listener: {err}"
            ))
        })?;
        let port = listener
            .local_addr()
            .map_err(|err| CoreError::Io(format!("failed to inspect media preview port: {err}")))?
            .port();
        let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let server = Arc::new(Self {
            port,
            token,
            entries: Arc::new(Mutex::new(HashMap::new())),
        });
        Ok((server, listener))
    }

    /// Registers an already-prepared local or ephemeral file and returns `(preview_id, url)`.
    pub fn register(
        &self,
        path: PathBuf,
        mime_type: &str,
        is_ephemeral: bool,
        preview_dir: PathBuf,
    ) -> Result<(String, String), String> {
        let normalized = normalize_mime(mime_type);
        if !is_safe_webview_media_mime(&normalized) {
            return Err("Unsupported or unsafe media type for in-app preview.".to_owned());
        }
        let preview_id = Uuid::new_v4().to_string();
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| "Media preview registry lock poisoned.".to_owned())?;
        guard.insert(
            preview_id.clone(),
            RegisteredMedia {
                path,
                mime_type: normalized,
                is_ephemeral,
                preview_dir,
            },
        );
        let url = format!(
            "http://127.0.0.1:{}/{}/{}",
            self.port, self.token, preview_id
        );
        Ok((preview_id, url))
    }

    /// Unregisters `preview_id` and removes the backing file only if it is ephemeral and resides
    /// strictly inside its `preview_dir`. Never deletes non-ephemeral user files.
    pub fn unregister_and_cleanup(&self, preview_id: &str) {
        let removed = self
            .entries
            .lock()
            .ok()
            .and_then(|mut guard| guard.remove(preview_id));
        if let Some(entry) = removed {
            if entry.is_ephemeral && is_within_dir(&entry.path, &entry.preview_dir) {
                let _ = std::fs::remove_file(&entry.path);
            }
        }
    }

    /// Clears all registered entries and wipes `preview_dir`.
    pub fn clear_all(&self, preview_dir: &Path) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.clear();
        }
        let _ = wipe_preview_cache(preview_dir);
    }

    /// Runs the accept loop until the listener fails or the runtime shuts down.
    pub async fn serve(self: Arc<Self>, std_listener: std::net::TcpListener) {
        let Ok(listener) = TcpListener::from_std(std_listener) else {
            return;
        };
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                continue;
            };
            let server = self.clone();
            tokio::spawn(async move {
                let _ = server.handle_connection(stream).await;
            });
        }
    }

    async fn handle_connection(&self, mut stream: TcpStream) -> std::io::Result<()> {
        let raw_headers = match read_http_headers(&mut stream).await {
            Ok(Some(buf)) => buf,
            Ok(None) => return Ok(()),
            Err(HeaderReadError::TooLarge) => {
                return send_error(&mut stream, "431 Request Header Fields Too Large", &[]).await;
            }
            Err(HeaderReadError::BadRequest) => {
                return send_error(&mut stream, "400 Bad Request", &[]).await;
            }
            Err(HeaderReadError::Timeout | HeaderReadError::Io) => return Ok(()),
        };

        let header_text = match std::str::from_utf8(&raw_headers) {
            Ok(s) => s,
            Err(_) => return send_error(&mut stream, "400 Bad Request", &[]).await,
        };
        let mut lines = header_text.split("\r\n");
        let Some(request_line) = lines.next() else {
            return send_error(&mut stream, "400 Bad Request", &[]).await;
        };

        let mut parts = request_line.split_whitespace();
        let (Some(method), Some(target), Some(version)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return send_error(&mut stream, "400 Bad Request", &[]).await;
        };
        if parts.next().is_some() || !version.starts_with("HTTP/1.") {
            return send_error(&mut stream, "400 Bad Request", &[]).await;
        }

        let Some(preview_id) = match_route(target, &self.token) else {
            return send_error(&mut stream, "404 Not Found", &[]).await;
        };

        let is_head = match method {
            "GET" => false,
            "HEAD" => true,
            _ => {
                return send_error(
                    &mut stream,
                    "405 Method Not Allowed",
                    &[("Allow", "GET, HEAD")],
                )
                .await;
            }
        };

        let mut range_header: Option<&str> = None;
        for line in lines {
            if line.is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                if name.trim().eq_ignore_ascii_case("range") {
                    range_header = Some(value.trim());
                }
            }
        }

        let entry = {
            let guard = self.entries.lock().ok();
            guard.map(|g| {
                g.get(preview_id)
                    .map(|e| (e.path.clone(), e.mime_type.clone()))
            })
        };
        let (path, mime_type) = match entry {
            Some(Some(pair)) => pair,
            Some(None) => return send_error(&mut stream, "404 Not Found", &[]).await,
            None => return send_error(&mut stream, "500 Internal Server Error", &[]).await,
        };

        let mut file = match File::open(&path).await {
            Ok(f) => f,
            Err(_) => return send_error(&mut stream, "404 Not Found", &[]).await,
        };
        let file_size = match file.metadata().await {
            Ok(m) if m.is_file() => m.len(),
            _ => return send_error(&mut stream, "404 Not Found", &[]).await,
        };

        let (status, start, end, is_partial) = match range_header {
            Some(raw_range) => match parse_byte_range(raw_range, file_size) {
                Some((s, e)) => ("206 Partial Content", s, e, true),
                None => {
                    let content_range = format!("bytes */{file_size}");
                    return send_error(
                        &mut stream,
                        "416 Range Not Satisfiable",
                        &[("Content-Range", content_range.as_str())],
                    )
                    .await;
                }
            },
            None => {
                if file_size == 0 {
                    ("200 OK", 0, 0, false)
                } else {
                    ("200 OK", 0, file_size - 1, false)
                }
            }
        };

        let content_length = if file_size == 0 {
            0
        } else {
            end.saturating_sub(start).saturating_add(1)
        };

        let mut response_head = format!(
            "HTTP/1.1 {status}\r\n\
             Accept-Ranges: bytes\r\n\
             Content-Length: {content_length}\r\n\
             Content-Type: {mime_type}\r\n\
             X-Content-Type-Options: nosniff\r\n\
             Cache-Control: no-store\r\n\
             Connection: close\r\n"
        );
        if is_partial {
            response_head.push_str(&format!(
                "Content-Range: bytes {start}-{end}/{file_size}\r\n"
            ));
        }
        response_head.push_str("\r\n");

        stream.write_all(response_head.as_bytes()).await?;
        if is_head || content_length == 0 {
            return stream.flush().await;
        }

        if start > 0 {
            file.seek(SeekFrom::Start(start)).await?;
        }
        let mut remaining = content_length;
        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
        while remaining > 0 {
            let to_read = (remaining as usize).min(buf.len());
            let read = file.read(&mut buf[..to_read]).await?;
            if read == 0 {
                break;
            }
            stream.write_all(&buf[..read]).await?;
            remaining = remaining.saturating_sub(read as u64);
        }
        stream.flush().await
    }
}

/// Returns `true` only for safe raster images, `video/*`, and `audio/*`.
///
/// Strictly rejects `image/svg+xml`, `text/html`, `application/pdf`, Office documents, scripts,
/// and all other active content types.
pub fn is_safe_webview_media_mime(mime_type: &str) -> bool {
    let normalized = normalize_mime(mime_type);
    if matches!(
        normalized.as_str(),
        "image/jpeg"
            | "image/jpg"
            | "image/png"
            | "image/webp"
            | "image/gif"
            | "image/bmp"
            | "image/avif"
            | "image/tiff"
    ) {
        return true;
    }
    if let Some(subtype) = normalized
        .strip_prefix("video/")
        .or_else(|| normalized.strip_prefix("audio/"))
    {
        return !subtype.is_empty()
            && subtype
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'+' | b'.'));
    }
    false
}

/// Classifies a vault file for safe in-app WebView playback (`"image"`, `"video"`, or `"audio"`).
///
/// Explicitly rejects dangerous or non-media extensions (`.svg`, `.html`, `.pdf`, Office docs)
/// even if metadata reports a misleading MIME type, and falls back strictly to safe extensions
/// when `mime_type` is generic (`application/octet-stream` or empty).
pub fn webview_media_kind(mime_type: &str, display_name: &str) -> Option<&'static str> {
    let ext = Path::new(display_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());

    if let Some(e) = ext.as_deref() {
        if matches!(
            e,
            "svg"
                | "svgz"
                | "html"
                | "htm"
                | "xhtml"
                | "xml"
                | "pdf"
                | "doc"
                | "docx"
                | "ppt"
                | "pptx"
                | "xls"
                | "xlsx"
                | "js"
                | "mjs"
                | "cjs"
                | "css"
        ) {
            return None;
        }
    }

    let normalized = normalize_mime(mime_type);
    if is_safe_webview_media_mime(&normalized) {
        if normalized.starts_with("image/") {
            return Some("image");
        }
        if normalized.starts_with("video/") {
            return Some("video");
        }
        if normalized.starts_with("audio/") {
            return Some("audio");
        }
    }

    if normalized.is_empty()
        || normalized == "application/octet-stream"
        || normalized == "binary/octet-stream"
    {
        return match ext.as_deref() {
            Some("jpg" | "jpeg" | "png" | "webp" | "gif" | "bmp" | "avif" | "tiff" | "tif") => {
                Some("image")
            }
            Some("mp4" | "m4v" | "webm" | "mov" | "ogv") => Some("video"),
            Some("mp3" | "wav" | "flac" | "ogg" | "oga" | "m4a" | "aac" | "opus") => Some("audio"),
            _ => None,
        };
    }

    None
}

/// Resolves a concrete safe `Content-Type` header value for in-app preview, deriving one from
/// `display_name` when `mime_type` is generic (`application/octet-stream` or empty).
pub fn resolve_safe_media_mime(mime_type: &str, display_name: &str) -> Option<String> {
    let _kind = webview_media_kind(mime_type, display_name)?;
    let normalized = normalize_mime(mime_type);
    if is_safe_webview_media_mime(&normalized) {
        if normalized == "image/jpg" {
            return Some("image/jpeg".to_owned());
        }
        return Some(normalized);
    }

    let ext = Path::new(display_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())?;
    let derived = match ext.as_str() {
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "bmp" => "image/bmp",
        "avif" => "image/avif",
        "tiff" | "tif" => "image/tiff",
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        "ogv" => "video/ogg",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "flac" => "audio/flac",
        "ogg" | "oga" => "audio/ogg",
        "m4a" => "audio/mp4",
        "aac" => "audio/aac",
        "opus" => "audio/opus",
        _ => return None,
    };
    Some(derived.to_owned())
}

fn normalize_mime(mime_type: &str) -> String {
    mime_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

fn is_within_dir(path: &Path, dir: &Path) -> bool {
    match (std::fs::canonicalize(path), std::fs::canonicalize(dir)) {
        (Ok(canon_path), Ok(canon_dir)) => canon_path.starts_with(canon_dir),
        _ => false,
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn match_route<'a>(target: &'a str, expected_token: &str) -> Option<&'a str> {
    let mut segs = target.split('/');
    let (Some(""), Some(token), Some(preview_id), None) =
        (segs.next(), segs.next(), segs.next(), segs.next())
    else {
        return None;
    };
    if preview_id.is_empty() || !constant_time_eq(token.as_bytes(), expected_token.as_bytes()) {
        return None;
    }
    Some(preview_id)
}

fn parse_byte_range(raw: &str, file_size: u64) -> Option<(u64, u64)> {
    let spec = raw.trim().strip_prefix("bytes=")?;
    if spec.contains(',') || file_size == 0 {
        return None;
    }
    let (start_str, end_str) = spec.split_once('-')?;
    let start_str = start_str.trim();
    let end_str = end_str.trim();

    if start_str.is_empty() {
        let suffix: u64 = end_str.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = file_size.saturating_sub(suffix);
        return Some((start, file_size - 1));
    }

    let start: u64 = start_str.parse().ok()?;
    if start >= file_size {
        return None;
    }
    let end = if end_str.is_empty() {
        file_size - 1
    } else {
        let parsed: u64 = end_str.parse().ok()?;
        if parsed < start {
            return None;
        }
        parsed.min(file_size - 1)
    };
    Some((start, end))
}

enum HeaderReadError {
    TooLarge,
    BadRequest,
    Timeout,
    Io,
}

async fn read_http_headers(stream: &mut TcpStream) -> Result<Option<Vec<u8>>, HeaderReadError> {
    let mut buf = Vec::with_capacity(1024);
    let mut temp = [0u8; 1024];
    loop {
        let read_fut = tokio::time::timeout(REQUEST_READ_TIMEOUT, stream.read(&mut temp));
        let n = match read_fut.await {
            Ok(Ok(n)) => n,
            Ok(Err(_)) => return Err(HeaderReadError::Io),
            Err(_) => return Err(HeaderReadError::Timeout),
        };
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(HeaderReadError::BadRequest);
        }
        buf.extend_from_slice(&temp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            buf.truncate(pos + 2);
            return Ok(Some(buf));
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(HeaderReadError::TooLarge);
        }
    }
}

async fn send_error(
    stream: &mut TcpStream,
    status: &str,
    extra_headers: &[(&str, &str)],
) -> std::io::Result<()> {
    let mut resp = format!("HTTP/1.1 {status}\r\n");
    for (k, v) in extra_headers {
        resp.push_str(&format!("{k}: {v}\r\n"));
    }
    resp.push_str(
        "Content-Length: 0\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn send_raw_request(port: u16, request: &str) -> (String, Vec<u8>) {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        let sep = resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP header separator");
        let head = String::from_utf8(resp[..sep + 2].to_vec()).unwrap();
        let body = resp[sep + 4..].to_vec();
        (head, body)
    }

    #[tokio::test]
    async fn full_read_range_reads_head_and_error_codes() {
        let base = std::env::temp_dir().join(format!("cs-media-srv-{}", Uuid::new_v4()));
        let preview_dir = base.join("preview");
        std::fs::create_dir_all(&preview_dir).unwrap();
        let sample_path = preview_dir.join("sample.bin");
        std::fs::write(&sample_path, b"0123456789").unwrap();

        let (server, listener) = MediaPreviewServer::bind().unwrap();
        let port = server.port;
        let token = server.token.clone();
        let (preview_id, url) = server
            .register(sample_path, "video/mp4", true, preview_dir.clone())
            .unwrap();
        assert_eq!(url, format!("http://127.0.0.1:{port}/{token}/{preview_id}"));

        let serve_task = tokio::spawn(server.clone().serve(listener));

        // 200 OK full read with security headers.
        let (head, body) = send_raw_request(
            port,
            &format!("GET /{token}/{preview_id} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(head.contains("Accept-Ranges: bytes\r\n"));
        assert!(head.contains("Content-Length: 10\r\n"));
        assert!(head.contains("Content-Type: video/mp4\r\n"));
        assert!(head.contains("X-Content-Type-Options: nosniff\r\n"));
        assert!(head.contains("Cache-Control: no-store\r\n"));
        assert_eq!(body, b"0123456789");

        // HEAD returns no body.
        let (head, body) = send_raw_request(
            port,
            &format!("HEAD /{token}/{preview_id} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(head.contains("Content-Length: 10\r\n"));
        assert!(body.is_empty());

        // 206 Partial Content: bytes=2-5
        let (head, body) = send_raw_request(
            port,
            &format!(
                "GET /{token}/{preview_id} HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=2-5\r\n\r\n"
            ),
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 206 Partial Content\r\n"));
        assert!(head.contains("Content-Range: bytes 2-5/10\r\n"));
        assert!(head.contains("Content-Length: 4\r\n"));
        assert_eq!(body, b"2345");

        // 206 Partial Content: bytes=5-
        let (head, body) = send_raw_request(
            port,
            &format!(
                "GET /{token}/{preview_id} HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=5-\r\n\r\n"
            ),
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 206 Partial Content\r\n"));
        assert!(head.contains("Content-Range: bytes 5-9/10\r\n"));
        assert_eq!(body, b"56789");

        // 206 Partial Content: bytes=-4
        let (head, body) = send_raw_request(
            port,
            &format!(
                "GET /{token}/{preview_id} HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=-4\r\n\r\n"
            ),
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 206 Partial Content\r\n"));
        assert!(head.contains("Content-Range: bytes 6-9/10\r\n"));
        assert_eq!(body, b"6789");

        // 416 Range Not Satisfiable
        let (head, body) = send_raw_request(
            port,
            &format!(
                "GET /{token}/{preview_id} HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=99-120\r\n\r\n"
            ),
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 416 Range Not Satisfiable\r\n"));
        assert!(head.contains("Content-Range: bytes */10\r\n"));
        assert!(body.is_empty());

        // 404 on wrong token
        let (head, _) = send_raw_request(
            port,
            &format!("GET /wrongtoken/{preview_id} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 404 Not Found\r\n"));

        // 404 on unregistered ID
        let (head, _) = send_raw_request(
            port,
            &format!("GET /{token}/unknown-id HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 404 Not Found\r\n"));

        // 405 on POST
        let (head, _) = send_raw_request(
            port,
            &format!("POST /{token}/{preview_id} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
        assert!(head.contains("Allow: GET, HEAD\r\n"));

        serve_task.abort();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn unregister_deletes_only_ephemeral_files_inside_preview_dir() {
        let base = std::env::temp_dir().join(format!("cs-media-clean-{}", Uuid::new_v4()));
        let preview_dir = base.join("preview");
        let user_dir = base.join("user");
        std::fs::create_dir_all(&preview_dir).unwrap();
        std::fs::create_dir_all(&user_dir).unwrap();

        let ephemeral_path = preview_dir.join("ephemeral.png");
        let local_user_path = user_dir.join("photo.png");
        let outside_ephemeral = user_dir.join("outside.png");
        std::fs::write(&ephemeral_path, b"ephemeral").unwrap();
        std::fs::write(&local_user_path, b"user").unwrap();
        std::fs::write(&outside_ephemeral, b"outside").unwrap();

        let (server, _listener) = MediaPreviewServer::bind().unwrap();
        let (eph_id, _) = server
            .register(
                ephemeral_path.clone(),
                "image/png",
                true,
                preview_dir.clone(),
            )
            .unwrap();
        let (local_id, _) = server
            .register(
                local_user_path.clone(),
                "image/png",
                false,
                preview_dir.clone(),
            )
            .unwrap();
        let (outside_id, _) = server
            .register(outside_ephemeral.clone(), "image/png", true, preview_dir)
            .unwrap();

        server.unregister_and_cleanup(&eph_id);
        server.unregister_and_cleanup(&local_id);
        server.unregister_and_cleanup(&outside_id);

        assert!(!ephemeral_path.exists());
        assert!(local_user_path.exists());
        assert!(outside_ephemeral.exists());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn mime_and_kind_filters_reject_active_and_document_types() {
        // Rejected MIME types
        for bad in [
            "image/svg+xml",
            "image/svg+xml; charset=utf-8",
            "text/html",
            "text/html; charset=utf-8",
            "application/pdf",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "application/vnd.openxmlformats-officedocument.presentationml.presentation",
            "application/javascript",
            "application/octet-stream",
        ] {
            assert!(!is_safe_webview_media_mime(bad), "should reject {bad}");
        }

        // Accepted MIME types
        for good in [
            "image/jpeg",
            "image/jpg",
            "image/png",
            "image/webp",
            "image/gif",
            "image/bmp",
            "image/avif",
            "image/tiff",
            "video/mp4",
            "video/webm",
            "audio/mpeg",
            "audio/flac",
        ] {
            assert!(is_safe_webview_media_mime(good), "should accept {good}");
        }

        // webview_media_kind rejections
        assert_eq!(webview_media_kind("image/svg+xml", "icon.svg"), None);
        assert_eq!(webview_media_kind("image/png", "spoofed.svg"), None);
        assert_eq!(webview_media_kind("text/html", "index.html"), None);
        assert_eq!(webview_media_kind("application/pdf", "doc.pdf"), None);
        assert_eq!(
            webview_media_kind("application/octet-stream", "slides.pptx"),
            None
        );
        assert_eq!(
            webview_media_kind("application/octet-stream", "report.docx"),
            None
        );

        // webview_media_kind acceptances + octet-stream fallback
        assert_eq!(webview_media_kind("image/png", "pic.png"), Some("image"));
        assert_eq!(
            webview_media_kind("application/octet-stream", "pic.webp"),
            Some("image")
        );
        assert_eq!(webview_media_kind("video/mp4", "clip.mp4"), Some("video"));
        assert_eq!(
            webview_media_kind("application/octet-stream", "clip.webm"),
            Some("video")
        );
        assert_eq!(webview_media_kind("audio/mpeg", "song.mp3"), Some("audio"));
        assert_eq!(
            webview_media_kind("application/octet-stream", "song.flac"),
            Some("audio")
        );

        // resolve_safe_media_mime derives concrete MIME for generic metadata
        assert_eq!(
            resolve_safe_media_mime("application/octet-stream", "clip.mp4").as_deref(),
            Some("video/mp4")
        );
        assert_eq!(
            resolve_safe_media_mime("image/jpg", "photo.jpg").as_deref(),
            Some("image/jpeg")
        );
        assert_eq!(resolve_safe_media_mime("image/svg+xml", "bad.svg"), None);
    }
}
