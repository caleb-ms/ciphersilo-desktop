//! Plaintext WebP thumbnail generation for photos (with EXIF orientation) and videos (`ffmpeg`).

use std::path::Path;
use std::process::Command;

use image::{DynamicImage, ImageDecoder, ImageReader};

use crate::error::CoreError;

/// Maximum edge length (width or height) in pixels for generated cloud thumbnails.
pub const THUMBNAIL_MAX_EDGE_PX: u32 = 256;

/// Lossy WebP encoding quality for generated cloud thumbnails.
pub const THUMBNAIL_WEBP_QUALITY: f32 = 75.0;

const IMAGE_EXTENSIONS: &[&str] = &[
    "jpg", "jpeg", "png", "webp", "gif", "bmp", "tif", "tiff", "heic", "heif", "avif",
];

const VIDEO_EXTENSIONS: &[&str] = &[
    "mp4", "mov", "webm", "mkv", "avi", "m4v", "3gp", "wmv", "flv", "ts",
];

/// Returns `true` when `path` or `mime_type` identifies a photo or video candidate for thumbnailing.
pub fn is_thumbnail_candidate(path: &Path, mime_type: &str) -> bool {
    let mime = mime_type.trim().to_ascii_lowercase();
    if mime.starts_with("image/") || mime.starts_with("video/") {
        return true;
    }
    if let Some(ext) = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
    {
        return IMAGE_EXTENSIONS.contains(&ext.as_str())
            || VIDEO_EXTENSIONS.contains(&ext.as_str());
    }
    false
}

/// Generates a lossy WebP thumbnail (max edge 256px, quality 75.0) from a local photo or video.
///
/// Photos honor EXIF orientation metadata before resizing. Videos use a best-effort `ffmpeg`
/// frame extraction (seeking to 00:00:01, falling back to 0s). Output is validated to begin with
/// the `RIFF....WEBP` container magic bytes.
pub fn generate_webp_thumbnail(path: &Path, mime_type: &str) -> Result<Vec<u8>, CoreError> {
    if is_video_input(path, mime_type) {
        generate_video_thumbnail(path)
    } else {
        generate_photo_thumbnail(path)
    }
}

fn is_video_input(path: &Path, mime_type: &str) -> bool {
    let mime = mime_type.trim().to_ascii_lowercase();
    if mime.starts_with("video/") {
        return true;
    }
    if mime.starts_with("image/") {
        return false;
    }
    path.extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .is_some_and(|ext| VIDEO_EXTENSIONS.contains(&ext.as_str()))
}

fn generate_photo_thumbnail(path: &Path) -> Result<Vec<u8>, CoreError> {
    let reader = ImageReader::open(path)
        .map_err(|err| {
            CoreError::Io(format!(
                "failed to open image '{}' for thumbnailing: {err}",
                path.display()
            ))
        })?
        .with_guessed_format()
        .map_err(|err| {
            CoreError::Io(format!(
                "failed to detect image format for '{}': {err}",
                path.display()
            ))
        })?;

    let mut decoder = reader.into_decoder().map_err(|err| {
        CoreError::Io(format!(
            "failed to initialize image decoder for '{}': {err}",
            path.display()
        ))
    })?;
    let orientation = decoder
        .orientation()
        .unwrap_or(image::metadata::Orientation::NoTransforms);
    let mut img = DynamicImage::from_decoder(decoder).map_err(|err| {
        CoreError::Io(format!(
            "failed to decode image '{}' for thumbnailing: {err}",
            path.display()
        ))
    })?;
    img.apply_orientation(orientation);

    encode_webp_thumbnail(img)
}

fn generate_video_thumbnail(path: &Path) -> Result<Vec<u8>, CoreError> {
    let frame_png = extract_video_frame_png(path, "00:00:01")
        .or_else(|_| extract_video_frame_png(path, "0"))?;
    let img = image::load_from_memory(&frame_png).map_err(|err| {
        CoreError::Io(format!(
            "failed to decode extracted video frame for '{}': {err}",
            path.display()
        ))
    })?;
    encode_webp_thumbnail(img)
}

fn extract_video_frame_png(path: &Path, seek_arg: &str) -> Result<Vec<u8>, CoreError> {
    let output = Command::new("ffmpeg")
        .args(["-v", "error", "-ss", seek_arg, "-i"])
        .arg(path)
        .args(["-frames:v", "1", "-f", "image2pipe", "-vcodec", "png", "-"])
        .output()
        .map_err(|err| CoreError::Io(format!("failed to invoke ffmpeg for thumbnailing: {err}")))?;

    if !output.status.success() || output.stdout.is_empty() {
        return Err(CoreError::Io(format!(
            "ffmpeg failed to extract video frame at {seek_arg} for '{}'",
            path.display()
        )));
    }
    Ok(output.stdout)
}

fn encode_webp_thumbnail(img: DynamicImage) -> Result<Vec<u8>, CoreError> {
    let resized = if img.width() > THUMBNAIL_MAX_EDGE_PX || img.height() > THUMBNAIL_MAX_EDGE_PX {
        img.thumbnail(THUMBNAIL_MAX_EDGE_PX, THUMBNAIL_MAX_EDGE_PX)
    } else {
        img
    };

    if resized.width() == 0 || resized.height() == 0 {
        return Err(CoreError::Io(
            "cannot encode zero-dimension thumbnail".to_owned(),
        ));
    }

    let encoded = if resized.color().has_alpha() {
        let rgba = resized.to_rgba8();
        webp::Encoder::from_rgba(rgba.as_raw(), rgba.width(), rgba.height())
            .encode(THUMBNAIL_WEBP_QUALITY)
    } else {
        let rgb = resized.to_rgb8();
        webp::Encoder::from_rgb(rgb.as_raw(), rgb.width(), rgb.height())
            .encode(THUMBNAIL_WEBP_QUALITY)
    };

    let bytes = encoded.to_vec();
    if bytes.len() < 12 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
        return Err(CoreError::Io(
            "generated thumbnail did not contain valid RIFF/WEBP magic".to_owned(),
        ));
    }
    Ok(bytes)
}
