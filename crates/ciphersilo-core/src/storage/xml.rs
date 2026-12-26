//! XXE-safe S3 XML parser and serializer using `quick-xml`.
//!
//! Rejects any document containing `<!DOCTYPE` or `<!ENTITY` (case-insensitive)
//! before parsing begins, and also rejects `Event::DocType` during parsing.

use chrono::DateTime;
use quick_xml::events::Event;
use quick_xml::Reader;

use crate::error::CoreError;
use crate::models::{CompletedPart, ObjectListPage, ObjectMetadata};

/// Stateless S3 XML parser and request-body builder.
pub struct S3XmlParser;

impl S3XmlParser {
    /// Parses an S3 `ListObjectsV2` XML response.
    pub fn parse_list_objects_v2(xml: &str) -> Result<ObjectListPage, CoreError> {
        reject_xxe(xml)?;
        let mut reader = Reader::from_str(xml);
        reader.config_mut().trim_text(false);

        let mut objects = Vec::new();
        let mut is_truncated = false;
        let mut next_continuation_token = None;

        let mut in_contents = false;
        let mut current_tag: Option<Vec<u8>> = None;
        let mut text_buf = String::new();

        let mut obj_key = String::new();
        let mut obj_size: u64 = 0;
        let mut obj_etag: Option<String> = None;
        let mut obj_last_modified: Option<i64> = None;

        loop {
            match reader.read_event() {
                Ok(Event::Start(e)) => {
                    let name = e.local_name().as_ref().to_vec();
                    if name.as_slice() == b"Contents" {
                        in_contents = true;
                        obj_key.clear();
                        obj_size = 0;
                        obj_etag = None;
                        obj_last_modified = None;
                    } else {
                        text_buf.clear();
                        current_tag = Some(name);
                    }
                }
                Ok(Event::Text(e)) => {
                    if current_tag.is_some() {
                        let decoded = e
                            .unescape()
                            .map_err(|err| CoreError::XmlParse(err.to_string()))?;
                        text_buf.push_str(&decoded);
                    }
                }
                Ok(Event::CData(e)) => {
                    if current_tag.is_some() {
                        let s = std::str::from_utf8(e.as_ref())
                            .map_err(|err| CoreError::XmlParse(err.to_string()))?;
                        text_buf.push_str(s);
                    }
                }
                Ok(Event::End(e)) => {
                    let name = e.local_name().as_ref().to_vec();
                    if name.as_slice() == b"Contents" {
                        if in_contents && !obj_key.is_empty() {
                            objects.push(ObjectMetadata {
                                key: std::mem::take(&mut obj_key),
                                content_length: obj_size,
                                etag: obj_etag.take(),
                                last_modified_epoch_ms: obj_last_modified.take(),
                            });
                        }
                        in_contents = false;
                    } else if current_tag.as_deref() == Some(name.as_slice()) {
                        if in_contents {
                            match name.as_slice() {
                                b"Key" => obj_key = std::mem::take(&mut text_buf),
                                b"Size" => {
                                    let trimmed = text_buf.trim();
                                    obj_size = trimmed.parse::<u64>().map_err(|err| {
                                        CoreError::XmlParse(format!(
                                            "invalid object size '{trimmed}': {err}"
                                        ))
                                    })?;
                                }
                                b"ETag" => obj_etag = normalize_etag(&text_buf),
                                b"LastModified" => {
                                    let trimmed = text_buf.trim();
                                    obj_last_modified = DateTime::parse_from_rfc3339(trimmed)
                                        .ok()
                                        .map(|dt| dt.timestamp_millis());
                                }
                                _ => {}
                            }
                        } else {
                            match name.as_slice() {
                                b"IsTruncated" => {
                                    is_truncated = text_buf.trim().eq_ignore_ascii_case("true");
                                }
                                b"NextContinuationToken" if !text_buf.is_empty() => {
                                    next_continuation_token = Some(std::mem::take(&mut text_buf));
                                }
                                _ => {}
                            }
                        }
                        text_buf.clear();
                        current_tag = None;
                    }
                }
                Ok(Event::DocType(_)) => {
                    return Err(CoreError::XmlParse(
                        "XML DOCTYPE declarations are forbidden".to_owned(),
                    ));
                }
                Ok(Event::Eof) => break,
                Err(err) => return Err(CoreError::XmlParse(err.to_string())),
                _ => {}
            }
        }

        Ok(ObjectListPage {
            objects,
            next_continuation_token,
            is_truncated,
        })
    }

    /// Parses an S3 `InitiateMultipartUpload` XML response and returns the `UploadId`.
    pub fn parse_initiate_multipart_upload(xml: &str) -> Result<String, CoreError> {
        reject_xxe(xml)?;
        let mut reader = Reader::from_str(xml);
        reader.config_mut().trim_text(false);

        let mut in_upload_id = false;
        let mut buf = String::new();

        loop {
            match reader.read_event() {
                Ok(Event::Start(e)) if e.local_name().as_ref() == b"UploadId" => {
                    in_upload_id = true;
                    buf.clear();
                }
                Ok(Event::Text(e)) if in_upload_id => {
                    let decoded = e
                        .unescape()
                        .map_err(|err| CoreError::XmlParse(err.to_string()))?;
                    buf.push_str(&decoded);
                }
                Ok(Event::CData(e)) if in_upload_id => {
                    let s = std::str::from_utf8(e.as_ref())
                        .map_err(|err| CoreError::XmlParse(err.to_string()))?;
                    buf.push_str(s);
                }
                Ok(Event::End(e)) if e.local_name().as_ref() == b"UploadId" => {
                    let id = buf.trim().to_owned();
                    if id.is_empty() {
                        return Err(CoreError::XmlParse(
                            "empty UploadId in InitiateMultipartUploadResult".to_owned(),
                        ));
                    }
                    return Ok(id);
                }
                Ok(Event::DocType(_)) => {
                    return Err(CoreError::XmlParse(
                        "XML DOCTYPE declarations are forbidden".to_owned(),
                    ));
                }
                Ok(Event::Eof) => break,
                Err(err) => return Err(CoreError::XmlParse(err.to_string())),
                _ => {}
            }
        }

        Err(CoreError::XmlParse(
            "missing UploadId in InitiateMultipartUploadResult".to_owned(),
        ))
    }

    /// Parses an S3 `CompleteMultipartUpload` XML response and returns the normalized `ETag`, if present.
    pub fn parse_complete_multipart_upload(xml: &str) -> Option<String> {
        if reject_xxe(xml).is_err() {
            return None;
        }
        let mut reader = Reader::from_str(xml);
        reader.config_mut().trim_text(false);

        let mut in_etag = false;
        let mut buf = String::new();

        loop {
            match reader.read_event() {
                Ok(Event::Start(e)) if e.local_name().as_ref() == b"ETag" => {
                    in_etag = true;
                    buf.clear();
                }
                Ok(Event::Text(e)) if in_etag => {
                    let decoded = e.unescape().ok()?;
                    buf.push_str(&decoded);
                }
                Ok(Event::CData(e)) if in_etag => {
                    let s = std::str::from_utf8(e.as_ref()).ok()?;
                    buf.push_str(s);
                }
                Ok(Event::End(e)) if e.local_name().as_ref() == b"ETag" => {
                    return normalize_etag(&buf);
                }
                Ok(Event::DocType(_)) | Ok(Event::Eof) | Err(_) => return None,
                _ => {}
            }
        }
    }

    /// Parses an S3 `DeleteObjects` XML response and returns the deleted object keys.
    pub fn parse_delete_result(xml: &str) -> Result<Vec<String>, CoreError> {
        reject_xxe(xml)?;
        let mut reader = Reader::from_str(xml);
        reader.config_mut().trim_text(false);

        let mut deleted = Vec::new();
        let mut in_deleted = false;
        let mut in_key = false;
        let mut key_buf = String::new();

        loop {
            match reader.read_event() {
                Ok(Event::Start(e)) => match e.local_name().as_ref() {
                    b"Deleted" => in_deleted = true,
                    b"Key" if in_deleted => {
                        in_key = true;
                        key_buf.clear();
                    }
                    _ => {}
                },
                Ok(Event::Text(e)) if in_key => {
                    let decoded = e
                        .unescape()
                        .map_err(|err| CoreError::XmlParse(err.to_string()))?;
                    key_buf.push_str(&decoded);
                }
                Ok(Event::CData(e)) if in_key => {
                    let s = std::str::from_utf8(e.as_ref())
                        .map_err(|err| CoreError::XmlParse(err.to_string()))?;
                    key_buf.push_str(s);
                }
                Ok(Event::End(e)) => match e.local_name().as_ref() {
                    b"Key" if in_key => {
                        if !key_buf.is_empty() {
                            deleted.push(std::mem::take(&mut key_buf));
                        }
                        in_key = false;
                    }
                    b"Deleted" => {
                        in_deleted = false;
                        in_key = false;
                    }
                    _ => {}
                },
                Ok(Event::DocType(_)) => {
                    return Err(CoreError::XmlParse(
                        "XML DOCTYPE declarations are forbidden".to_owned(),
                    ));
                }
                Ok(Event::Eof) => break,
                Err(err) => return Err(CoreError::XmlParse(err.to_string())),
                _ => {}
            }
        }

        Ok(deleted)
    }

    /// Parses an S3 XML `<Error>` payload and returns `(Code, Message)`.
    pub fn parse_error(xml: &str) -> (Option<String>, Option<String>) {
        if xml.trim().is_empty() || reject_xxe(xml).is_err() {
            return (None, None);
        }
        let mut reader = Reader::from_str(xml);
        reader.config_mut().trim_text(false);

        let mut in_error = false;
        let mut current_tag: Option<Vec<u8>> = None;
        let mut buf = String::new();
        let mut code: Option<String> = None;
        let mut message: Option<String> = None;

        loop {
            match reader.read_event() {
                Ok(Event::Start(e)) => {
                    let name = e.local_name().as_ref().to_vec();
                    if name.as_slice() == b"Error" {
                        in_error = true;
                    } else if in_error && matches!(name.as_slice(), b"Code" | b"Message") {
                        buf.clear();
                        current_tag = Some(name);
                    }
                }
                Ok(Event::Text(e)) if current_tag.is_some() => {
                    if let Ok(decoded) = e.unescape() {
                        buf.push_str(&decoded);
                    }
                }
                Ok(Event::CData(e)) if current_tag.is_some() => {
                    if let Ok(s) = std::str::from_utf8(e.as_ref()) {
                        buf.push_str(s);
                    }
                }
                Ok(Event::End(e)) => {
                    let name = e.local_name().as_ref().to_vec();
                    if name.as_slice() == b"Error" {
                        in_error = false;
                        current_tag = None;
                    } else if current_tag.as_deref() == Some(name.as_slice()) {
                        let trimmed = buf.trim().to_owned();
                        if !trimmed.is_empty() {
                            match name.as_slice() {
                                b"Code" if code.is_none() => code = Some(trimmed),
                                b"Message" if message.is_none() => message = Some(trimmed),
                                _ => {}
                            }
                        }
                        buf.clear();
                        current_tag = None;
                    }
                }
                Ok(Event::DocType(_)) | Ok(Event::Eof) | Err(_) => break,
                _ => {}
            }
        }

        (code, message)
    }

    /// Serializes a sorted `<CompleteMultipartUpload>` XML body with re-quoted `<ETag>` values.
    pub fn build_complete_multipart_upload_xml(parts: &[CompletedPart]) -> Vec<u8> {
        let mut sorted: Vec<&CompletedPart> = parts.iter().collect();
        sorted.sort_by_key(|part| part.part_number);

        let mut xml = String::from("<CompleteMultipartUpload>");
        for part in sorted {
            let trimmed_etag = part.etag.trim().trim_matches('"');
            xml.push_str("<Part><PartNumber>");
            xml.push_str(&part.part_number.to_string());
            xml.push_str("</PartNumber><ETag>\"");
            xml.push_str(&escape_xml(trimmed_etag));
            xml.push_str("\"</ETag></Part>");
        }
        xml.push_str("</CompleteMultipartUpload>");
        xml.into_bytes()
    }

    /// Serializes a `<Delete>` batch-delete XML request body (`<Quiet>false</Quiet>`).
    pub fn build_delete_objects_xml(keys: &[String]) -> Vec<u8> {
        let mut xml = String::from("<Delete><Quiet>false</Quiet>");
        for key in keys {
            xml.push_str("<Object><Key>");
            xml.push_str(&escape_xml(key));
            xml.push_str("</Key></Object>");
        }
        xml.push_str("</Delete>");
        xml.into_bytes()
    }
}

fn reject_xxe(xml: &str) -> Result<(), CoreError> {
    let lower = xml.to_ascii_lowercase();
    if lower.contains("<!doctype") || lower.contains("<!entity") {
        return Err(CoreError::XmlParse(
            "XML DTD/ENTITY declarations are forbidden".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn normalize_etag(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}
