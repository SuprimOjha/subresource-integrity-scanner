use std::{
    collections::{HashMap, HashSet},
    fs,
    io::Write,
    net::IpAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use base64::{engine::general_purpose::STANDARD, Engine};
use futures_util::{stream, StreamExt};
use lol_html::{element, HtmlRewriter, Settings};
use napi::bindgen_prelude::*;
use napi_derive::napi;
use reqwest::{redirect::Policy, Client};
use scraper::{Html, Selector};
use sha2::{Digest, Sha256, Sha384, Sha512};
use tempfile::NamedTempFile;
use url::Url;
use walkdir::WalkDir;

const MAX_CONCURRENCY: usize = 12;

#[napi(object)]
pub struct ScriptReference {
    pub file: String,
    pub line: u32,
    pub src: String,
    pub integrity: Option<String>,
    pub discovered_by: String,
}

#[napi(object)]
pub struct NativeScanReport {
    pub files_scanned: u32,
    pub references: Vec<ScriptReference>,
    pub javascript_files: Vec<String>,
    pub errors: Vec<String>,
    pub fixed_files: Vec<String>,
}

#[napi(object)]
pub struct Verification {
    pub url: String,
    pub status: String,
    pub sha256: Option<String>,
    pub sha384: Option<String>,
    pub sha512: Option<String>,
    pub message: Option<String>,
    pub mismatched_references: Vec<String>,
}

#[derive(Clone)]
struct Hashes {
    sha256: String,
    sha384: String,
    sha512: String,
}

impl Hashes {
    fn from_bytes(bytes: &[u8]) -> Self {
        Self {
            sha256: STANDARD.encode(Sha256::digest(bytes)),
            sha384: STANDARD.encode(Sha384::digest(bytes)),
            sha512: STANDARD.encode(Sha512::digest(bytes)),
        }
    }

    fn sha384_sri(&self) -> String {
        format!("sha384-{}", self.sha384)
    }
}

fn normalize_url(raw: &str) -> Option<String> {
    let value = raw.trim();
    let value = if value.starts_with("//") {
        format!("https:{value}")
    } else {
        value.to_string()
    };
    let url = Url::parse(&value).ok()?;
    if url.scheme() == "http" || url.scheme() == "https" {
        Some(url.to_string())
    } else {
        None
    }
}

fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.octets()[0] == 0
                || (ip.octets()[0] == 100 && (64..=127).contains(&ip.octets()[1]))
                || (ip.octets()[0] == 198 && (ip.octets()[1] == 18 || ip.octets()[1] == 19))
        }
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip.is_multicast()
                || ip.to_ipv4_mapped().map(is_blocked_ip).unwrap_or(false)
        }
    }
}

fn blocked_literal(url: &Url) -> bool {
    let Some(host) = url.host_str() else { return true };
    if host.eq_ignore_ascii_case("localhost")
        || host.ends_with(".localhost")
        || host.ends_with(".local")
    {
        return true;
    }
    host.parse::<IpAddr>().map(is_blocked_ip).unwrap_or(false)
}

fn valid_digest(token: &str) -> Option<(&str, &str)> {
    let (algorithm, rest) = token.split_once('-')?;
    let digest = rest.split('?').next()?;
    let expected = match algorithm {
        "sha256" => 32,
        "sha384" => 48,
        "sha512" => 64,
        _ => return None,
    };
    let decoded = STANDARD.decode(digest).ok()?;
    if decoded.len() != expected
        || STANDARD.encode(decoded).trim_end_matches('=')
            != digest.trim_end_matches('=')
    {
        return None;
    }
    Some((algorithm, digest))
}

fn integrity_matches(value: &str, hashes: &Hashes) -> bool {
    let valid: Vec<(&str, &str)> = value
        .split_whitespace()
        .filter_map(valid_digest)
        .collect();

    let strength = |algorithm: &str| match algorithm {
        "sha256" => 1,
        "sha384" => 2,
        "sha512" => 3,
        _ => 0,
    };

    let strongest = valid.iter().map(|(a, _)| strength(a)).max().unwrap_or(0);
    if strongest == 0 {
        return false;
    }

    valid.iter().filter(|(a, _)| strength(a) == strongest).any(|(a, digest)| {
        match *a {
            "sha256" => *digest == hashes.sha256,
            "sha384" => *digest == hashes.sha384,
            "sha512" => *digest == hashes.sha512,
            _ => false,
        }
    })
}

fn line_number(source: &str, offset: usize) -> u32 {
    source.as_bytes()[..offset.min(source.len())]
        .iter()
        .filter(|byte| **byte == b'\n')
        .count() as u32 + 1
}

fn scan_files(directory: PathBuf, ignore: Vec<String>) -> Result<NativeScanReport, String> {
    let ignored: HashSet<String> = ignore.into_iter().collect();
    let selector = Selector::parse("script[src]").map_err(|e| e.to_string())?;
    let mut report = NativeScanReport {
        files_scanned: 0,
        references: Vec::new(),
        javascript_files: Vec::new(),
        errors: Vec::new(),
        fixed_files: Vec::new(),
    };

    let metadata = fs::metadata(&directory).map_err(|e| format!("{}: {e}", directory.display()))?;
    if metadata.is_file() {
        let ext = directory.extension().and_then(|v| v.to_str()).unwrap_or("").to_ascii_lowercase();
        if ext == "js" || ext == "mjs" || ext == "cjs" {
            report.javascript_files.push(directory.display().to_string());
            report.files_scanned = 1;
            return Ok(report);
        }
        if ext != "html" && ext != "htm" {
            return Err(format!("Expected an HTML or JavaScript file: {}", directory.display()));
        }
    } else if !metadata.is_dir() {
        return Err("Target is not a regular file or directory".into());
    }

    let entries = if metadata.is_file() {
        vec![directory.clone()]
    } else {
        WalkDir::new(&directory)
            .follow_links(false)
            .into_iter()
            .filter_entry(|entry| {
                if entry.file_type().is_symlink() {
                    return false;
                }
                if entry.file_type().is_dir() {
                    return !ignored.contains(&entry.file_name().to_string_lossy().to_string());
                }
                true
            })
            .filter_map(Result::ok)
            .filter(|entry| entry.file_type().is_file())
            .map(|entry| entry.into_path())
            .collect()
    };

    for path in entries {
        let extension = path.extension().and_then(|v| v.to_str()).unwrap_or("").to_ascii_lowercase();
        if extension == "js" || extension == "mjs" || extension == "cjs" {
            report.javascript_files.push(path.display().to_string());
            report.files_scanned += 1;
            continue;
        }
        if extension != "html" && extension != "htm" {
            continue;
        }

        let bytes = match fs::read(&path) {
            Ok(value) => value,
            Err(error) => {
                report.errors.push(format!("{}: {error}", path.display()));
                continue;
            }
        };
        let source = String::from_utf8_lossy(&bytes);
        let document = Html::parse_document(&source);
        report.files_scanned += 1;

        let mut search_from = 0usize;
        for element in document.select(&selector) {
            let Some(src) = element.value().attr("src") else { continue };
            let Some(url) = normalize_url(src) else { continue };
            let tag = element.html();
            let offset = source[search_from..].find(&tag).map(|n| search_from + n);
            if let Some(offset) = offset {
                search_from = offset + tag.len();
            }
            report.references.push(ScriptReference {
                file: path.display().to_string(),
                line: offset.map(|n| line_number(&source, n)).unwrap_or(1),
                src: url,
                integrity: element.value().attr("integrity").map(str::to_string),
                discovered_by: "html".into(),
            });
        }
    }

    Ok(report)
}

async fn download_hashes(client: &Client, raw_url: &str, max_bytes: usize) -> Result<Hashes, String> {
    let url = Url::parse(raw_url).map_err(|e| e.to_string())?;
    if !matches!(url.scheme(), "http" | "https") || url.username() != "" || url.password().is_some() {
        return Err("Only credential-free HTTP(S) URLs are allowed".into());
    }
    if blocked_literal(&url) {
        return Err("Local/private IP destinations are blocked".into());
    }
    let host = url.host_str().ok_or_else(|| "URL has no hostname".to_string())?;
    let port = url.port_or_known_default().ok_or_else(|| "URL has no valid port".to_string())?;
    let resolved = tokio::net::lookup_host((host, port)).await.map_err(|e| e.to_string())?;
    let addresses: Vec<IpAddr> = resolved.map(|address| address.ip()).collect();
    if addresses.is_empty() || addresses.iter().any(|ip| is_blocked_ip(*ip)) {
        return Err("Hostname resolves to a private or reserved IP address; request blocked".into());
    }

    let response = client.get(url).send().await.map_err(|e| e.to_string())?
        .error_for_status().map_err(|e| e.to_string())?;
    if response.content_length().map(|n| n > max_bytes as u64).unwrap_or(false) {
        return Err(format!("Response exceeds {max_bytes} bytes"));
    }

    let mut stream = response.bytes_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| e.to_string())?;
        if bytes.len() + chunk.len() > max_bytes {
            return Err(format!("Response exceeds {max_bytes} bytes"));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(Hashes::from_bytes(&bytes))
}

#[napi]
pub fn scan_directory(directory: String, ignore: Vec<String>) -> napi::Result<NativeScanReport> {
    let report = scan_files(PathBuf::from(directory), ignore)
        .map_err(Error::from_reason)?;
    Ok(report)
}

#[napi]
pub async fn verify_references(
    references: Vec<ScriptReference>,
    timeout_ms: u32,
    max_bytes: u32,
) -> napi::Result<Vec<Verification>> {
    let client = Client::builder()
        .timeout(Duration::from_millis(timeout_ms.max(1) as u64))
        .connect_timeout(Duration::from_secs(5))
        .redirect(Policy::none())
        .user_agent("sri-scanner/1.2")
        .build()
        .map_err(|e| Error::from_reason(e.to_string()))?;

    let grouped: HashMap<String, Vec<ScriptReference>> = {
        let mut groups: HashMap<String, Vec<ScriptReference>> = HashMap::new();
        for reference in references {
            if let Some(url) = normalize_url(&reference.src) {
                groups.entry(url).or_default().push(reference);
            }
        }
        groups
    };

    let results = stream::iter(grouped.into_iter().map(|(url, refs)| {
        let client = client.clone();
        async move {
            let result = download_hashes(&client, &url, max_bytes.max(1) as usize).await;
            (url, refs, result)
        }
    }))
    .buffer_unordered(MAX_CONCURRENCY)
    .collect::<Vec<_>>()
    .await;

    let mut output = Vec::with_capacity(results.len());
    for (url, refs, result) in results {
        match result {
            Err(error) => output.push(Verification {
                url,
                status: "unverifiable".into(),
                sha256: None,
                sha384: None,
                sha512: None,
                message: Some(error),
                mismatched_references: Vec::new(),
            }),
            Ok(hashes) => {
                let mut mismatches = Vec::new();
                let mut has_missing = false;
                let mut has_invalid = false;
                for reference in refs {
                    match reference.integrity.as_deref() {
                        None => has_missing = true,
                        Some(value) => {
                            if !value.split_whitespace().any(|token| valid_digest(token).is_some()) {
                                has_invalid = true;
                            }
                            if value.split_whitespace().any(|token| valid_digest(token).is_some())
                                && !integrity_matches(value, &hashes)
                            {
                                mismatches.push(format!("{}:{}", reference.file, reference.line));
                            }
                        }
                    }
                }
                let status = if !mismatches.is_empty() {
                    "mismatch"
                } else if has_missing || has_invalid {
                    "missing"
                } else {
                    "match"
                };
                output.push(Verification {
                    url,
                    status: status.into(),
                    sha256: Some(hashes.sha256),
                    sha384: Some(hashes.sha384),
                    sha512: Some(hashes.sha512),
                    message: if status == "match" { None } else {
                        Some(if has_missing {
                            "Remote bytes downloaded; one or more references have no integrity attribute. Candidate hashes are provided.".into()
                        } else if has_invalid {
                            "No valid SRI token is declared for one or more references.".into()
                        } else {
                            "One or more declared SRI digests do not match the downloaded bytes.".into()
                        })
                    },
                    mismatched_references: mismatches,
                });
            }
        }
    }
    Ok(output)
}

#[napi]
pub async fn apply_html_fixes(
    references: Vec<ScriptReference>,
    timeout_ms: u32,
    max_bytes: u32,
) -> napi::Result<Vec<String>> {
    let missing: Vec<ScriptReference> = references.into_iter()
        .filter(|reference| reference.integrity.is_none())
        .collect();

    let verifications = verify_references(missing.clone(), timeout_ms, max_bytes).await?;
    let hashes: HashMap<String, String> = verifications.into_iter()
        .filter(|item| item.status == "missing")
        .filter_map(|item| item.sha384.map(|hash| (item.url, format!("sha384-{hash}"))))
        .collect();

    let mut by_file: HashMap<String, HashMap<String, String>> = HashMap::new();
    for reference in missing {
        if let Some(hash) = hashes.get(&reference.src) {
            by_file.entry(reference.file).or_default()
                .insert(reference.src, hash.clone());
        }
    }

    let mut fixed = Vec::new();
    for (file, url_hashes) in by_file {
        let original = fs::read(&file).map_err(|e| Error::from_reason(e.to_string()))?;
        let shared = url_hashes.clone();
        let mut output = Vec::new();
        let mut rewriter = HtmlRewriter::new(
            Settings {
                element_content_handlers: vec![
                    element!("script[src]", move |element| {
                        if element.get_attribute("integrity").is_some() {
                            return Ok(());
                        }
                        let Some(src) = element.get_attribute("src") else { return Ok(()) };
                        let Some(url) = normalize_url(&src) else { return Ok(()) };
                        if let Some(hash) = shared.get(&url) {
                            element.set_attribute("integrity", hash)?;
                            element.set_attribute("crossorigin", "anonymous")?;
                        }
                        Ok(())
                    }),
                ],
                ..Settings::default()
            },
            |chunk: &[u8]| output.extend_from_slice(chunk),
        );
        rewriter.write(&original).map_err(|e| Error::from_reason(e.to_string()))?;
        rewriter.end().map_err(|e| Error::from_reason(e.to_string()))?;

        let parent = Path::new(&file).parent().unwrap_or(Path::new("."));
        let mut temporary = NamedTempFile::new_in(parent)
            .map_err(|e| Error::from_reason(e.to_string()))?;
        temporary.write_all(&output).map_err(|e| Error::from_reason(e.to_string()))?;
        temporary.as_file().sync_all().map_err(|e| Error::from_reason(e.to_string()))?;
        temporary.persist(&file).map_err(|e| Error::from_reason(e.to_string()))?;
        fixed.push(file);
    }
    Ok(fixed)
}
