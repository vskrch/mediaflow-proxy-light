//! FFmpeg transcoding pipeline.
//!
//! Spawns an `ffmpeg` subprocess that reads an HTTP(S) URL (or `pipe:0`) and
//! streams fragmented MP4 or MPEG-TS bytes from stdout. The child process is
//! tied to the returned stream and killed if the client disconnects.

use bytes::Bytes;
use futures::{Stream, StreamExt};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStdout, Command};
use tokio::task::JoinHandle;
use tokio_util::io::ReaderStream;

use crate::config::TranscodeConfig;
use crate::error::{AppError, AppResult};
use crate::transcode::hw_detect::{detect_encoder_with_preference, ffmpeg_bin, SW_ENCODER};
use crate::utils::url::url_host_only;

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct TranscodeSettings {
    pub prefer_gpu: bool,
    pub video_bitrate: String,
    pub audio_bitrate: u32,
}

impl Default for TranscodeSettings {
    fn default() -> Self {
        Self {
            prefer_gpu: true,
            video_bitrate: "4M".to_string(),
            audio_bitrate: 192000,
        }
    }
}

impl From<&TranscodeConfig> for TranscodeSettings {
    fn from(config: &TranscodeConfig) -> Self {
        Self {
            prefer_gpu: config.prefer_gpu,
            video_bitrate: config.video_bitrate.clone(),
            audio_bitrate: config.audio_bitrate,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TranscodeOptions {
    /// Input format hint (e.g. `"mpegts"`, `"matroska"`). `None` = auto-detect.
    pub input_format: Option<String>,
    /// Seek to this position (seconds) before transcoding.
    pub start_time: Option<f64>,
    /// Output container format.
    pub output_format: OutputFormat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    /// Fragmented MP4 (fMP4 with `frag_keyframe+empty_moov`).
    FragmentedMp4,
    /// MPEG-TS.
    MpegTs,
}

impl Default for TranscodeOptions {
    fn default() -> Self {
        Self {
            input_format: None,
            start_time: None,
            output_format: OutputFormat::FragmentedMp4,
        }
    }
}

// ---------------------------------------------------------------------------
// Input validation
// ---------------------------------------------------------------------------

fn is_local_ffmpeg_input(input: &str) -> bool {
    if input.starts_with("pipe:") {
        return true;
    }
    match url::Url::parse(input) {
        Ok(url) => url.scheme() == "file",
        Err(_) => true,
    }
}

/// Validate an ffmpeg input URL.
///
/// Only `http://` and `https://` are accepted. In WARP mode remote URLs keep
/// the existing explicit refusal message because ffmpeg cannot use the SOCKS
/// proxy.
pub fn check_ffmpeg_input(input: &str, warp_enabled: bool) -> AppResult<()> {
    if warp_enabled && !is_local_ffmpeg_input(input) {
        return Err(AppError::Transcode(
            "WARP mode is enabled, but ffmpeg cannot use the WARP SOCKS5 proxy; \
             remote URL input is refused in transcode_url (use pipe: or a local file)"
                .to_string(),
        ));
    }
    match url::Url::parse(input) {
        Ok(url) if matches!(url.scheme(), "http" | "https") => Ok(()),
        _ => Err(AppError::BadRequest(
            "Only http/https URLs are allowed as transcode input".to_string(),
        )),
    }
}

fn validate_input(input: &str) -> AppResult<()> {
    check_ffmpeg_input(input, crate::warp::is_enabled())
}

fn format_num(value: f64) -> String {
    let mut s = format!("{value:.6}");
    while s.ends_with('0') {
        s.pop();
    }
    if s.ends_with('.') {
        s.pop();
    }
    if s.is_empty() {
        "0".to_string()
    } else {
        s
    }
}

fn headers_arg(headers: &[(String, String)]) -> Option<String> {
    if headers.is_empty() {
        None
    } else {
        Some(
            headers
                .iter()
                .map(|(k, v)| format!("{k}: {v}\r\n"))
                .collect(),
        )
    }
}

/// Protocols ffmpeg and ffprobe may open: no `file:`, `concat:` or similar.
/// `httpproxy` is what HTTPS through `http_proxy` uses.
const PROTOCOLS: &str = "http,https,tcp,tls,crypto,httpproxy";

// ---------------------------------------------------------------------------
// Argument / process builders
// ---------------------------------------------------------------------------

pub(crate) fn build_ffmpeg_args(
    input: &str,
    opts: &TranscodeOptions,
    duration: Option<f64>,
    request_headers: &[(String, String)],
    settings: &TranscodeSettings,
    encoder: &str,
) -> Vec<String> {
    let (output_format_flag, _content_type) = match opts.output_format {
        OutputFormat::FragmentedMp4 => ("mp4", "video/mp4"),
        OutputFormat::MpegTs => ("mpegts", "video/mp2t"),
    };

    let movflags = if opts.output_format == OutputFormat::FragmentedMp4 {
        "frag_keyframe+empty_moov"
    } else {
        ""
    };

    let mut args: Vec<String> = vec![
        "-hide_banner".into(),
        "-loglevel".into(),
        "warning".into(),
        "-nostdin".into(),
        "-protocol_whitelist".into(),
        if input.starts_with("pipe:") {
            format!("{PROTOCOLS},pipe")
        } else {
            PROTOCOLS.to_string()
        },
    ];

    if let Some(ss) = opts.start_time {
        if ss.is_finite() {
            args.push("-ss".into());
            args.push(format_num(ss));
        }
    }

    if let Some(ref fmt) = opts.input_format {
        args.push("-f".into());
        args.push(fmt.clone());
    }

    if let Some(header_str) = headers_arg(request_headers) {
        args.push("-headers".into());
        args.push(header_str);
    }

    args.push("-i".into());
    args.push(input.to_string());

    if let Some(dur) = duration {
        if dur.is_finite() && dur > 0.0 {
            args.push("-t".into());
            args.push(format_num(dur));
        }
    }

    args.push("-c:v".into());
    args.push(encoder.to_string());
    args.push("-b:v".into());
    args.push(settings.video_bitrate.clone());
    args.push("-c:a".into());
    args.push("aac".into());
    args.push("-b:a".into());
    args.push(settings.audio_bitrate.to_string());

    if !movflags.is_empty() {
        args.push("-movflags".into());
        args.push(movflags.into());
    }

    if opts.output_format == OutputFormat::MpegTs {
        if let Some(ss) = opts.start_time {
            if ss.is_finite() && ss > 0.0 {
                // Keep timestamps continuous across independently cut HLS segments.
                args.push("-output_ts_offset".into());
                args.push(format_num(ss));
            }
        }
    }

    args.extend(["-f".into(), output_format_flag.to_string(), "pipe:1".into()]);
    args
}

type FfmpegStream = Pin<Box<dyn Stream<Item = Result<Bytes, AppError>> + Send>>;

/// How much of ffmpeg's stderr is kept for the failure report.
const STDERR_TAIL: usize = 4096;
/// Longer lines are dropped whole: a cut one could keep the query of a URL
/// without the scheme that marks it for redaction.
const STDERR_LINE: usize = 16 * 1024;

#[derive(Default)]
struct StderrTail {
    line: Vec<u8>,
    overlong: bool,
    text: String,
}

impl StderrTail {
    fn push(&mut self, chunk: &[u8], input: &str) {
        for &byte in chunk {
            if byte == b'\n' || byte == b'\r' {
                self.end_line(input);
            } else if self.line.len() < STDERR_LINE {
                self.line.push(byte);
            } else {
                self.overlong = true;
            }
        }
    }

    fn end_line(&mut self, input: &str) {
        let line = std::mem::take(&mut self.line);
        if std::mem::take(&mut self.overlong) {
            self.text.push_str("[long line omitted]\n");
        } else if !line.is_empty() {
            self.text
                .push_str(&redact_urls(&String::from_utf8_lossy(&line), input));
            self.text.push('\n');
        }
        let mut cut = self.text.len().saturating_sub(STDERR_TAIL);
        while !self.text.is_char_boundary(cut) {
            cut += 1;
        }
        self.text.drain(..cut);
    }
}

/// Reduce every HTTP(S) URL to its host: input URLs carry credentials.
fn redact_urls(line: &str, input: &str) -> String {
    // The input goes first, whole, because it may contain spaces.
    let line = if input.starts_with("http") {
        line.replace(input, &url_host_only(input))
    } else {
        line.to_string()
    };
    // ASCII lowercasing keeps byte offsets.
    let lower = line.to_ascii_lowercase();
    let mut out = String::with_capacity(line.len());
    let mut done = 0;
    while let Some(at) = ["http://", "https://"]
        .iter()
        .filter_map(|scheme| lower[done..].find(scheme))
        .min()
    {
        let start = done + at;
        let end = line[start..]
            .find(char::is_whitespace)
            .map_or(line.len(), |n| start + n);
        out.push_str(&line[done..start]);
        out.push_str(&url_host_only(&line[start..end]));
        done = end;
    }
    out.push_str(&line[done..]);
    out
}

struct Running {
    child: Child,
    stdout: ReaderStream<ChildStdout>,
    stderr: Arc<Mutex<StderrTail>>,
    drain: JoinHandle<()>,
    host: String,
}

impl Running {
    /// Reap ffmpeg after its output ended and report a failed run.
    async fn finish(mut self) -> AppResult<()> {
        let status = self.child.wait().await;
        if status.as_ref().is_ok_and(|s| s.success()) {
            return Ok(());
        }
        // Bounded in case something else still holds the pipe open.
        let _ = tokio::time::timeout(Duration::from_secs(2), &mut self.drain).await;
        let reason = match status {
            Ok(status) => status.to_string(),
            Err(e) => format!("wait failed: {e}"),
        };
        let tail = self
            .stderr
            .lock()
            .map(|t| t.text.clone())
            .unwrap_or_default();
        tracing::warn!("ffmpeg failed for {} ({reason}): {tail}", self.host);
        Err(AppError::Upstream(format!("ffmpeg failed ({reason})")))
    }
}

/// Stream the child's stdout. The stream ends with an error if ffmpeg failed,
/// so that truncated output never looks complete. Dropping it kills the child.
fn output_stream(mut child: Child, input: &str) -> AppResult<FfmpegStream> {
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| AppError::Transcode("ffmpeg stdout not available".into()))?;
    let mut pipe = child
        .stderr
        .take()
        .ok_or_else(|| AppError::Transcode("ffmpeg stderr not available".into()))?;
    let host = if input.starts_with("pipe:") {
        input.to_string()
    } else {
        url_host_only(input)
    };
    let stderr = Arc::new(Mutex::new(StderrTail::default()));
    let tail = Arc::clone(&stderr);
    let input = input.to_string();
    // Drained all along, or a full pipe would block ffmpeg.
    let drain = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok(n @ 1..) = pipe.read(&mut buf).await {
            if let Ok(mut tail) = tail.lock() {
                tail.push(&buf[..n], &input);
            }
        }
        if let Ok(mut tail) = tail.lock() {
            tail.end_line(&input);
        }
    });
    let running = Running {
        child,
        stdout: ReaderStream::new(stdout),
        stderr,
        drain,
        host,
    };
    Ok(Box::pin(futures::stream::unfold(
        Some(running),
        |running| async move {
            let mut running = running?;
            match running.stdout.next().await {
                Some(Ok(bytes)) => Some((Ok(bytes), Some(running))),
                Some(Err(e)) => Some((
                    Err(AppError::Upstream(format!("ffmpeg stream read error: {e}"))),
                    None,
                )),
                None => running.finish().await.err().map(|e| (Err(e), None)),
            }
        },
    )))
}

async fn spawn_with_bin(
    bin: &str,
    input: &str,
    opts: TranscodeOptions,
    request_headers: Vec<(String, String)>,
    settings: &TranscodeSettings,
    duration: Option<f64>,
) -> AppResult<FfmpegStream> {
    validate_input(input)?;
    let encoder = if settings.prefer_gpu {
        detect_encoder_with_preference(true).await
    } else {
        SW_ENCODER
    };
    let args = build_ffmpeg_args(input, &opts, duration, &request_headers, settings, encoder);

    tracing::debug!("Starting ffmpeg transcode for {}", url_host_only(input));

    let mut command = Command::new(bin);
    command
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let child = command
        .spawn()
        .map_err(|e| AppError::Transcode(format!("Failed to spawn ffmpeg: {e}")))?;
    output_stream(child, input)
}

// ---------------------------------------------------------------------------
// Transcode API
// ---------------------------------------------------------------------------

/// Fetch `input_url` and transcode it via ffmpeg, returning output as `Bytes`.
///
/// The HTTP handlers use [`stream_transcode_url`] instead so output is never
/// buffered in memory.
pub async fn transcode_url(
    input_url: &str,
    opts: TranscodeOptions,
    request_headers: Vec<(String, String)>,
) -> AppResult<Bytes> {
    let settings = TranscodeSettings::default();
    let mut stream = spawn_with_bin(
        &ffmpeg_bin(),
        input_url,
        opts,
        request_headers,
        &settings,
        None,
    )
    .await?;
    let mut out = Vec::new();
    while let Some(chunk) = stream.next().await {
        out.extend_from_slice(&chunk?);
    }
    Ok(Bytes::from(out))
}

/// Spawn ffmpeg for an HTTP(S) input URL and stream its stdout.
///
/// Returns once there is output, so that a run which fails before producing
/// any is an error here and not a broken `200`. Dropping the returned stream kills the ffmpeg child process.
pub async fn stream_transcode_url(
    input_url: &str,
    opts: TranscodeOptions,
    request_headers: Vec<(String, String)>,
    settings: &TranscodeSettings,
    duration: Option<f64>,
) -> AppResult<impl Stream<Item = Result<Bytes, AppError>>> {
    let mut stream = spawn_with_bin(
        &ffmpeg_bin(),
        input_url,
        opts,
        request_headers,
        settings,
        duration,
    )
    .await?;
    let first = match stream.next().await {
        Some(Err(e)) => return Err(e),
        first => first.into_iter(),
    };
    Ok(futures::stream::iter(first).chain(stream))
}

/// Spawn ffmpeg with `pipe:0` as input and stream its stdout.
///
/// Input bytes are written by a separate task so ffmpeg's stdout can be read
/// concurrently and cannot deadlock on a full pipe.
pub async fn transcode_bytes_to_stream(
    input_data: Bytes,
    opts: TranscodeOptions,
) -> AppResult<impl Stream<Item = Result<Bytes, AppError>>> {
    let settings = TranscodeSettings::default();
    let encoder = if settings.prefer_gpu {
        detect_encoder_with_preference(true).await
    } else {
        SW_ENCODER
    };
    let args = build_ffmpeg_args("pipe:0", &opts, None, &[], &settings, encoder);
    let mut child = Command::new(ffmpeg_bin())
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| AppError::Transcode(format!("Failed to spawn ffmpeg: {e}")))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| AppError::Transcode("ffmpeg stdin not available".into()))?;
    tokio::spawn(async move {
        if let Err(e) = stdin.write_all(&input_data).await {
            tracing::warn!("ffmpeg stdin write failed: {e}");
        }
        let _ = stdin.shutdown().await;
    });

    output_stream(child, "pipe:0")
}

// ---------------------------------------------------------------------------
// ffprobe duration
// ---------------------------------------------------------------------------

/// Return the ffprobe binary path. Prefers `FFPROBE_PATH`; otherwise looks for
/// an `ffprobe` sibling next to `FFMPEG_PATH`, then falls back to `ffprobe`.
pub fn ffprobe_bin() -> String {
    if let Ok(path) = std::env::var("FFPROBE_PATH") {
        if !path.is_empty() {
            return path;
        }
    }
    if let Ok(ffmpeg) = std::env::var("FFMPEG_PATH") {
        if !ffmpeg.is_empty() {
            let ffmpeg_path = std::path::Path::new(&ffmpeg);
            if let Some(parent) = ffmpeg_path.parent() {
                let candidate = parent.join("ffprobe");
                if candidate.exists() {
                    return candidate.to_string_lossy().into_owned();
                }
            }
        }
    }
    "ffprobe".to_string()
}

pub(crate) fn parse_duration_output(stdout: &str) -> Option<f64> {
    let line = stdout.lines().map(str::trim).find(|l| !l.is_empty())?;
    let value: f64 = line.parse().ok()?;
    if value.is_finite() && value > 0.0 {
        Some(value)
    } else {
        None
    }
}

async fn probe_duration_with_bin(
    bin: &str,
    input_url: &str,
    headers: &[(String, String)],
) -> Option<f64> {
    let mut command = Command::new(bin);
    command.args([
        "-v",
        "error",
        "-show_entries",
        "format=duration",
        "-of",
        "default=noprint_wrappers=1:nokey=1",
        "-protocol_whitelist",
        PROTOCOLS,
    ]);
    if let Some(header_str) = headers_arg(headers) {
        command.arg("-headers");
        command.arg(header_str);
    }
    command
        .arg(input_url)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let output =
        match tokio::time::timeout(std::time::Duration::from_secs(15), command.output()).await {
            Ok(Ok(output)) => output,
            _ => return None,
        };
    if !output.status.success() {
        return None;
    }
    parse_duration_output(&String::from_utf8_lossy(&output.stdout))
}

/// Probe the duration (seconds) of `input_url` with ffprobe. Returns `None`
/// when the duration is unknown or ffprobe fails.
pub async fn probe_duration(input_url: &str, headers: &[(String, String)]) -> Option<f64> {
    validate_input(input_url).ok()?;
    let bin = ffprobe_bin();
    probe_duration_with_bin(&bin, input_url, headers).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> TranscodeSettings {
        TranscodeSettings {
            prefer_gpu: false,
            video_bitrate: "2500k".to_string(),
            audio_bitrate: 128000,
        }
    }

    #[test]
    fn input_must_be_http_or_https() {
        assert!(check_ffmpeg_input("http://example.com/a.mp4", false).is_ok());
        assert!(check_ffmpeg_input("https://example.com/a.mp4", false).is_ok());
        for bad in [
            "file:///etc/passwd",
            "/etc/passwd",
            "concat:http://example.com/a|http://example.com/b",
            "subfile:http://example.com/a",
            "pipe:0",
        ] {
            assert!(
                check_ffmpeg_input(bad, false).is_err(),
                "{bad} must be rejected"
            );
        }
    }

    #[test]
    fn warp_refuses_remote_url_and_keeps_message() {
        let err = check_ffmpeg_input("https://example.com/a.mp4", true)
            .expect_err("WARP must refuse remote URL");
        assert!(err.to_string().contains("WARP"));
        // Local paths still fail the http/https-only rule.
        assert!(check_ffmpeg_input("/tmp/movie.mkv", true).is_err());
    }

    #[test]
    fn ffmpeg_args_honour_all_settings_and_continuous_timestamps() {
        let opts = TranscodeOptions {
            input_format: Some("mpegts".into()),
            start_time: Some(12.5),
            output_format: OutputFormat::MpegTs,
        };
        let args = build_ffmpeg_args(
            "https://example.com/video.mkv",
            &opts,
            Some(6.0),
            &[("Referer".into(), "https://ref.example/".into())],
            &settings(),
            "libx264",
        );
        let joined = args.join(" ");
        assert!(joined.contains("-nostdin"));
        assert!(joined.contains("-protocol_whitelist http,https,tcp,tls,crypto"));
        assert!(joined.contains("-ss 12.5"));
        assert!(joined.contains("-t 6"));
        assert!(joined.contains("-i https://example.com/video.mkv"));
        assert!(joined.contains("-c:v libx264"));
        assert!(joined.contains("-b:v 2500k"));
        assert!(joined.contains("-c:a aac"));
        assert!(joined.contains("-b:a 128000"));
        assert!(joined.contains("-output_ts_offset 12.5"));
        assert!(joined.contains("-f mpegts pipe:1"));
        assert!(joined.contains("-headers Referer: https://ref.example/"));
    }

    #[test]
    fn pipe_input_may_open_the_pipe_protocol_only_then() {
        let whitelist = |input: &str| {
            let args = build_ffmpeg_args(
                input,
                &TranscodeOptions::default(),
                None,
                &[],
                &settings(),
                "libx264",
            );
            let at = args
                .iter()
                .position(|a| a == "-protocol_whitelist")
                .unwrap();
            args[at + 1].split(',').any(|p| p == "pipe")
        };
        assert!(whitelist("pipe:0"));
        assert!(!whitelist("http://example.com/a"));
    }

    #[test]
    fn duration_parser_handles_unknown_and_valid() {
        assert_eq!(parse_duration_output("12.5\n"), Some(12.5));
        assert_eq!(parse_duration_output("  \n42\n"), Some(42.0));
        assert_eq!(parse_duration_output(""), None);
        assert_eq!(parse_duration_output("N/A\n"), None);
        assert_eq!(parse_duration_output("0\n"), None);
        assert_eq!(parse_duration_output("-3\n"), None);
        assert_eq!(parse_duration_output("NaN\n"), None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn output_is_streamed_and_child_is_killed_on_drop() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("pid");
        let args_file = dir.path().join("args");
        let script = dir.path().join("fake-ffmpeg");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\necho $$ > '{}'\nprintf '%s' \"$*\" > '{}'\nprintf 'FIRST'\nsleep 30\n",
                pid_file.display(),
                args_file.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let stream = spawn_with_bin(
            script.to_str().unwrap(),
            "http://example.com/movie.mkv",
            TranscodeOptions::default(),
            Vec::new(),
            &settings(),
            None,
        )
        .await
        .expect("spawn fake ffmpeg");
        let mut stream = stream;

        let first = tokio::time::timeout(std::time::Duration::from_secs(15), stream.next())
            .await
            .expect("first chunk must arrive before process exits")
            .expect("stream item")
            .expect("chunk ok");
        assert_eq!(&first[..], b"FIRST");

        let pid: u32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let args = std::fs::read_to_string(&args_file).unwrap();
        assert!(args.contains("-nostdin"));
        assert!(args.contains("-b:v 2500k"));

        drop(stream);
        let mut gone = false;
        for _ in 0..100 {
            // A killed child stays a zombie until tokio reaps it.
            let state = Command::new("ps")
                .args(["-o", "stat=", "-p", &pid.to_string()])
                .output()
                .await
                .expect("run ps");
            let state = String::from_utf8_lossy(&state.stdout);
            let alive = !state.trim().is_empty() && !state.trim().starts_with('Z');
            if !alive {
                gone = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(gone, "ffmpeg child must be killed when the client leaves");
    }

    #[test]
    fn stderr_tail_is_bounded_and_keeps_no_url_credentials() {
        let input = "http://u:pw@in.example/a b.mp4?token=sekrit";
        let mut tail = StderrTail::default();
        for _ in 0..500 {
            tail.push("noise \u{e9}\u{e9}\u{e9}\n".as_bytes(), input);
        }
        tail.push(
            b"x HTTPS://u:pw@cdn.example:8443/p?sig=sekrit: 404\r\n",
            input,
        );
        tail.push(format!("{input}: failed\n").as_bytes(), input);
        let long = format!("http://h.example/{}?k=sekrit\n", "a".repeat(STDERR_LINE));
        tail.push(long.as_bytes(), input);
        tail.push(b"end", input);
        tail.end_line(input);
        assert!(tail.text.len() <= STDERR_TAIL);
        for secret in ["sekrit", "pw@", "b.mp4"] {
            assert!(!tail.text.contains(secret), "{}", tail.text);
        }
        assert!(tail
            .text
            .ends_with("x cdn.example:8443 404\nin.example: failed\n[long line omitted]\nend\n"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn probe_duration_reads_ffprobe_stdout() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("fake-ffprobe");
        std::fs::write(
            &script,
            "#!/bin/sh\ncase \"$*\" in *'-protocol_whitelist http,'*) printf '123.5\\n';; esac\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let duration = probe_duration_with_bin(
            script.to_str().unwrap(),
            "http://example.com/movie.mkv",
            &[],
        )
        .await;
        assert_eq!(duration, Some(123.5));

        let bad = dir.path().join("bad-ffprobe");
        std::fs::write(&bad, "#!/bin/sh\necho N/A\n").unwrap();
        std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            probe_duration_with_bin(bad.to_str().unwrap(), "http://example.com/x", &[]).await,
            None
        );
    }
}
