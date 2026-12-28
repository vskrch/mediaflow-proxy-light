//! Hardware encoder detection.
//!
//! Runs `ffmpeg -encoders` once at startup, then caches the best available
//! H.264 encoder (hardware > software fallback).

use std::process::Stdio;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::process::Command;

static BEST_ENCODER: OnceLock<&'static str> = OnceLock::new();

const HW_ENCODERS: &[&str] = &[
    "h264_nvenc",        // NVIDIA
    "h264_videotoolbox", // Apple
    "h264_vaapi",        // VA-API (Intel/AMD Linux)
    "h264_qsv",          // Intel Quick Sync
    "h264_amf",          // AMD (Windows)
];
pub(crate) const SW_ENCODER: &str = "libx264";

/// Return the ffmpeg binary path: `$FFMPEG_PATH` or `"ffmpeg"`.
pub fn ffmpeg_bin() -> String {
    std::env::var("FFMPEG_PATH")
        .ok()
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| "ffmpeg".to_string())
}

/// Detect and cache the best available H.264 encoder.
pub async fn detect_encoder() -> &'static str {
    detect_encoder_with_preference(true).await
}

/// Detect and cache the encoder, honouring the `prefer_gpu` setting.
pub async fn detect_encoder_with_preference(prefer_gpu: bool) -> &'static str {
    if !prefer_gpu {
        return SW_ENCODER;
    }
    if let Some(enc) = BEST_ENCODER.get() {
        return enc;
    }

    let enc = find_best_encoder(&ffmpeg_bin()).await;
    let _ = BEST_ENCODER.set(enc);
    enc
}

/// Return the cached encoder, or `libx264` if detection hasn't run yet.
pub fn cached_encoder() -> &'static str {
    BEST_ENCODER.get().copied().unwrap_or(SW_ENCODER)
}

/// Run ffmpeg quietly with no stdin, giving up after five seconds.
async fn run_ffmpeg(bin: &str, args: &[&str]) -> Option<std::process::Output> {
    let mut command = Command::new(bin);
    command.args(args).stdin(Stdio::null()).kill_on_drop(true);
    tokio::time::timeout(Duration::from_secs(5), command.output())
        .await
        .ok()?
        .ok()
}

/// Being listed only means ffmpeg was built with the encoder, not that the
/// hardware is there, so each candidate has to encode a frame.
async fn find_best_encoder(bin: &str) -> &'static str {
    let Some(listed) = run_ffmpeg(bin, &["-hide_banner", "-v", "quiet", "-encoders"]).await else {
        return SW_ENCODER;
    };
    let listed = String::from_utf8_lossy(&listed.stdout);

    for &enc in HW_ENCODERS {
        if !listed.contains(enc) {
            continue;
        }
        let probe = [
            "-v",
            "quiet",
            "-f",
            "lavfi",
            "-i",
            "color=size=256x256:duration=0.1",
            "-c:v",
            enc,
            "-f",
            "null",
            "-",
        ];
        if run_ffmpeg(bin, &probe)
            .await
            .is_some_and(|o| o.status.success())
        {
            tracing::info!("Transcode: selected hardware encoder {enc}");
            return enc;
        }
    }

    tracing::info!("Transcode: no usable hardware encoder, falling back to {SW_ENCODER}");
    SW_ENCODER
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cached_encoder_fallback() {
        let _ = cached_encoder();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn listed_encoder_without_hardware_is_skipped() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("fake-ffmpeg");
        std::fs::write(
            &script,
            "#!/bin/sh\ncase \"$*\" in\n*-encoders*) echo h264_nvenc h264_qsv;;\n\
             *h264_qsv*) exit 0;;\n*) exit 1;;\nesac\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            find_best_encoder(script.to_str().unwrap()).await,
            "h264_qsv"
        );
    }
}
