//! Extractor registry — maps host name strings to extractor instances.

use std::collections::HashMap;

use crate::extractor::{
    base::{Extractor, ExtractorError, RouteResolver},
    hosts::{
        city::CityExtractor, doodstream::DoodStreamExtractor, f16px::F16PxExtractor,
        fastream::FastreamExtractor, filelions::FileLionsExtractor, filemoon::FileMoonExtractor,
        gupload::GuploadExtractor, livetv::LiveTVExtractor, lulustream::LuluStreamExtractor,
        maxstream::MaxstreamExtractor, mixdrop::MixdropExtractor, okru::OkruExtractor,
        sportsonline::SportsonlineExtractor, streamhg::StreamHGExtractor,
        streamtape::StreamtapeExtractor, streamwish::StreamWishExtractor,
        supervideo::SupervideoExtractor, turbovidplay::TurboVidPlayExtractor,
        uqload::UqloadExtractor, vavoo::VavooExtractor, vidfast::VidFastExtractor,
        vidmoly::VidmolyExtractor, vidoza::VidozaExtractor, vixcloud::VixCloudExtractor,
        voe::VoeExtractor,
    },
};

type BoxExtractor = Box<dyn Extractor>;
type FactoryFn = fn(HashMap<String, String>, RouteResolver, Option<String>, u64) -> BoxExtractor;

/// Returns an extractor instance for the given `host` name (case-insensitive).
pub fn get_extractor(
    host: &str,
    request_headers: HashMap<String, String>,
    proxy_url: Option<String>,
    byparr_url: Option<String>,
    byparr_timeout: u64,
) -> Result<BoxExtractor, ExtractorError> {
    get_extractor_with_resolver(
        host,
        request_headers,
        RouteResolver::from_proxy_url(proxy_url),
        byparr_url,
        byparr_timeout,
    )
}

/// Like [`get_extractor`], but with full per-host transport-route resolution.
pub fn get_extractor_with_resolver(
    host: &str,
    request_headers: HashMap<String, String>,
    resolver: RouteResolver,
    byparr_url: Option<String>,
    byparr_timeout: u64,
) -> Result<BoxExtractor, ExtractorError> {
    let key = host.to_lowercase();

    // DoodStream needs byparr config — construct directly outside the generic registry.
    if key == "doodstream" {
        return Ok(Box::new(DoodStreamExtractor::new_with_resolver(
            request_headers,
            resolver,
            byparr_url,
            byparr_timeout,
        )));
    }

    macro_rules! extractors {
        ($($name:expr => $ty:ty),* $(,)?) => {{
            static MAP: std::sync::OnceLock<HashMap<&'static str, FactoryFn>> =
                std::sync::OnceLock::new();
            let m = MAP.get_or_init(|| {
                let mut m: HashMap<&'static str, FactoryFn> = HashMap::new();
                $(m.insert($name, |h, r, _, _| Box::new(<$ty>::new_with_resolver(h, r)));)*
                m
            });
            m
        }};
    }

    let registry = extractors!(
        "city"         => CityExtractor,
        "filelions"    => FileLionsExtractor,
        "filemoon"     => FileMoonExtractor,
        "f16px"        => F16PxExtractor,
        "gupload"      => GuploadExtractor,
        "uqload"       => UqloadExtractor,
        "mixdrop"      => MixdropExtractor,
        "streamtape"   => StreamtapeExtractor,
        "streamwish"   => StreamWishExtractor,
        "supervideo"   => SupervideoExtractor,
        "turbovidplay" => TurboVidPlayExtractor,
        "vixcloud"     => VixCloudExtractor,
        "okru"         => OkruExtractor,
        "maxstream"    => MaxstreamExtractor,
        "livetv"       => LiveTVExtractor,
        "lulustream"   => LuluStreamExtractor,
        "vavoo"        => VavooExtractor,
        "vidmoly"      => VidmolyExtractor,
        "vidoza"       => VidozaExtractor,
        "fastream"     => FastreamExtractor,
        "voe"          => VoeExtractor,
        "sportsonline" => SportsonlineExtractor,
        "streamhg"     => StreamHGExtractor,
        "vidfast"      => VidFastExtractor,
    );

    let factory = registry
        .get(key.as_str())
        .ok_or_else(|| ExtractorError::extract(format!("Unsupported host: {host}")))?;

    Ok(factory(
        request_headers,
        resolver,
        byparr_url,
        byparr_timeout,
    ))
}
