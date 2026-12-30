/// In-process TTL cache backed by `moka`.
///
/// Used as the no-Redis fallback for all caching operations.
use bytes::Bytes;
use moka::future::Cache;
use std::time::Duration;

/// A named, bounded in-memory cache with per-entry TTL.
#[derive(Clone)]
pub struct LocalCache {
    inner: Cache<String, Bytes>,
}

impl LocalCache {
    /// Create a new cache with `max_capacity` entries and a default `ttl`.
    pub fn new(max_capacity: u64, ttl: Duration) -> Self {
        let inner = Cache::builder()
            .max_capacity(max_capacity)
            .time_to_live(ttl)
            .build();
        Self { inner }
    }

    /// Charge at least one slot per entry, even for tiny manifests.
    pub fn with_byte_budget(max_entries: u64, max_bytes: u64, ttl: Duration) -> Self {
        let slot = max_bytes / max_entries.max(1);
        let inner = Cache::builder()
            .max_capacity(max_bytes)
            .weigher(move |key: &String, value: &Bytes| {
                let bytes = key.len().saturating_add(value.len()) as u64;
                bytes.max(slot).min(u32::MAX as u64) as u32
            })
            .time_to_live(ttl)
            .build();
        Self { inner }
    }

    /// Store `value` under `key`.
    pub async fn set(&self, key: String, value: Bytes) {
        self.inner.insert(key, value).await;
    }

    /// Retrieve the value stored under `key`, if present and not expired.
    pub async fn get(&self, key: &str) -> Option<Bytes> {
        self.inner.get(key).await
    }

    /// Remove `key` from the cache.
    pub async fn remove(&self, key: &str) {
        self.inner.remove(key).await;
    }

    /// Number of entries currently in the cache (approximate).
    pub fn len(&self) -> u64 {
        self.inner.entry_count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn weighted_cache_limits_large_and_small_entries() {
        let cache = LocalCache::with_byte_budget(4, 100, Duration::from_secs(60));
        for n in 0..10 {
            cache.set(n.to_string(), Bytes::from(vec![0; 59])).await;
        }
        cache.inner.run_pending_tasks().await;
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.inner.weighted_size(), 60);
        for n in 10..30 {
            cache.set(n.to_string(), Bytes::new()).await;
        }
        cache.inner.run_pending_tasks().await;
        assert!(cache.len() <= 4);
        assert!(cache.inner.weighted_size() <= 100);
    }

    #[tokio::test]
    async fn test_set_get() {
        let cache = LocalCache::new(100, Duration::from_secs(60));
        cache
            .set("key1".to_string(), Bytes::from_static(b"hello"))
            .await;
        let val = cache.get("key1").await;
        assert_eq!(val, Some(Bytes::from_static(b"hello")));
    }

    #[tokio::test]
    async fn test_miss() {
        let cache = LocalCache::new(100, Duration::from_secs(60));
        assert!(cache.get("nonexistent").await.is_none());
    }

    #[tokio::test]
    async fn test_remove() {
        let cache = LocalCache::new(100, Duration::from_secs(60));
        cache
            .set("key1".to_string(), Bytes::from_static(b"val"))
            .await;
        cache.remove("key1").await;
        assert!(cache.get("key1").await.is_none());
    }
}
