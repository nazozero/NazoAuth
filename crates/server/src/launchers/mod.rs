//! Concrete Native startup composition.

pub mod object_store;
pub mod postgres;
#[cfg(feature = "rocksdb")]
pub mod rocksdb;
pub mod valkey;

/// Choose the owner before opening any connections. A local URL never falls
/// back to a network database when this binary lacks the embedded adapter.
pub fn persistence(url: &str) -> anyhow::Result<&'static dyn crate::cli::PersistenceLauncher> {
    if url.starts_with("file:") {
        #[cfg(feature = "rocksdb")]
        return Ok(&rocksdb::RocksDbLauncher);
        #[cfg(not(feature = "rocksdb"))]
        anyhow::bail!("file: DATABASE_URL requires the rocksdb feature");
    }
    Ok(&postgres::PostgresLauncher)
}

#[cfg(any(feature = "embedded-state", feature = "rocksdb"))]
fn local_directory(key: &str, url: &str) -> anyhow::Result<std::path::PathBuf> {
    let uri = url::Url::parse(url)?;
    anyhow::ensure!(
        url.starts_with("file:/")
            && uri.host().is_none()
            && uri.query().is_none()
            && uri.fragment().is_none(),
        "{key} must name an absolute local file URL without query or fragment"
    );
    let path = uri
        .to_file_path()
        .map_err(|_| anyhow::anyhow!("invalid local directory"))?;
    anyhow::ensure!(
        path.parent().is_some(),
        "{key} directory cannot be the filesystem root"
    );
    Ok(path)
}
