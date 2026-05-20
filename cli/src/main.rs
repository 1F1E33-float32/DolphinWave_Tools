use std::collections::HashMap;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use ddsfile::Dds;
use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use md5::Md5;
use network::{AppInfo, AuthInfo, CryptoKeys, NetworkClient, RequestContext, ServerUrls, prepare_game_start, prepare_time_sync};
use serde::Deserialize;
use sha1::{Digest, Sha1};
use terminal_size::{Width, terminal_size};
use tokio::task::JoinSet;
use vfs::{FileInfo, FileListPak, FileListResources, SaveDataDownloadList};

const SAVEDATA_DL_FILE_NAME: &str = "savedataDL.bin";
const RESOURCE_DOWNLOAD_RETRIES: usize = 5;
const DEFAULT_TERMINAL_WIDTH: usize = 100;
const MIN_PROGRESS_BAR_WIDTH: usize = 20;
const MAX_PROGRESS_BAR_WIDTH: usize = 80;
const PROGRESS_REFRESH_INTERVAL: Duration = Duration::from_millis(500);
const MIB: f64 = 1024.0 * 1024.0;

#[derive(Debug, Parser)]
#[command(author, version, about)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Initialize, fetch the file-list index, and download verified resources.
    UpdateResource(UpdateResourceOptions),
    /// Parse a native .lza archive and save decoded entries.
    ParseLza(ParseLzaOptions),
}

#[derive(Debug, Clone, Parser)]
struct UpdateResourceOptions {
    /// Base game API URL.
    #[arg(long, default_value = ServerUrls::GAME_PRODUCTION)]
    base_url: String,

    /// App version header and payload value.
    #[arg(long, default_value = "5.19.0")]
    app_version: String,

    /// Initial resource version used for game-start.
    #[arg(long, default_value = "0-0-0")]
    resource_version: String,

    /// Platform id sent in the request envelope.
    #[arg(long, default_value_t = 99)]
    platform_id: i64,

    /// User id sent in the request envelope.
    #[arg(long, default_value_t = 18_563_743)]
    user_id: i64,

    /// Open user id.
    #[arg(long, default_value = "3157-5383-6821")]
    open_user_id: String,

    /// Optional access token.
    #[arg(long)]
    access_token: Option<String>,

    /// CDN platform resource directory used by the file-list index.
    #[arg(long, default_value = "Pc")]
    platform_resource_dir: String,

    /// Output directory for the index and resources.
    #[arg(long, default_value = "resources")]
    output: PathBuf,

    /// Redownload resources that already exist and pass validation.
    #[arg(long)]
    force: bool,

    /// Maximum number of concurrent resource downloads.
    #[arg(long, default_value_t = 32)]
    download_threads: usize,
}

#[derive(Debug, Clone, Parser)]
struct ParseLzaOptions {
    /// Input .lza archive.
    input: PathBuf,

    /// Output directory for decoded entries.
    output: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
struct ResourceRoots {
    ru: String,
}

#[derive(Debug, Clone)]
struct ResourceIndex {
    resource_base_url: String,
    resource_version: String,
    bytes: Vec<u8>,
    pak: FileListPak,
}

#[derive(Debug, Default)]
struct DownloadSummary {
    total: usize,
    downloaded: usize,
    skipped: usize,
    bytes: u64,
}

#[derive(Debug)]
struct PendingDownload {
    resource: FileInfo,
    group: ResourceGroup,
    output_path: PathBuf,
    output_root: PathBuf,
    url: String,
}

#[derive(Debug)]
struct CompletedDownload {
    resource: FileInfo,
    group: ResourceGroup,
    bytes: u64,
}

#[derive(Debug)]
struct DownloadedBytes {
    bytes: Vec<u8>,
    counted_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResourceGroup {
    Master,
    Asset,
}

#[derive(Debug, Clone, Copy)]
struct SavedResourcePosition {
    group: ResourceGroup,
    index: usize,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

    match args.command {
        Command::UpdateResource(options) => update_resource(options).await?,
        Command::ParseLza(options) => parse_lza(options).await?,
    }

    Ok(())
}

async fn parse_lza(options: ParseLzaOptions) -> Result<()> {
    let bytes = tokio::fs::read(&options.input).await.with_context(|| format!("failed to read {}", options.input.display()))?;
    let files = match vfs::decode_lza(&bytes).context("failed to decode lza/lzs file")? {
        vfs::LzaDecoded::Archive(archive) => vfs::extract_lza(&archive).context("failed to parse lza archive")?,
        vfs::LzaDecoded::Payload(data) => vec![vfs::LzaExtractedFile {
            file_type: 0,
            path: decoded_payload_file_name(&options.input)?,
            data,
        }],
    };

    save_extracted_files(&options.output, &files).await?;
    println!("parsed lza: entries={}, output={}", files.len(), options.output.display());
    Ok(())
}

async fn save_extracted_files(output: &Path, files: &[vfs::LzaExtractedFile]) -> Result<()> {
    for file in files {
        let relative_path = extracted_relative_path(Path::new(&file.path));
        let output_path = safe_join(output, &relative_path)?;
        let data = if is_dds_compressed_texture_path(Path::new(&file.path)) {
            decode_dds_texture_to_png(&file.data).with_context(|| format!("failed to convert {} to png", file.path))?
        } else {
            file.data.clone()
        };
        if let Some(parent) = output_path.parent() {
            tokio::fs::create_dir_all(parent).await.with_context(|| format!("failed to create {}", parent.display()))?;
        }
        tokio::fs::write(&output_path, data).await.with_context(|| format!("failed to write {}", output_path.display()))?;
    }

    Ok(())
}

fn extracted_relative_path(path: &Path) -> PathBuf {
    if is_dds_compressed_texture_path(path) { path.with_extension("png") } else { path.to_path_buf() }
}

fn is_dds_compressed_texture_path(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| matches!(extension.to_ascii_lowercase().as_str(), "bc1" | "bc2" | "bc3" | "bc4" | "bc5" | "bc6" | "bc7"))
}

fn decode_dds_texture_to_png(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut cursor = Cursor::new(bytes);
    let dds = Dds::read(&mut cursor).context("failed to read dds texture")?;
    let image = image_dds::image_from_dds(&dds, 0).context("failed to decode dds texture")?;

    let mut output = Cursor::new(Vec::new());
    image.write_to(&mut output, image::ImageFormat::Png).context("failed to encode png texture")?;
    Ok(output.into_inner())
}

fn decoded_payload_file_name(input: &Path) -> Result<String> {
    let name = input
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow!("input path has no file name: {}", input.display()))?;
    Ok(name.strip_suffix(".lzs").or_else(|| name.strip_suffix(".lza")).unwrap_or(name).to_owned())
}

async fn update_resource(options: UpdateResourceOptions) -> Result<()> {
    tokio::fs::create_dir_all(&options.output)
        .await
        .with_context(|| format!("failed to create {}", options.output.display()))?;

    let index = fetch_resource_index(&options).await?;
    let index_path = options.output.join(format!("file_list.{}.pak", index.resource_version));
    let index_json_path = options.output.join(format!("file_list.{}.json", index.resource_version));
    tokio::fs::write(&index_path, &index.bytes).await.with_context(|| format!("failed to write {}", index_path.display()))?;
    tokio::fs::write(&index_json_path, serde_json::to_vec_pretty(&index.pak)?)
        .await
        .with_context(|| format!("failed to write {}", index_json_path.display()))?;

    let mut savedata_dl = load_savedata_dl(&options.output).await?;
    if update_savedata_metadata(&mut savedata_dl, &index.pak) {
        save_savedata_dl(&options.output, &savedata_dl).await?;
    }

    let summary = download_resources(&options, &index, &mut savedata_dl).await?;
    println!(
        "updated resources: total={}, downloaded={}, skipped={}, bytes={}, resource_version={}, output={}",
        summary.total,
        summary.downloaded,
        summary.skipped,
        summary.bytes,
        index.resource_version,
        options.output.display()
    );

    Ok(())
}

async fn fetch_resource_index(options: &UpdateResourceOptions) -> Result<ResourceIndex> {
    let game_start_context = context_from_options(options, &options.resource_version);
    let client = NetworkClient::new(game_start_context.clone())?;
    let game_start_request = prepare_game_start(&game_start_context)?;
    let game_start_response = client.send(&game_start_request).await.context("failed to send game-start request")?;
    let game_start_envelope = game_start_response.decode_native(&CryptoKeys::game_start()).context("failed to decode game-start response envelope")?;
    let resource_roots: ResourceRoots = serde_json::from_value(game_start_envelope.parse_game_start()?.content).context("failed to parse game-start resource roots")?;

    let latest_resource_version = game_start_envelope
        .lrv
        .as_deref()
        .or_else(|| game_start_response.header("x-latest-rsc-version"))
        .filter(|value| !value.is_empty())
        .unwrap_or(options.resource_version.as_str());

    let time_sync_context = context_from_options(options, latest_resource_version);
    let time_sync_client = NetworkClient::new(time_sync_context.clone())?;
    let time_sync_request = prepare_time_sync(&time_sync_context)?;
    let time_sync_response = time_sync_client.send(&time_sync_request).await.context("failed to send time-sync request")?;
    let time_sync_envelope = time_sync_response.decode_native(&CryptoKeys::game_start()).context("failed to decode time-sync response envelope")?;

    let file_list_resource_version = time_sync_envelope
        .lrv
        .as_deref()
        .or_else(|| time_sync_response.header("x-latest-rsc-version"))
        .filter(|value| !value.is_empty())
        .unwrap_or(latest_resource_version)
        .to_owned();
    let index_bytes = download_bytes(&file_list_url(&resource_roots.ru, &options.platform_resource_dir, &file_list_resource_version))
        .await
        .context("failed to download file-list index")?;
    let pak = vfs::parse_file_list_pak(&index_bytes).context("failed to parse file-list index")?;

    Ok(ResourceIndex {
        resource_base_url: resource_roots.ru,
        resource_version: file_list_resource_version,
        bytes: index_bytes,
        pak,
    })
}

async fn download_resources(options: &UpdateResourceOptions, index: &ResourceIndex, savedata_dl: &mut SaveDataDownloadList) -> Result<DownloadSummary> {
    let mut summary = DownloadSummary {
        total: index.pak.resource_count(),
        ..DownloadSummary::default()
    };

    let mut saved_resources = saved_resource_index(savedata_dl);
    let mut pending_downloads = Vec::new();

    for (resource, group) in indexed_resources(&index.pak) {
        let output_path = resource_output_path(&options.output, resource)?;
        if !options.force && is_valid_existing_resource(&output_path, resource, savedata_dl).await? {
            if upsert_saved_resource(savedata_dl, &mut saved_resources, resource, group) {
                save_savedata_dl(&options.output, savedata_dl).await?;
            }
            summary.skipped += 1;
            continue;
        }

        if remove_saved_resource(savedata_dl, &mut saved_resources, resource) {
            save_savedata_dl(&options.output, savedata_dl).await?;
        }

        pending_downloads.push(PendingDownload {
            resource: resource.clone(),
            group,
            output_path,
            output_root: options.output.clone(),
            url: resource_url(&index.resource_base_url, resource),
        });
    }

    let download_total_bytes = pending_downloads.iter().map(|pending| pending.resource.size.max(0) as u64).sum();
    let progress = download_progress_bar(download_total_bytes)?;
    let progress_ticker = ProgressTicker::start(progress.clone(), download_total_bytes);
    let client = reqwest::Client::new();
    let concurrency = options.download_threads.max(1);
    let mut downloads = pending_downloads.into_iter();
    let mut tasks = JoinSet::new();

    for _ in 0..concurrency {
        let Some(pending) = downloads.next() else {
            break;
        };
        spawn_download(&mut tasks, client.clone(), pending, progress.clone());
    }

    while let Some(result) = tasks.join_next().await {
        let completed = result.context("resource download task failed")??;
        if upsert_saved_resource(savedata_dl, &mut saved_resources, &completed.resource, completed.group) {
            save_savedata_dl(&options.output, savedata_dl).await?;
        }
        summary.downloaded += 1;
        summary.bytes += completed.bytes;
        if let Some(pending) = downloads.next() {
            spawn_download(&mut tasks, client.clone(), pending, progress.clone());
        }
    }

    progress_ticker.stop();
    progress.set_message(progress_message(progress.position(), download_total_bytes));
    progress.finish_and_clear();
    Ok(summary)
}

fn spawn_download(tasks: &mut JoinSet<Result<CompletedDownload>>, client: reqwest::Client, pending: PendingDownload, progress: ProgressBar) {
    tasks.spawn(async move { download_resource_with_retry(client, pending, progress).await });
}

async fn download_resource_with_retry(client: reqwest::Client, pending: PendingDownload, progress: ProgressBar) -> Result<CompletedDownload> {
    let attempts = RESOURCE_DOWNLOAD_RETRIES + 1;
    for attempt in 1..=attempts {
        match download_resource_once(&client, &pending, &progress).await {
            Ok(completed) => return Ok(completed),
            Err(_) if attempt < attempts => {}
            Err(error) => {
                return Err(error).with_context(|| format!("failed to download {} after {attempts} attempts", pending.resource.path));
            }
        }
    }

    bail!("failed to download {} after {attempts} attempts", pending.resource.path)
}

async fn download_resource_once(client: &reqwest::Client, pending: &PendingDownload, progress: &ProgressBar) -> Result<CompletedDownload> {
    let downloaded = download_resource_bytes(client, pending, progress)
        .await
        .with_context(|| format!("failed to download {}", pending.resource.path))?;
    if let Err(error) = finish_downloaded_resource(pending, downloaded.bytes).await {
        progress.dec(downloaded.counted_bytes);
        return Err(error);
    }

    Ok(CompletedDownload {
        resource: pending.resource.clone(),
        group: pending.group,
        bytes: downloaded.counted_bytes,
    })
}

async fn finish_downloaded_resource(pending: &PendingDownload, bytes: Vec<u8>) -> Result<()> {
    validate_resource(&bytes, &pending.resource).with_context(|| format!("failed to validate {}", pending.resource.path))?;
    if is_zip_resource(&pending.resource) {
        let output_root = pending.output_root.clone();
        tokio::task::spawn_blocking(move || extract_zip_resource(&bytes, &output_root))
            .await
            .context("zip extraction task failed")?
            .with_context(|| format!("failed to extract {}", pending.resource.path))?;
    } else {
        if let Some(parent) = pending.output_path.parent() {
            tokio::fs::create_dir_all(parent).await.with_context(|| format!("failed to create {}", parent.display()))?;
        }
        tokio::fs::write(&pending.output_path, &bytes)
            .await
            .with_context(|| format!("failed to write {}", pending.output_path.display()))?;
    }

    Ok(())
}

async fn download_resource_bytes(client: &reqwest::Client, pending: &PendingDownload, progress: &ProgressBar) -> Result<DownloadedBytes> {
    let mut response = client.get(&pending.url).send().await?;
    let status = response.status();
    if !status.is_success() {
        bail!("http status {} for {}", status.as_u16(), pending.url);
    }

    let capacity = pending.resource.size.max(0) as usize;
    let mut bytes = Vec::with_capacity(capacity);
    let mut counted_bytes = 0;
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                counted_bytes += chunk.len() as u64;
                bytes.extend_from_slice(&chunk);
                progress.inc(chunk.len() as u64);
            }
            Ok(None) => break,
            Err(error) => {
                progress.dec(counted_bytes);
                return Err(error.into());
            }
        }
    }

    Ok(DownloadedBytes { bytes, counted_bytes })
}

fn download_progress_bar(total_bytes: u64) -> Result<ProgressBar> {
    let progress = ProgressBar::new(total_bytes);
    progress.set_draw_target(ProgressDrawTarget::stderr_with_hz(2));
    let bar_width = progress_bar_width();
    let template = format!("{{spinner:.green}} [{{elapsed_precise}}] [{{bar:{bar_width}.cyan/blue}}] {{msg}} @ {{binary_bytes_per_sec}}");
    progress.set_style(ProgressStyle::with_template(&template)?.progress_chars("#>-"));
    progress.set_message(progress_message(0, total_bytes));
    Ok(progress)
}

fn progress_bar_width() -> usize {
    let terminal_width = terminal_size().map(|(Width(width), _)| usize::from(width)).unwrap_or(DEFAULT_TERMINAL_WIDTH);
    (terminal_width / 2).clamp(MIN_PROGRESS_BAR_WIDTH, MAX_PROGRESS_BAR_WIDTH)
}

fn progress_message(downloaded_bytes: u64, total_bytes: u64) -> String {
    let remaining_bytes = total_bytes.saturating_sub(downloaded_bytes);
    format!("{:.2} MiB / {:.2} MiB", bytes_to_mib(downloaded_bytes), bytes_to_mib(remaining_bytes))
}

fn bytes_to_mib(bytes: u64) -> f64 {
    bytes as f64 / MIB
}

struct ProgressTicker {
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl ProgressTicker {
    fn start(progress: ProgressBar, total_bytes: u64) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !thread_stop.load(Ordering::Relaxed) {
                progress.set_message(progress_message(progress.position(), total_bytes));
                thread::sleep(PROGRESS_REFRESH_INTERVAL);
            }
        });

        Self { stop, handle: Some(handle) }
    }

    fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

async fn load_savedata_dl(output: &Path) -> Result<SaveDataDownloadList> {
    let path = output.join(SAVEDATA_DL_FILE_NAME);
    let bytes = match tokio::fs::read(&path).await {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(SaveDataDownloadList::default()),
        Err(error) => return Err(error).with_context(|| format!("failed to read {}", path.display())),
    };

    vfs::parse_savedata_dl_bin(&bytes).with_context(|| format!("failed to parse {}", path.display()))
}

async fn save_savedata_dl(output: &Path, list: &SaveDataDownloadList) -> Result<()> {
    let path = output.join(SAVEDATA_DL_FILE_NAME);
    let bytes = vfs::encode_savedata_dl_bin(list).context("failed to encode savedataDL.bin")?;
    tokio::fs::write(&path, bytes).await.with_context(|| format!("failed to write {}", path.display()))
}

async fn download_bytes(url: &str) -> Result<Vec<u8>> {
    let client = reqwest::Client::new();
    download_bytes_with_client(&client, url).await
}

async fn download_bytes_with_client(client: &reqwest::Client, url: &str) -> Result<Vec<u8>> {
    let response = client.get(url).send().await?;
    let status = response.status();
    if !status.is_success() {
        bail!("http status {} for {}", status.as_u16(), url);
    }

    Ok(response.bytes().await?.to_vec())
}

async fn is_valid_existing_resource(path: &Path, resource: &FileInfo, savedata_dl: &SaveDataDownloadList) -> Result<bool> {
    if is_zip_resource(resource) && saved_resource_matches(savedata_dl, resource) {
        return Ok(true);
    }

    let bytes = match tokio::fs::read(path).await {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error).with_context(|| format!("failed to read {}", path.display())),
    };

    Ok(validate_resource(&bytes, resource).is_ok())
}

fn extract_zip_resource(bytes: &[u8], output_root: &Path) -> Result<()> {
    let cursor = Cursor::new(bytes);
    let mut archive = zip::ZipArchive::new(cursor).context("failed to open zip archive")?;

    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).context("failed to read zip entry")?;
        if entry.is_dir() {
            continue;
        }

        let Some(enclosed_name) = safe_zip_entry_path(entry.name()) else {
            continue;
        };
        let output_path = safe_join(output_root, &enclosed_name)?;
        if let Some(parent) = output_path.parent() {
            std::fs::create_dir_all(parent).with_context(|| format!("failed to create {}", parent.display()))?;
        }

        let mut data = Vec::with_capacity(entry.size().min(usize::MAX as u64) as usize);
        entry.read_to_end(&mut data).context("failed to read zip entry data")?;
        std::fs::write(&output_path, data).with_context(|| format!("failed to write {}", output_path.display()))?;
    }

    Ok(())
}

fn validate_resource(bytes: &[u8], resource: &FileInfo) -> Result<()> {
    if bytes.len() as i64 != resource.size {
        bail!("size mismatch: expected {}, got {}", resource.size, bytes.len());
    }

    if let Some(expected_sha1) = resource.sha1.as_deref() {
        let actual = hex_lower(Sha1::digest(bytes).as_slice());
        if actual != expected_sha1 {
            bail!("sha1 mismatch: expected {expected_sha1}, got {actual}");
        }
    } else if let Some(expected_md5) = resource.md5.as_deref() {
        let actual = hex_lower(Md5::digest(bytes).as_slice());
        if actual != expected_md5 {
            bail!("md5 mismatch: expected {expected_md5}, got {actual}");
        }
    } else {
        return Err(anyhow!("resource has no hash"));
    }

    Ok(())
}

fn saved_resource_index(list: &SaveDataDownloadList) -> HashMap<String, SavedResourcePosition> {
    let mut index = HashMap::with_capacity(list.resource_count());
    index.extend(list.resources.masters.iter().enumerate().map(|(resource_index, resource)| {
        (
            saved_resource_key(resource),
            SavedResourcePosition {
                group: ResourceGroup::Master,
                index: resource_index,
            },
        )
    }));
    index.extend(list.resources.assets.iter().enumerate().map(|(resource_index, resource)| {
        (
            saved_resource_key(resource),
            SavedResourcePosition {
                group: ResourceGroup::Asset,
                index: resource_index,
            },
        )
    }));
    index
}

fn indexed_resources(pak: &FileListPak) -> impl Iterator<Item = (&FileInfo, ResourceGroup)> {
    pak.resources
        .masters
        .iter()
        .map(|resource| (resource, ResourceGroup::Master))
        .chain(pak.resources.assets.iter().map(|resource| (resource, ResourceGroup::Asset)))
}

fn saved_resource_matches(list: &SaveDataDownloadList, resource: &FileInfo) -> bool {
    list.resources
        .masters
        .iter()
        .chain(list.resources.assets.iter())
        .find(|saved| saved_resource_key(saved) == saved_resource_key(resource))
        .is_some_and(|saved| saved == resource)
}

fn upsert_saved_resource(list: &mut SaveDataDownloadList, index: &mut HashMap<String, SavedResourcePosition>, resource: &FileInfo, group: ResourceGroup) -> bool {
    let key = saved_resource_key(resource);
    if let Some(position) = index.get(&key).copied() {
        let Some(saved_resource) = saved_resource_mut(&mut list.resources, position) else {
            return false;
        };
        if *saved_resource == *resource {
            return false;
        }
        *saved_resource = resource.clone();
    } else {
        let resource_index = saved_resource_group_mut(&mut list.resources, group).len();
        index.insert(key, SavedResourcePosition { group, index: resource_index });
        saved_resource_group_mut(&mut list.resources, group).push(resource.clone());
    }

    true
}

fn remove_saved_resource(list: &mut SaveDataDownloadList, index: &mut HashMap<String, SavedResourcePosition>, resource: &FileInfo) -> bool {
    let key = saved_resource_key(resource);
    let Some(position) = index.remove(&key) else {
        return false;
    };

    remove_saved_resource_at(&mut list.resources, position);
    *index = saved_resource_index(list);

    true
}

fn update_savedata_metadata(list: &mut SaveDataDownloadList, pak: &FileListPak) -> bool {
    let release_no = pak.release_no.or(pak.version).unwrap_or_default();
    let creation_no = pak.creation_no.unwrap_or_default();
    let spare_no = pak.spare_no.unwrap_or_default();
    let changed = list.release_no != release_no || list.creation_no != creation_no || list.spare_no != spare_no;
    list.release_no = release_no;
    list.creation_no = creation_no;
    list.spare_no = spare_no;
    changed
}

fn saved_resource_group_mut(resources: &mut FileListResources, group: ResourceGroup) -> &mut Vec<FileInfo> {
    match group {
        ResourceGroup::Master => &mut resources.masters,
        ResourceGroup::Asset => &mut resources.assets,
    }
}

fn saved_resource_mut(resources: &mut FileListResources, position: SavedResourcePosition) -> Option<&mut FileInfo> {
    match position.group {
        ResourceGroup::Master => resources.masters.get_mut(position.index),
        ResourceGroup::Asset => resources.assets.get_mut(position.index),
    }
}

fn remove_saved_resource_at(resources: &mut FileListResources, position: SavedResourcePosition) {
    match position.group {
        ResourceGroup::Master => {
            resources.masters.remove(position.index);
        }
        ResourceGroup::Asset => {
            resources.assets.remove(position.index);
        }
    };
}

fn saved_resource_key(resource: &FileInfo) -> String {
    resource.normalized_path().replace('\\', "/")
}

fn is_zip_resource(resource: &FileInfo) -> bool {
    resource.file_name().contains(".zip") || resource.normalized_path().contains(".zip")
}

fn safe_zip_entry_path(name: &str) -> Option<PathBuf> {
    let normalized = name.replace('\\', "/");
    if normalized.starts_with('/') || normalized.contains(':') {
        return None;
    }

    let mut path = PathBuf::new();
    for component in normalized.split('/') {
        if component.is_empty() || component == "." {
            continue;
        }
        if component == ".." {
            return None;
        }
        path.push(component);
    }

    if path.as_os_str().is_empty() { None } else { Some(path) }
}

fn context_from_options(options: &UpdateResourceOptions, resource_version: &str) -> RequestContext {
    RequestContext::new(
        ServerUrls::new(options.base_url.clone()),
        AppInfo::new(options.app_version.clone(), resource_version.to_owned(), options.platform_id),
        AuthInfo::new(options.user_id, Some(options.open_user_id.clone()), options.access_token.clone()),
    )
}

fn file_list_url(resource_base_url: &str, platform_resource_dir: &str, resource_version: &str) -> String {
    let base = resource_base_url.trim_end_matches('/');
    format!("{base}/fileList/{platform_resource_dir}/{resource_version}.pak")
}

fn resource_url(resource_base_url: &str, resource: &FileInfo) -> String {
    let base = resource_base_url.trim_end_matches('/');
    let path = resource.normalized_path();
    format!("{base}/resources/{path}")
}

fn resource_output_path(output: &Path, resource: &FileInfo) -> Result<PathBuf> {
    safe_join(output, Path::new(resource.normalized_path()))
}

fn safe_join(root: &Path, relative: &Path) -> Result<PathBuf> {
    if relative
        .components()
        .any(|component| matches!(component, std::path::Component::Prefix(_) | std::path::Component::RootDir | std::path::Component::ParentDir))
    {
        bail!("resource path contains parent directory: {}", relative.display());
    }

    Ok(root.join(relative))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}
