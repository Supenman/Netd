use std::fs;
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::store::{ProfileStore, robust_rename_file};

pub const DEFAULT_PROFILE_ID: &str = "default";
pub const PROFILE_SETS_INDEX_FILE: &str = "profile-sets.json";
pub const PROFILES_SUBDIR: &str = "profiles";

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ProfileSetMeta {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub created_at_secs: u64,
    #[serde(default)]
    pub updated_at_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize, Serialize)]
pub struct ProfileSetIndex {
    pub active_profile_id: String,
    #[serde(default)]
    pub profiles: Vec<ProfileSetMeta>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ProfileSetSummary {
    pub id: String,
    pub name: String,
    pub is_active: bool,
    pub node_count: usize,
    pub subscription_count: usize,
    pub route_group_count: usize,
    pub created_at_secs: u64,
    pub updated_at_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize, Serialize)]
pub struct ProfileSetList {
    pub active_id: String,
    #[serde(default)]
    pub profiles: Vec<ProfileSetSummary>,
}

pub fn is_valid_profile_set_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 48 {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
}

pub fn store_path_for_profile_in(data_dir: &Path, id: &str) -> io::Result<PathBuf> {
    if id == DEFAULT_PROFILE_ID {
        return Ok(data_dir.join("profiles.json"));
    }
    if !is_valid_profile_set_id(id) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "invalid profile set id",
        ));
    }
    Ok(data_dir.join(PROFILES_SUBDIR).join(format!("{id}.json")))
}

pub fn active_store_path_in(data_dir: &Path) -> PathBuf {
    let index_path = data_dir.join(PROFILE_SETS_INDEX_FILE);
    let Ok(bytes) = fs::read(&index_path) else {
        return data_dir.join("profiles.json");
    };
    let Ok(index) = serde_json::from_slice::<ProfileSetIndex>(&bytes) else {
        return data_dir.join("profiles.json");
    };
    let active = index.active_profile_id.trim();
    if active == DEFAULT_PROFILE_ID || !is_valid_profile_set_id(active) {
        return data_dir.join("profiles.json");
    }
    if !index.profiles.is_empty() && !index.profiles.iter().any(|p| p.id == active) {
        return data_dir.join("profiles.json");
    }
    store_path_for_profile_in(data_dir, active).unwrap_or_else(|_| data_dir.join("profiles.json"))
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn validate_profile_name(raw: &str) -> io::Result<String> {
    let trimmed = raw.trim();
    let char_count = trimmed.chars().count();
    if char_count == 0 || char_count > 64 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "profile set name must be 1..=64 characters",
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "profile set name contains control characters",
        ));
    }
    Ok(trimmed.to_owned())
}

fn acquire_index_lock(data_dir: &Path) -> io::Result<fs::File> {
    fs::create_dir_all(data_dir)?;
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(data_dir.join("profile-sets.lock"))?;
    lock.lock()?;
    Ok(lock)
}

fn load_or_init_index(data_dir: &Path) -> io::Result<ProfileSetIndex> {
    let path = data_dir.join(PROFILE_SETS_INDEX_FILE);
    let now = now_secs();
    let mut index = match fs::read(&path) {
        Ok(bytes) => serde_json::from_slice::<ProfileSetIndex>(&bytes)
            .map_err(|error| io::Error::new(ErrorKind::InvalidData, error))?,
        Err(error) if error.kind() == ErrorKind::NotFound => ProfileSetIndex::default(),
        Err(error) => return Err(error),
    };
    index.profiles.retain(|p| is_valid_profile_set_id(&p.id));
    if index.profiles.is_empty() {
        index.profiles.push(ProfileSetMeta {
            id: DEFAULT_PROFILE_ID.to_owned(),
            name: "默认配置".to_owned(),
            created_at_secs: now,
            updated_at_secs: now,
        });
        index.active_profile_id = DEFAULT_PROFILE_ID.to_owned();
    } else if !index
        .profiles
        .iter()
        .any(|p| p.id == index.active_profile_id)
    {
        index.active_profile_id = index.profiles[0].id.clone();
    }
    Ok(index)
}

fn save_index(data_dir: &Path, index: &ProfileSetIndex) -> io::Result<()> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    fs::create_dir_all(data_dir)?;
    let path = data_dir.join(PROFILE_SETS_INDEX_FILE);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = data_dir.join(format!(
        "profile-sets.json.{}.{}.tmp",
        std::process::id(),
        seq
    ));
    let write_res = (|| -> io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        serde_json::to_writer_pretty(&mut file, index).map_err(io::Error::other)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        drop(file);
        robust_rename_file(&tmp, &path)
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

fn generate_profile_id(index: &ProfileSetIndex, name: &str, now: u64) -> String {
    let mut slug = String::new();
    let mut last_dash = false;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !slug.is_empty() {
            slug.push('-');
            last_dash = true;
        }
        if slug.len() >= 18 {
            break;
        }
    }
    let slug = slug.trim_matches('-');
    let slug = if slug.is_empty() { "set" } else { slug };
    let base = format!("prof-{slug}-{now}");
    let base: String = base.chars().take(40).collect();
    if !index.profiles.iter().any(|p| p.id == base) && is_valid_profile_set_id(&base) {
        return base;
    }
    for n in 1..=9999 {
        let candidate = format!("{base}-{n}");
        if !index.profiles.iter().any(|p| p.id == candidate) && is_valid_profile_set_id(&candidate)
        {
            return candidate;
        }
    }
    format!("prof-set-{now}-{}", std::process::id())
}

fn copy_ui_chrome_prefs(from: &ProfileStore, to: &mut ProfileStore) {
    to.routing.theme = from.routing.theme.clone();
    to.routing.language = from.routing.language.clone();
    to.routing.ui_advanced_mode = from.routing.ui_advanced_mode;
    to.routing.desktop_notifications = from.routing.desktop_notifications;
    to.routing.update_channel = from.routing.update_channel.clone();
}

fn build_isolated_store(data_dir: &Path, index: &ProfileSetIndex) -> ProfileStore {
    let mut fresh = ProfileStore::default();
    if let Ok(active_path) = store_path_for_profile_in(data_dir, &index.active_profile_id)
        && let Ok(active_store) = ProfileStore::load(&active_path)
    {
        copy_ui_chrome_prefs(&active_store, &mut fresh);
    }
    fresh
}

fn build_list(data_dir: &Path, index: &ProfileSetIndex) -> ProfileSetList {
    let profiles = index
        .profiles
        .iter()
        .map(|meta| {
            let store = store_path_for_profile_in(data_dir, &meta.id)
                .ok()
                .and_then(|p| ProfileStore::load(&p).ok())
                .unwrap_or_default();
            ProfileSetSummary {
                id: meta.id.clone(),
                name: meta.name.clone(),
                is_active: meta.id == index.active_profile_id,
                node_count: store.nodes.len(),
                subscription_count: store.subscriptions.len(),
                route_group_count: store.routing.route_groups.len(),
                created_at_secs: meta.created_at_secs,
                updated_at_secs: meta.updated_at_secs,
            }
        })
        .collect();
    ProfileSetList {
        active_id: index.active_profile_id.clone(),
        profiles,
    }
}

pub fn list_profile_sets_in(data_dir: &Path) -> io::Result<ProfileSetList> {
    let _lock = acquire_index_lock(data_dir)?;
    let index = load_or_init_index(data_dir)?;
    Ok(build_list(data_dir, &index))
}

pub fn create_profile_set_in(
    data_dir: &Path,
    name: &str,
    clone_from_id: Option<&str>,
    switch_now: bool,
) -> io::Result<(ProfileSetList, ProfileStore)> {
    let valid_name = validate_profile_name(name)?;
    let _lock = acquire_index_lock(data_dir)?;
    let mut index = load_or_init_index(data_dir)?;
    let now = now_secs();
    let new_id = generate_profile_id(&index, &valid_name, now);

    let new_store = if let Some(src_id) = clone_from_id {
        if !index.profiles.iter().any(|p| p.id == src_id) {
            return Err(io::Error::new(
                ErrorKind::NotFound,
                format!("source profile set `{src_id}` not found"),
            ));
        }
        let src_path = store_path_for_profile_in(data_dir, src_id)?;
        ProfileStore::load(&src_path)?
    } else {
        build_isolated_store(data_dir, &index)
    };

    let new_path = store_path_for_profile_in(data_dir, &new_id)?;
    new_store.save(&new_path)?;

    index.profiles.push(ProfileSetMeta {
        id: new_id.clone(),
        name: valid_name,
        created_at_secs: now,
        updated_at_secs: now,
    });
    if switch_now {
        index.active_profile_id = new_id;
    }
    save_index(data_dir, &index)?;

    let active_path = store_path_for_profile_in(data_dir, &index.active_profile_id)?;
    let active_store = if switch_now {
        new_store
    } else {
        ProfileStore::load(&active_path)?
    };
    Ok((build_list(data_dir, &index), active_store))
}

pub fn import_profile_set_in(
    data_dir: &Path,
    name: &str,
    payload: &str,
    switch_now: bool,
) -> io::Result<(ProfileSetList, ProfileStore, usize)> {
    let valid_name = validate_profile_name(name)?;
    let trimmed = payload.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "import payload cannot be empty",
        ));
    }
    let _lock = acquire_index_lock(data_dir)?;
    let mut index = load_or_init_index(data_dir)?;
    let now = now_secs();
    let new_id = generate_profile_id(&index, &valid_name, now);

    let mut new_store = build_isolated_store(data_dir, &index);
    let chrome_theme = new_store.routing.theme.clone();
    let chrome_lang = new_store.routing.language.clone();
    let chrome_adv = new_store.routing.ui_advanced_mode;
    if trimmed.starts_with('{') {
        if new_store.import_json_backup(trimmed).is_ok() {
            if new_store.routing.theme.is_none() {
                new_store.routing.theme = chrome_theme;
            }
            if new_store.routing.language.is_none() {
                new_store.routing.language = chrome_lang;
            }
            new_store.routing.ui_advanced_mode |= chrome_adv;
        } else {
            new_store.import_text(trimmed)?;
        }
    } else {
        new_store.import_text(trimmed)?;
    }
    let imported_count = new_store.nodes.len();
    let new_path = store_path_for_profile_in(data_dir, &new_id)?;
    new_store.save(&new_path)?;

    index.profiles.push(ProfileSetMeta {
        id: new_id.clone(),
        name: valid_name,
        created_at_secs: now,
        updated_at_secs: now,
    });
    if switch_now {
        index.active_profile_id = new_id;
    }
    save_index(data_dir, &index)?;

    let active_store = if switch_now {
        new_store
    } else {
        let active_path = store_path_for_profile_in(data_dir, &index.active_profile_id)?;
        ProfileStore::load(&active_path)?
    };
    Ok((build_list(data_dir, &index), active_store, imported_count))
}

pub fn rename_profile_set_in(
    data_dir: &Path,
    id: &str,
    new_name: &str,
) -> io::Result<ProfileSetList> {
    let valid_name = validate_profile_name(new_name)?;
    let _lock = acquire_index_lock(data_dir)?;
    let mut index = load_or_init_index(data_dir)?;
    let Some(meta) = index.profiles.iter_mut().find(|p| p.id == id) else {
        return Err(io::Error::new(
            ErrorKind::NotFound,
            format!("profile set `{id}` not found"),
        ));
    };
    meta.name = valid_name;
    meta.updated_at_secs = now_secs();
    save_index(data_dir, &index)?;
    Ok(build_list(data_dir, &index))
}

pub fn switch_profile_set_in(
    data_dir: &Path,
    id: &str,
) -> io::Result<(ProfileSetList, ProfileStore)> {
    let _lock = acquire_index_lock(data_dir)?;
    let mut index = load_or_init_index(data_dir)?;
    if !index.profiles.iter().any(|p| p.id == id) {
        return Err(io::Error::new(
            ErrorKind::NotFound,
            format!("profile set `{id}` not found"),
        ));
    }
    index.active_profile_id = id.to_owned();
    save_index(data_dir, &index)?;
    let active_path = store_path_for_profile_in(data_dir, &index.active_profile_id)?;
    let active_store = ProfileStore::load(&active_path)?;
    Ok((build_list(data_dir, &index), active_store))
}

pub fn delete_profile_set_in(
    data_dir: &Path,
    id: &str,
) -> io::Result<(ProfileSetList, ProfileStore)> {
    let _lock = acquire_index_lock(data_dir)?;
    let mut index = load_or_init_index(data_dir)?;
    if index.profiles.len() <= 1 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "cannot delete the last remaining profile set",
        ));
    }
    let Some(pos) = index.profiles.iter().position(|p| p.id == id) else {
        return Err(io::Error::new(
            ErrorKind::NotFound,
            format!("profile set `{id}` not found"),
        ));
    };
    let removed = index.profiles.remove(pos);
    if index.active_profile_id == removed.id {
        index.active_profile_id = index.profiles[0].id.clone();
    }
    save_index(data_dir, &index)?;

    if let Ok(removed_path) = store_path_for_profile_in(data_dir, &removed.id) {
        let _ = fs::remove_file(&removed_path);
        let _ = fs::remove_file(removed_path.with_extension("lock"));
    }

    let active_path = store_path_for_profile_in(data_dir, &index.active_profile_id)?;
    let active_store = ProfileStore::load(&active_path)?;
    Ok((build_list(data_dir, &index), active_store))
}
