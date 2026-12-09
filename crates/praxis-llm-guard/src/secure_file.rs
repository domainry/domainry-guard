#[cfg(not(unix))]
use anyhow::bail;
use anyhow::{Context, Result, ensure};
use std::fs::{Metadata, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

pub fn prepare_private_directory(path: &Path, label: &str) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => validate_private_directory_metadata(&metadata, label),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let parent = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            if let Err(error) = std::fs::symlink_metadata(parent) {
                if error.kind() == std::io::ErrorKind::NotFound {
                    prepare_private_directory(parent, label)?;
                } else {
                    return Err(error).with_context(|| format!("inspect {label} parent"));
                }
            }
            validate_parent(path, label)?;
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder
                .create(path)
                .with_context(|| format!("create {label}"))?;
            validate_private_directory_metadata(&std::fs::symlink_metadata(path)?, label)
        }
        Err(error) => Err(error).with_context(|| format!("inspect {label}")),
    }
}

pub fn prepare_private_database(path: &Path, label: &str) -> Result<()> {
    require_unix(label)?;
    let parent_before = validate_parent(path, label)?;
    validate_private_directory_metadata(&parent_before, label)?;
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(
                !metadata.file_type().is_symlink(),
                "{label} must not be a symbolic link"
            );
            validate_file_metadata(&metadata, label, true)?;
            let mut options = OpenOptions::new();
            options.read(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
            }
            let file = options
                .open(path)
                .with_context(|| format!("open {label}"))?;
            let opened = file.metadata()?;
            validate_file_metadata(&opened, label, true)?;
            ensure_same_file(&metadata, &opened, label)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut options = OpenOptions::new();
            options.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options
                    .mode(0o600)
                    .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
            }
            let file = options
                .open(path)
                .with_context(|| format!("create {label}"))?;
            let opened = file.metadata()?;
            validate_file_metadata(&opened, label, true)?;
            let created =
                std::fs::symlink_metadata(path).with_context(|| format!("inspect {label}"))?;
            validate_file_metadata(&created, label, true)?;
            ensure_same_file(&opened, &created, label)?;
        }
        Err(error) => return Err(error).with_context(|| format!("inspect {label}")),
    }
    let parent_after = validate_parent(path, label)?;
    ensure_same_directory(&parent_before, &parent_after, label)
}

pub fn read_config_bytes(path: &Path, label: &str, limit: usize) -> Result<Vec<u8>> {
    read_file(path, label, limit, false)
}

pub fn read_private_bytes(path: &Path, label: &str, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    read_file(path, label, limit, true).map(Zeroizing::new)
}

pub fn read_private_string(path: &Path, label: &str, limit: usize) -> Result<Zeroizing<String>> {
    String::from_utf8(read_file(path, label, limit, true)?)
        .map(Zeroizing::new)
        .with_context(|| format!("{label} must be UTF-8"))
}

pub fn write_private_new(path: &Path, label: &str, payload: &[u8], limit: usize) -> Result<()> {
    require_unix(label)?;
    ensure!(!payload.is_empty(), "{label} cannot be empty");
    ensure!(payload.len() <= limit, "{label} exceeds {limit} bytes");
    let parent_before = validate_parent(path, label)?;

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("create {label}"))?;
    file.write_all(payload)
        .with_context(|| format!("write {label}"))?;
    file.sync_all().with_context(|| format!("sync {label}"))?;
    let opened = file.metadata()?;
    validate_file_metadata(&opened, label, true)?;
    let path_metadata =
        std::fs::symlink_metadata(path).with_context(|| format!("inspect created {label}"))?;
    validate_file_metadata(&path_metadata, label, true)?;
    ensure_same_file(&opened, &path_metadata, label)?;
    let parent_after = validate_parent(path, label)?;
    ensure_same_directory(&parent_before, &parent_after, label)
}

fn read_file(path: &Path, label: &str, limit: usize, private: bool) -> Result<Vec<u8>> {
    require_unix(label)?;
    ensure!(limit > 0, "{label} size limit must be positive");
    let parent_before = validate_parent(path, label)?;
    let path_metadata =
        std::fs::symlink_metadata(path).with_context(|| format!("{label} is unavailable"))?;
    ensure!(
        !path_metadata.file_type().is_symlink(),
        "{label} must not be a symbolic link"
    );
    validate_file_metadata(&path_metadata, label, private)?;

    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("open {label}"))?;
    let opened_before = file.metadata()?;
    validate_file_metadata(&opened_before, label, private)?;
    ensure_same_file(&path_metadata, &opened_before, label)?;
    ensure!(
        opened_before.len() <= limit as u64,
        "{label} exceeds {limit} bytes"
    );

    let mut payload = Vec::with_capacity(opened_before.len() as usize);
    Read::by_ref(&mut file)
        .take(limit as u64 + 1)
        .read_to_end(&mut payload)
        .with_context(|| format!("read {label}"))?;
    ensure!(payload.len() <= limit, "{label} exceeds {limit} bytes");
    let opened_after = file.metadata()?;
    validate_file_metadata(&opened_after, label, private)?;
    ensure_stable_file(&opened_before, &opened_after, label)?;
    let path_after =
        std::fs::symlink_metadata(path).with_context(|| format!("reinspect {label}"))?;
    validate_file_metadata(&path_after, label, private)?;
    ensure_same_file(&opened_after, &path_after, label)?;
    ensure_stable_file(&opened_before, &path_after, label)?;
    let parent_after = validate_parent(path, label)?;
    ensure_same_directory(&parent_before, &parent_after, label)?;
    Ok(payload)
}

fn validate_parent(path: &Path, label: &str) -> Result<Metadata> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let metadata = std::fs::symlink_metadata(parent)
        .with_context(|| format!("{label} directory is unavailable"))?;
    ensure!(
        !metadata.file_type().is_symlink(),
        "{label} directory must not be a symbolic link"
    );
    ensure!(metadata.is_dir(), "{label} parent must be a directory");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o022 == 0,
            "{label} directory must not be writable by group or others"
        );
    }
    Ok(metadata)
}

fn validate_private_directory_metadata(metadata: &Metadata, label: &str) -> Result<()> {
    ensure!(
        !metadata.file_type().is_symlink(),
        "{label} must not be a symbolic link"
    );
    ensure!(metadata.is_dir(), "{label} must be a directory");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "{label} must not be accessible by group or others"
        );
    }
    Ok(())
}

fn validate_file_metadata(metadata: &Metadata, label: &str, private: bool) -> Result<()> {
    ensure!(metadata.is_file(), "{label} path must be a regular file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let forbidden = if private { 0o077 } else { 0o022 };
        ensure!(
            metadata.permissions().mode() & forbidden == 0,
            "{label} has unsafe permissions"
        );
        ensure!(
            metadata.nlink() == 1,
            "{label} must have exactly one hard link"
        );
    }
    Ok(())
}

fn ensure_same_file(before: &Metadata, opened: &Metadata, label: &str) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            before.dev() == opened.dev() && before.ino() == opened.ino(),
            "{label} changed while opening"
        );
    }
    #[cfg(not(unix))]
    {
        ensure!(
            before.len() == opened.len() && before.modified().ok() == opened.modified().ok(),
            "{label} changed while opening"
        );
    }
    Ok(())
}

fn ensure_stable_file(before: &Metadata, after: &Metadata, label: &str) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            before.dev() == after.dev()
                && before.ino() == after.ino()
                && before.nlink() == after.nlink()
                && before.mode() == after.mode()
                && before.uid() == after.uid()
                && before.gid() == after.gid()
                && before.len() == after.len()
                && before.mtime() == after.mtime()
                && before.mtime_nsec() == after.mtime_nsec()
                && before.ctime() == after.ctime()
                && before.ctime_nsec() == after.ctime_nsec(),
            "{label} changed while reading"
        );
    }
    #[cfg(not(unix))]
    {
        let _ = (before, after, label);
        bail!("secure Guard file access requires Unix");
    }
    Ok(())
}

fn ensure_same_directory(before: &Metadata, after: &Metadata, label: &str) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            before.dev() == after.dev()
                && before.ino() == after.ino()
                && before.mode() == after.mode()
                && before.uid() == after.uid()
                && before.gid() == after.gid(),
            "{label} directory changed while accessing the file"
        );
    }
    #[cfg(not(unix))]
    {
        let _ = (before, after, label);
        bail!("secure Guard file access requires Unix");
    }
    Ok(())
}

fn require_unix(label: &str) -> Result<()> {
    #[cfg(not(unix))]
    bail!("secure {label} access requires Unix");
    #[cfg(unix)]
    let _ = label;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn private_directory(name: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "praxis-llm-guard-secure-file-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir(&directory).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        directory
    }

    #[test]
    fn private_file_round_trip() {
        let directory = private_directory("round-trip");
        let path = directory.join("token");
        write_private_new(&path, "test token", b"secret\n", 64).unwrap();
        assert_eq!(
            read_private_string(&path, "test token", 64)
                .unwrap()
                .as_str(),
            "secret\n"
        );
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn private_file_rejects_symlink_and_broad_permissions() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let directory = private_directory("negative");
        let target = directory.join("target");
        write_private_new(&target, "target", b"secret", 64).unwrap();
        let link = directory.join("link");
        symlink(&target, &link).unwrap();
        assert!(read_private_bytes(&link, "link", 64).is_err());

        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(read_private_bytes(&target, "target", 64).is_err());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn private_file_rejects_hard_link_and_writable_parent() {
        use std::os::unix::fs::PermissionsExt;

        let directory = private_directory("hard-link");
        let target = directory.join("target");
        write_private_new(&target, "target", b"secret", 64).unwrap();
        let linked = directory.join("linked");
        std::fs::hard_link(&target, &linked).unwrap();
        assert!(read_private_bytes(&target, "target", 64).is_err());
        std::fs::remove_file(&linked).unwrap();

        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o720)).unwrap();
        assert!(read_private_bytes(&target, "target", 64).is_err());
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn private_directory_rejects_symlink_and_broad_permissions() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let root = private_directory("directory");
        let created = root.join("created");
        prepare_private_directory(&created, "created directory").unwrap();

        let broad = root.join("broad");
        std::fs::create_dir(&broad).unwrap();
        std::fs::set_permissions(&broad, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(prepare_private_directory(&broad, "broad directory").is_err());

        let link = root.join("link");
        symlink(&created, &link).unwrap();
        assert!(prepare_private_directory(&link, "linked directory").is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn private_database_rejects_links_and_broad_permissions() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let directory = private_directory("database");
        let database = directory.join("guard.db");
        prepare_private_database(&database, "Guard database").unwrap();
        assert_eq!(
            std::fs::symlink_metadata(&database)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let link = directory.join("linked.db");
        symlink(&database, &link).unwrap();
        assert!(prepare_private_database(&link, "Guard database").is_err());

        std::fs::set_permissions(&database, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(prepare_private_database(&database, "Guard database").is_err());
        std::fs::remove_dir_all(directory).unwrap();
    }
}
