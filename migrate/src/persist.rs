//! Install a capsule without leaving a short file in its place.
//!
//! The bytes are synced to a temporary sibling first. The caller reopens that
//! sibling and unseals it before this module links the sibling into the final
//! name.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::error::MigrateError;

pub struct StagedCapsule {
    temp: PathBuf,
}

impl StagedCapsule {
    pub fn path(&self) -> &Path {
        &self.temp
    }

    pub fn install(self, dest: &Path) -> Result<(), MigrateError> {
        match fs::symlink_metadata(dest) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(MigrateError::transport(format!(
                    "{} is a symlink",
                    dest.display()
                )));
            }
            Ok(meta) if !meta.is_file() => {
                return Err(MigrateError::transport(format!(
                    "{} is not a file",
                    dest.display()
                )));
            }
            Ok(_) => {
                return Err(MigrateError::transport(format!(
                    "{} already exists",
                    dest.display()
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(MigrateError::io(
                    format!("inspect {}", dest.display()),
                    error,
                ));
            }
        }

        fs::hard_link(&self.temp, dest).map_err(|error| {
            MigrateError::io(
                format!("link {} to {}", self.temp.display(), dest.display()),
                error,
            )
        })?;
        let _ = fs::remove_file(&self.temp);
        sync_parent(dest)?;
        Ok(())
    }
}

impl Drop for StagedCapsule {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.temp);
    }
}

pub fn stage(dest: &Path, bytes: &[u8]) -> Result<StagedCapsule, MigrateError> {
    stage_mode(dest, bytes, 0o600)
}

/// Write `bytes` to a temporary sibling of `dest`. The caller links it into
/// place with [`commit_files`].
pub fn stage_file(dest: &Path, bytes: &[u8], mode: u32) -> Result<StagedCapsule, MigrateError> {
    stage_mode(dest, bytes, mode)
}

struct Placed {
    dest: PathBuf,
}

/// Link every staged file into place. A failure removes the files this call
/// created.
pub fn commit_files(files: Vec<(StagedCapsule, PathBuf)>) -> Result<(), MigrateError> {
    for (_, dest) in &files {
        guard_output(dest)?;
    }
    let mut placed = Vec::new();
    for (staged, dest) in files {
        if let Err(error) = staged.install(&dest) {
            return finish_rollback(error, &placed);
        }
        placed.push(Placed { dest });
    }
    Ok(())
}

fn finish_rollback(error: MigrateError, placed: &[Placed]) -> Result<(), MigrateError> {
    if let Err(undo_error) = undo(placed) {
        return Err(rollback_error(error, undo_error));
    }
    Err(error)
}

fn rollback_error(error: MigrateError, undo_error: MigrateError) -> MigrateError {
    MigrateError::transport(format!("{error}; rollback failed: {undo_error}"))
}

fn undo(placed: &[Placed]) -> Result<(), MigrateError> {
    for item in placed.iter().rev() {
        fs::remove_file(&item.dest)
            .map_err(|error| MigrateError::io(format!("remove {}", item.dest.display()), error))?;
        sync_parent(&item.dest)?;
    }
    Ok(())
}

fn stage_mode(dest: &Path, bytes: &[u8], mode: u32) -> Result<StagedCapsule, MigrateError> {
    let temp = temp_sibling(dest);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&temp)
        .map_err(|error| MigrateError::io(format!("create {}", temp.display()), error))?;
    let write = (|| {
        file.write_all(bytes)
            .map_err(|error| MigrateError::io(format!("write {}", temp.display()), error))?;
        file.sync_all()
            .map_err(|error| MigrateError::io(format!("sync {}", temp.display()), error))?;
        Ok(())
    })();
    if let Err(error) = write {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    drop(file);
    Ok(StagedCapsule { temp })
}

/// Refuse to start a target that would destroy an existing capsule by typo.
pub fn guard_output(path: &Path) -> Result<(), MigrateError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(MigrateError::transport(format!(
            "{} is a symlink",
            path.display()
        ))),
        Ok(meta) if !meta.is_file() => Err(MigrateError::transport(format!(
            "{} is not a file",
            path.display()
        ))),
        Ok(_) => Err(MigrateError::transport(format!(
            "{} already exists",
            path.display()
        ))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(MigrateError::io(
            format!("inspect {}", path.display()),
            error,
        )),
    }
}

fn temp_sibling(path: &Path) -> PathBuf {
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(format!(".{}.tmp", std::process::id()));
    PathBuf::from(tmp)
}

/// Directory that holds `path`. The parent of a bare relative filename is
/// empty, and that names the current directory.
pub fn containing_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn sync_parent(path: &Path) -> Result<(), MigrateError> {
    let parent = containing_dir(path);
    File::open(parent)
        .and_then(|file| file.sync_all())
        .map_err(|error| MigrateError::io(format!("sync {}", parent.display()), error))
}
