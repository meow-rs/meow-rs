//! Explicit saves only. These blocking operations run off the relay and
//! controller executors. A transaction publishes a whole stopped session.
use super::{Capture, Uuid};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde_json::Value;
use std::{fs, io, path::Path};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub struct Archive(Connection);

impl Archive {
    pub fn exists(dir: &Path) -> io::Result<bool> {
        dir.join("sessions.db").try_exists()
    }

    pub fn open(dir: &Path) -> Result<Self> {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.recursive(true).create(dir)?;
        let meta = fs::symlink_metadata(dir)?;
        if !meta.is_dir() {
            return Err("capture directory must be a directory".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err("capture directory must be private".into());
            }
        }
        // SQLite NOFOLLOW checks every component. macOS exposes the
        // system temporary directory through /var -> /private/var.
        #[cfg(unix)]
        let dir = dir.canonicalize()?;
        let path = dir.join("sessions.db");
        let mut file = fs::OpenOptions::new();
        file.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            file.mode(0o600);
        }
        match file.open(&path) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e.into()),
            _ => {}
        }
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.is_file() {
            return Err("capture archive must be a regular file".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if metadata.permissions().mode() & 0o077 != 0 || metadata.nlink() != 1 {
                return Err("capture archive must be private".into());
            }
        }
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA secure_delete = ON;
             CREATE TABLE IF NOT EXISTS sessions (
                 id TEXT PRIMARY KEY, summary TEXT NOT NULL,
                 started_ms INTEGER NOT NULL, count INTEGER NOT NULL, bytes INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS records (
                 session TEXT REFERENCES sessions(id) ON DELETE CASCADE,
                 idx INTEGER, data TEXT NOT NULL, PRIMARY KEY(session, idx)
             );",
        )?;
        Ok(Self(conn))
    }

    pub fn save(&mut self, capture: &Capture, id: Uuid) -> Result<()> {
        let session = capture
            .overview()
            .filter(|s| s.id == id && s.stopped.is_some())
            .ok_or("expected a stopped session")?;
        let key = id.to_string();
        let tx = self.0.transaction()?;
        if tx.execute(
            "INSERT OR IGNORE INTO sessions VALUES (?1,?2,?3,?4,?5)",
            params![
                key,
                serde_json::to_string(&session)?,
                session.started_ms,
                session.entries.len(),
                session.bytes
            ],
        )? == 0
        {
            return Ok(());
        }
        for entry in &session.entries {
            let record = capture.record(id, entry.index).ok_or("capture replaced")?;
            tx.execute(
                "INSERT INTO records VALUES (?1,?2,?3)",
                params![key, entry.index, serde_json::to_string(&record)?],
            )?;
        }
        tx.execute(
            "DELETE FROM sessions WHERE rowid NOT IN
                    (SELECT rowid FROM sessions ORDER BY rowid DESC LIMIT 5)",
            [],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn list(&self) -> Result<Vec<Value>> {
        let mut statement = self.0.prepare(
            "SELECT id, started_ms, count, bytes FROM sessions ORDER BY rowid DESC LIMIT 5",
        )?;
        let items = statement.query_map([], |row| {
            Ok(serde_json::json!({
                "id": row.get::<_, String>(0)?, "started_ms": row.get::<_, u64>(1)?,
                "count": row.get::<_, usize>(2)?, "bytes": row.get::<_, usize>(3)?,
            }))
        })?;
        Ok(items.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn get(&self, id: Uuid, index: Option<usize>) -> Result<Option<String>> {
        let key = id.to_string();
        Ok(match index {
            None => self
                .0
                .query_row("SELECT summary FROM sessions WHERE id=?1", [key], |r| {
                    r.get(0)
                }),
            Some(idx) => self.0.query_row(
                "SELECT data FROM records WHERE session=?1 AND idx=?2",
                params![key, idx],
                |r| r.get(0),
            ),
        }
        .optional()?)
    }

    pub fn delete(&self, id: Uuid) -> Result<bool> {
        Ok(self
            .0
            .execute("DELETE FROM sessions WHERE id=?1", [id.to_string()])?
            > 0)
    }
}
