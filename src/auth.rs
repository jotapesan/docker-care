//! Persistencia local de usuarios y sesiones.
//!
//! Este modulo administra autenticacion con SQLite local,
//! hash seguro de contrasenas y sesiones por token.

use anyhow::{anyhow, Result};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use rand::rngs::OsRng;
use rusqlite::{params, Connection};
use uuid::Uuid;

/// Almacen local de autenticacion basado en SQLite.
#[derive(Clone)]
pub struct AuthStore {
    db_path: String,
}

/// Usuario autenticado recuperado desde una sesion valida.
#[derive(Debug, Clone)]
pub struct AuthenticatedUser {
    /// Identificador unico del usuario.
    pub id: i64,
    /// Nombre de usuario.
    pub username: String,
}

impl AuthStore {
    /// Crea el almacen apuntando a una base local y asegura el esquema inicial.
    pub fn new(db_path: impl Into<String>) -> Result<Self> {
        let store = Self {
            db_path: db_path.into(),
        };
        store.ensure_schema()?;
        Ok(store)
    }

    /// Indica si existe al menos un usuario registrado.
    pub fn has_users(&self) -> Result<bool> {
        let conn = self.open()?;
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |row| row.get(0))?;
        Ok(count > 0)
    }

    /// Crea el primer usuario si la base aun no tiene usuarios.
    pub fn create_first_user(&self, username: &str, password: &str) -> Result<i64> {
        if self.has_users()? {
            return Err(anyhow!("already initialized"));
        }

        self.create_user(username, password)
    }

    /// Verifica credenciales y devuelve el usuario autenticado si son validas.
    pub fn authenticate(&self, username: &str, password: &str) -> Result<Option<AuthenticatedUser>> {
        let conn = self.open()?;
        let mut stmt = conn.prepare("SELECT id, username, password_hash FROM users WHERE username = ?1")?;
        let mut rows = stmt.query(params![username])?;

        let Some(row) = rows.next()? else {
            return Ok(None);
        };

        let user_id: i64 = row.get(0)?;
        let user_name: String = row.get(1)?;
        let password_hash: String = row.get(2)?;

        if verify_password(password, &password_hash)? {
            Ok(Some(AuthenticatedUser {
                id: user_id,
                username: user_name,
            }))
        } else {
            Ok(None)
        }
    }

    /// Crea una sesion para el usuario y devuelve el token plano para cookie.
    pub fn create_session(&self, user_id: i64) -> Result<String> {
        let token = Uuid::new_v4().to_string();
        let conn = self.open()?;

        conn.execute(
            "INSERT INTO sessions (token, user_id) VALUES (?1, ?2)",
            params![token, user_id],
        )?;

        Ok(token)
    }

    /// Busca un usuario autenticado a partir de token de sesion.
    pub fn user_by_session(&self, token: &str) -> Result<Option<AuthenticatedUser>> {
        let conn = self.open()?;
        let mut stmt = conn.prepare(
            "SELECT u.id, u.username
             FROM sessions s
             JOIN users u ON u.id = s.user_id
             WHERE s.token = ?1",
        )?;

        let mut rows = stmt.query(params![token])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };

        Ok(Some(AuthenticatedUser {
            id: row.get(0)?,
            username: row.get(1)?,
        }))
    }

    /// Elimina una sesion especifica.
    pub fn delete_session(&self, token: &str) -> Result<()> {
        let conn = self.open()?;
        conn.execute("DELETE FROM sessions WHERE token = ?1", params![token])?;
        Ok(())
    }

    fn create_user(&self, username: &str, password: &str) -> Result<i64> {
        let password_hash = hash_password(password)?;
        let conn = self.open()?;

        conn.execute(
            "INSERT INTO users (username, password_hash) VALUES (?1, ?2)",
            params![username, password_hash],
        )?;

        Ok(conn.last_insert_rowid())
    }

    fn ensure_schema(&self) -> Result<()> {
        let conn = self.open()?;

        conn.execute_batch(
            "
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            ",
        )?;

        Ok(())
    }

    fn open(&self) -> Result<Connection> {
        Ok(Connection::open(&self.db_path)?)
    }
}

fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    Ok(argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|err| anyhow!(err.to_string()))?
        .to_string())
}

fn verify_password(password: &str, password_hash: &str) -> Result<bool> {
    let parsed_hash =
        PasswordHash::new(password_hash).map_err(|err| anyhow!(err.to_string()))?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed_hash)
        .is_ok())
}
