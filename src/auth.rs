//! Persistencia local de usuarios, sesiones, configuracion y nodos.
//!
//! Este modulo administra autenticacion con SQLite local,
//! hash seguro de contrasenas, sesiones por token,
//! configuracion de modo (coordinator/node) y registro de nodos.

use anyhow::{anyhow, Result};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use rand::rngs::OsRng;
use rusqlite::{params, Connection};
use serde::Serialize;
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

/// Configuracion de la instancia: modo (coordinator/node) y clave API.
#[derive(Debug, Clone)]
pub struct Config {
    /// Identificador unico de la configuracion.
    pub id: i64,
    /// Modo: "coordinator" o "node".
    pub mode: String,
    /// Clave API para autenticar esta instancia.
    pub api_key: String,
    /// Timestamp de creacion.
    pub created_at: String,
}

/// Informacion sobre un nodo registrado en el coordinador.
#[derive(Debug, Clone, Serialize)]
pub struct NodeInfo {
    /// Identificador unico del nodo.
    pub id: i64,
    /// Direccion IP del nodo.
    pub ip: String,
    /// Clave API del nodo.
    pub api_key: String,
    /// Timestamp del ultimo health check.
    pub last_seen: Option<String>,
    /// Timestamp de registro.
    pub created_at: String,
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

    /// Obtiene la configuracion de la instancia.
    pub fn get_config(&self) -> Result<Option<Config>> {
        let conn = self.open()?;
        let mut stmt = conn.prepare("SELECT id, mode, api_key, created_at FROM config LIMIT 1")?;
        let mut rows = stmt.query([])?;

        let Some(row) = rows.next()? else {
            return Ok(None);
        };

        Ok(Some(Config {
            id: row.get(0)?,
            mode: row.get(1)?,
            api_key: row.get(2)?,
            created_at: row.get(3)?,
        }))
    }

    /// Establece la configuracion (modo y clave API).
    pub fn set_config(&self, mode: &str, api_key: &str) -> Result<()> {
        let conn = self.open()?;
        
        // Si existe, actualizar; si no, insertar
        if self.get_config()?.is_some() {
            conn.execute(
                "UPDATE config SET mode = ?1, api_key = ?2",
                params![mode, api_key],
            )?;
        } else {
            conn.execute(
                "INSERT INTO config (mode, api_key) VALUES (?1, ?2)",
                params![mode, api_key],
            )?;
        }

        Ok(())
    }

    /// Obtiene o crea la configuracion con valores por defecto.
    pub fn get_or_create_config(&self) -> Result<Config> {
        if let Some(config) = self.get_config()? {
            return Ok(config);
        }

        // Crear con modo "node" y API key generada por defecto
        let api_key = Uuid::new_v4().to_string();
        self.set_config("node", &api_key)?;
        
        self.get_config()?.ok_or_else(|| anyhow!("failed to create config"))
    }

    /// Agrega un nodo al coordinador.
    pub fn add_node(&self, ip: &str, api_key: &str) -> Result<i64> {
        let conn = self.open()?;

        conn.execute(
            "INSERT INTO nodes (ip, api_key) VALUES (?1, ?2)",
            params![ip, api_key],
        )?;

        Ok(conn.last_insert_rowid())
    }

    /// Obtiene todos los nodos registrados.
    pub fn get_nodes(&self) -> Result<Vec<NodeInfo>> {
        let conn = self.open()?;
        let mut stmt = conn.prepare("SELECT id, ip, api_key, last_seen, created_at FROM nodes ORDER BY created_at DESC")?;
        let mut rows = stmt.query([])?;

        let mut nodes = Vec::new();
        while let Some(row) = rows.next()? {
            nodes.push(NodeInfo {
                id: row.get(0)?,
                ip: row.get(1)?,
                api_key: row.get(2)?,
                last_seen: row.get(3)?,
                created_at: row.get(4)?,
            });
        }

        Ok(nodes)
    }

    /// Obtiene un nodo por su ID.
    pub fn get_node(&self, node_id: i64) -> Result<Option<NodeInfo>> {
        let conn = self.open()?;
        let mut stmt = conn.prepare("SELECT id, ip, api_key, last_seen, created_at FROM nodes WHERE id = ?1")?;
        let mut rows = stmt.query(params![node_id])?;

        let Some(row) = rows.next()? else {
            return Ok(None);
        };

        Ok(Some(NodeInfo {
            id: row.get(0)?,
            ip: row.get(1)?,
            api_key: row.get(2)?,
            last_seen: row.get(3)?,
            created_at: row.get(4)?,
        }))
    }

    /// Obtiene un nodo por su API key.
    pub fn get_node_by_api_key(&self, api_key: &str) -> Result<Option<NodeInfo>> {
        let conn = self.open()?;
        let mut stmt = conn.prepare("SELECT id, ip, api_key, last_seen, created_at FROM nodes WHERE api_key = ?1")?;
        let mut rows = stmt.query(params![api_key])?;

        let Some(row) = rows.next()? else {
            return Ok(None);
        };

        Ok(Some(NodeInfo {
            id: row.get(0)?,
            ip: row.get(1)?,
            api_key: row.get(2)?,
            last_seen: row.get(3)?,
            created_at: row.get(4)?,
        }))
    }

    /// Elimina un nodo del coordinador.
    pub fn remove_node(&self, node_id: i64) -> Result<()> {
        let conn = self.open()?;
        conn.execute("DELETE FROM nodes WHERE id = ?1", params![node_id])?;
        Ok(())
    }

    /// Actualiza el timestamp last_seen de un nodo.
    pub fn update_node_last_seen(&self, node_id: i64) -> Result<()> {
        let conn = self.open()?;
        conn.execute(
            "UPDATE nodes SET last_seen = datetime('now') WHERE id = ?1",
            params![node_id],
        )?;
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

            CREATE TABLE IF NOT EXISTS config (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mode TEXT NOT NULL DEFAULT 'node',
                api_key TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS nodes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                api_key TEXT NOT NULL UNIQUE,
                last_seen TEXT,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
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
