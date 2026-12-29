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
use uuid::Uuid;

use crate::docker_client::Row;

/// Almacen local de autenticacion basado en SQLite.
#[derive(Clone)]
pub struct AuthStore {
    db_path: String,
}

/// Perfil de acceso de un usuario.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// Acceso total: reiniciar, configurar, gestionar nodos y usuarios.
    Admin,
    /// Solo lectura: listado de contenedores y sus logs.
    Logs,
}

impl Profile {
    /// Convierte el codigo de formulario o base de datos.
    pub fn from_code(code: &str) -> Option<Self> {
        match code {
            "admin" => Some(Self::Admin),
            "logs" => Some(Self::Logs),
            _ => None,
        }
    }

    /// Codigo con el que se persiste el perfil.
    pub fn code(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Logs => "logs",
        }
    }

    /// Lee el valor persistido. Un valor desconocido recibe el menor privilegio.
    fn from_db(code: &str) -> Self {
        Self::from_code(code).unwrap_or(Self::Logs)
    }
}

/// Usuario listado en la gestion de usuarios.
#[derive(Debug, Clone)]
pub struct UserAccount {
    /// Identificador unico.
    pub id: i64,
    /// Nombre de usuario.
    pub username: String,
    /// Perfil de acceso.
    pub profile: Profile,
    /// Fecha de creacion (UTC).
    pub created_at: String,
}

/// Usuario autenticado recuperado desde una sesion valida.
#[derive(Debug, Clone)]
pub struct AuthenticatedUser {
    /// Identificador unico del usuario.
    pub id: i64,
    /// Nombre de usuario.
    pub username: String,
    /// Perfil de acceso.
    pub profile: Profile,
}

impl AuthenticatedUser {
    /// Indica si puede ejecutar acciones de administracion.
    pub fn is_admin(&self) -> bool {
        self.profile == Profile::Admin
    }
}

/// Configuracion de la instancia.
#[derive(Debug, Clone)]
pub struct Config {
    /// Modo: "coordinator" o "node".
    pub mode: String,
    /// Clave API del coordinador: los nodos la usan para autenticar sus reportes.
    pub api_key: String,
    /// Identificador unico y estable de esta instancia (usado al reportar como nodo).
    pub node_uid: String,
    /// URL base del coordinador al que reporta este nodo (modo nodo).
    pub coordinator_url: Option<String>,
    /// Clave API del coordinador al que reporta este nodo (modo nodo).
    pub coordinator_api_key: Option<String>,
    /// Ultimo reporte exitoso enviado al coordinador (RFC3339).
    pub last_report_at: Option<String>,
    /// Error del ultimo intento de reporte, si fallo.
    pub last_report_error: Option<String>,
}

impl Config {
    /// Indica si este nodo tiene un coordinador configurado.
    pub fn has_coordinator(&self) -> bool {
        self.coordinator_url.is_some() && self.coordinator_api_key.is_some()
    }
}

/// Nodo hijo que reporta su estado al coordinador.
#[derive(Debug, Clone)]
pub struct ChildNode {
    /// Identificador local.
    pub id: i64,
    /// Identificador unico reportado por el nodo.
    pub node_uid: String,
    /// Hostname reportado por el nodo.
    pub hostname: String,
    /// Direccion IP desde la que se recibio el ultimo reporte.
    pub address: String,
    /// Version de docker-care del nodo.
    pub version: String,
    /// Contenedores del ultimo reporte.
    pub containers: Vec<Row>,
    /// Timestamp del ultimo reporte (RFC3339).
    pub last_seen: String,
    /// Timestamp del primer registro.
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

        self.create_user(username, password, Profile::Admin)
    }

    /// Verifica credenciales y devuelve el usuario autenticado si son validas.
    pub fn authenticate(&self, username: &str, password: &str) -> Result<Option<AuthenticatedUser>> {
        let conn = self.open()?;
        let mut stmt = conn.prepare("SELECT id, username, password_hash, profile FROM users WHERE username = ?1")?;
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
                profile: Profile::from_db(&row.get::<_, String>(3)?),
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
            "SELECT u.id, u.username, u.profile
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
            profile: Profile::from_db(&row.get::<_, String>(2)?),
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
        let mut stmt = conn.prepare(
            "SELECT mode, api_key, node_uid, coordinator_url, coordinator_api_key,
                    last_report_at, last_report_error
             FROM config ORDER BY id LIMIT 1",
        )?;
        let mut rows = stmt.query([])?;

        let Some(row) = rows.next()? else {
            return Ok(None);
        };

        Ok(Some(Config {
            mode: row.get(0)?,
            api_key: row.get(1)?,
            node_uid: row.get(2)?,
            coordinator_url: row.get(3)?,
            coordinator_api_key: row.get(4)?,
            last_report_at: row.get(5)?,
            last_report_error: row.get(6)?,
        }))
    }

    /// Obtiene o crea la configuracion con valores por defecto (modo coordinador).
    pub fn get_or_create_config(&self) -> Result<Config> {
        if let Some(config) = self.get_config()? {
            return Ok(config);
        }

        let conn = self.open()?;
        conn.execute(
            "INSERT INTO config (mode, api_key, node_uid) VALUES ('coordinator', ?1, ?2)",
            params![Uuid::new_v4().to_string(), Uuid::new_v4().to_string()],
        )?;

        self.get_config()?.ok_or_else(|| anyhow!("failed to create config"))
    }

    /// Cambia el modo de operacion ("coordinator" o "node").
    pub fn set_mode(&self, mode: &str) -> Result<()> {
        self.get_or_create_config()?;
        self.open()?.execute("UPDATE config SET mode = ?1", params![mode])?;
        Ok(())
    }

    /// Reemplaza la clave API del coordinador por una nueva generada aleatoriamente.
    pub fn regenerate_api_key(&self) -> Result<String> {
        self.get_or_create_config()?;
        let api_key = Uuid::new_v4().to_string();
        self.open()?.execute("UPDATE config SET api_key = ?1", params![api_key])?;
        Ok(api_key)
    }

    /// Guarda el coordinador al que reporta este nodo.
    pub fn set_coordinator(&self, url: &str, api_key: &str) -> Result<()> {
        self.get_or_create_config()?;
        self.open()?.execute(
            "UPDATE config SET coordinator_url = ?1, coordinator_api_key = ?2",
            params![url, api_key],
        )?;
        Ok(())
    }

    /// Elimina el coordinador configurado y el estado de reportes.
    pub fn clear_coordinator(&self) -> Result<()> {
        self.open()?.execute(
            "UPDATE config SET coordinator_url = NULL, coordinator_api_key = NULL,
                               last_report_at = NULL, last_report_error = NULL",
            [],
        )?;
        Ok(())
    }

    /// Registra el resultado del ultimo intento de reporte al coordinador.
    pub fn record_report_result(&self, at: &str, error: Option<&str>) -> Result<()> {
        let conn = self.open()?;
        match error {
            None => conn.execute(
                "UPDATE config SET last_report_at = ?1, last_report_error = NULL",
                params![at],
            )?,
            Some(err) => conn.execute("UPDATE config SET last_report_error = ?1", params![err])?,
        };
        Ok(())
    }

    /// Inserta o actualiza el estado reportado por un nodo hijo.
    pub fn upsert_child_node(
        &self,
        node_uid: &str,
        hostname: &str,
        address: &str,
        version: &str,
        containers: &[Row],
        seen_at: &str,
    ) -> Result<()> {
        let containers_json = serde_json::to_string(containers)?;
        self.open()?.execute(
            "INSERT INTO child_nodes (node_uid, hostname, address, version, containers_json, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(node_uid) DO UPDATE SET
                hostname = excluded.hostname,
                address = excluded.address,
                version = excluded.version,
                containers_json = excluded.containers_json,
                last_seen = excluded.last_seen",
            params![node_uid, hostname, address, version, containers_json, seen_at],
        )?;
        Ok(())
    }

    /// Obtiene los nodos hijos registrados, ordenados por hostname.
    pub fn get_child_nodes(&self) -> Result<Vec<ChildNode>> {
        let conn = self.open()?;
        let mut stmt = conn.prepare(
            "SELECT id, node_uid, hostname, address, version, containers_json, last_seen, created_at
             FROM child_nodes ORDER BY lower(hostname)",
        )?;
        let mut rows = stmt.query([])?;

        let mut nodes = Vec::new();
        while let Some(row) = rows.next()? {
            let containers_json: String = row.get(5)?;
            nodes.push(ChildNode {
                id: row.get(0)?,
                node_uid: row.get(1)?,
                hostname: row.get(2)?,
                address: row.get(3)?,
                version: row.get(4)?,
                containers: serde_json::from_str(&containers_json).unwrap_or_default(),
                last_seen: row.get(6)?,
                created_at: row.get(7)?,
            });
        }

        Ok(nodes)
    }

    /// Elimina un nodo hijo del coordinador.
    pub fn remove_child_node(&self, node_id: i64) -> Result<()> {
        self.open()?
            .execute("DELETE FROM child_nodes WHERE id = ?1", params![node_id])?;
        Ok(())
    }

    /// Lista los usuarios ordenados por nombre.
    pub fn list_users(&self) -> Result<Vec<UserAccount>> {
        let conn = self.open()?;
        let mut stmt = conn.prepare(
            "SELECT id, username, profile, created_at FROM users ORDER BY lower(username)",
        )?;
        let users = stmt
            .query_map([], |row| {
                Ok(UserAccount {
                    id: row.get(0)?,
                    username: row.get(1)?,
                    profile: Profile::from_db(&row.get::<_, String>(2)?),
                    created_at: row.get(3)?,
                })
            })?
            .collect::<std::result::Result<_, _>>()?;
        Ok(users)
    }

    /// Cambia el perfil de un usuario.
    pub fn set_profile(&self, user_id: i64, profile: Profile) -> Result<()> {
        self.open()?.execute(
            "UPDATE users SET profile = ?1 WHERE id = ?2",
            params![profile.code(), user_id],
        )?;
        Ok(())
    }

    /// Elimina un usuario y sus sesiones.
    pub fn delete_user(&self, user_id: i64) -> Result<()> {
        let conn = self.open()?;
        conn.execute("DELETE FROM sessions WHERE user_id = ?1", params![user_id])?;
        conn.execute("DELETE FROM users WHERE id = ?1", params![user_id])?;
        Ok(())
    }

    /// Crea un usuario con el perfil indicado.
    pub fn create_user(&self, username: &str, password: &str, profile: Profile) -> Result<i64> {
        let password_hash = hash_password(password)?;
        let conn = self.open()?;

        conn.execute(
            "INSERT INTO users (username, password_hash, profile) VALUES (?1, ?2, ?3)",
            params![username, password_hash, profile.code()],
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
                mode TEXT NOT NULL DEFAULT 'coordinator',
                api_key TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS child_nodes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_uid TEXT NOT NULL UNIQUE,
                hostname TEXT NOT NULL,
                address TEXT NOT NULL,
                version TEXT NOT NULL DEFAULT '',
                containers_json TEXT NOT NULL DEFAULT '[]',
                last_seen TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            ",
        )?;

        // Los usuarios anteriores a los perfiles tenian acceso total.
        add_column_if_missing(&conn, "users", "profile", "TEXT NOT NULL DEFAULT 'admin'")?;

        // Migraciones incrementales de la tabla config (bases creadas por versiones previas).
        let legacy_config = add_column_if_missing(&conn, "config", "coordinator_url", "TEXT")?;
        add_column_if_missing(&conn, "config", "node_uid", "TEXT")?;
        add_column_if_missing(&conn, "config", "coordinator_api_key", "TEXT")?;
        add_column_if_missing(&conn, "config", "last_report_at", "TEXT")?;
        add_column_if_missing(&conn, "config", "last_report_error", "TEXT")?;

        // Versiones previas creaban la configuracion en modo "node" por defecto, sin
        // posibilidad real de reportar. Al migrar, esas instancias pasan al nuevo
        // modo predeterminado (coordinador). Solo ocurre una vez.
        if legacy_config {
            conn.execute("UPDATE config SET mode = 'coordinator'", [])?;
        }

        let missing_uid: Vec<i64> = conn
            .prepare("SELECT id FROM config WHERE node_uid IS NULL")?
            .query_map([], |row| row.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        for id in missing_uid {
            conn.execute(
                "UPDATE config SET node_uid = ?1 WHERE id = ?2",
                params![Uuid::new_v4().to_string(), id],
            )?;
        }

        Ok(())
    }

    fn open(&self) -> Result<Connection> {
        Ok(Connection::open(&self.db_path)?)
    }
}

/// Agrega una columna si no existe. Devuelve `true` si la agrego.
fn add_column_if_missing(conn: &Connection, table: &str, column: &str, decl: &str) -> Result<bool> {
    let exists = conn
        .prepare(&format!("SELECT 1 FROM pragma_table_info('{table}') WHERE name = ?1"))?
        .exists(params![column])?;
    if !exists {
        conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"))?;
    }
    Ok(!exists)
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
