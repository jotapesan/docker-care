//! Gestión de configuración de modo y claves API.
//!
//! Proporciona funciones para determinar si la instancia es un coordinador o nodo,
//! y funciones para autenticar nodos usando claves API.

use crate::auth::{AuthStore, Config};
use anyhow::Result;

/// Modos de operación posibles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationMode {
    /// Modo coordinador: monitorea múltiples nodos.
    Coordinator,
    /// Modo nodo: reporta al coordinador.
    Node,
}

impl OperationMode {
    /// Convierte un string a OperationMode.
    pub fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "coordinator" => Some(Self::Coordinator),
            "node" => Some(Self::Node),
            _ => None,
        }
    }

    /// Convierte OperationMode a string.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Coordinator => "coordinator",
            Self::Node => "node",
        }
    }
}

/// Obtiene el modo de operación de la instancia.
pub fn get_mode(auth: &AuthStore) -> Result<OperationMode> {
    let config = auth.get_or_create_config()?;
    let mode = OperationMode::from_str(&config.mode)
        .unwrap_or(OperationMode::Node);
    Ok(mode)
}

/// Obtiene la clave API de la instancia.
pub fn get_api_key(auth: &AuthStore) -> Result<String> {
    let config = auth.get_or_create_config()?;
    Ok(config.api_key)
}

/// Establece el modo de operación de la instancia.
pub fn set_mode(auth: &AuthStore, mode: OperationMode) -> Result<()> {
    let config = auth.get_or_create_config()?;
    auth.set_config(mode.as_str(), &config.api_key)?;
    Ok(())
}

/// Verifica si una clave API es válida (autenticación de nodo).
pub fn verify_api_key(auth: &AuthStore, api_key: &str) -> Result<bool> {
    let node = auth.get_node_by_api_key(api_key)?;
    Ok(node.is_some())
}

/// Obtiene la configuración actual.
pub fn get_config(auth: &AuthStore) -> Result<Config> {
    auth.get_or_create_config()
}
