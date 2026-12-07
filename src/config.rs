//! Modos de operacion de la instancia.

/// Modos de operación posibles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationMode {
    /// Modo coordinador (predeterminado): monitorea el host local y los nodos hijos.
    Coordinator,
    /// Modo nodo: monitorea el host local y reporta al coordinador.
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
