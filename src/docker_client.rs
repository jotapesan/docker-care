//! Operaciones de integracion con Docker.
//!
//! Este modulo encapsula la conexion al daemon y la logica de lectura/reparacion
//! de contenedores para mantener separada la capa de infraestructura.

use std::cmp::Ordering;

use anyhow::Result;
use bollard::container::{
    InspectContainerOptions, ListContainersOptions, LogsOptions, RestartContainerOptions,
};
use bollard::models::{ContainerInspectResponse, ContainerSummary, Port};
use bollard::Docker;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};

/// Tamano maximo de log que se envia al navegador.
const MAX_LOG_BYTES: usize = 1024 * 1024;

/// Ultimas lineas del log de un contenedor.
pub struct ContainerLogs {
    /// Nombre del contenedor.
    pub name: String,
    /// Texto del log (stdout y stderr, con timestamps).
    pub text: String,
    /// `true` si se descartaron lineas antiguas por tamano.
    pub truncated: bool,
}

/// Fila del reporte de estado mostrado en la pagina `/status`.
///
/// Tambien es el formato con el que un nodo reporta sus contenedores al coordinador.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Row {
    /// Nombre normalizado del contenedor.
    pub name: String,
    /// Identificador completo del contenedor para operaciones (ej. restart).
    pub full_id: String,
    /// Identificador corto (12 caracteres) para visualizacion.
    pub id: String,
    /// Imagen utilizada por el contenedor.
    pub image: String,
    /// Estado de ejecucion reportado por Docker.
    pub status: String,
    /// Estado de healthcheck del contenedor.
    pub health: String,
    /// Clase CSS para colorear el estado de healthcheck.
    pub health_class: String,
    /// Nombre DNS util dentro de la red Docker.
    pub dns_name: String,
    /// Puertos expuestos/publicados del contenedor.
    pub ports: String,
    /// Proyecto docker-compose al que pertenece el contenedor, si existe.
    pub compose_project: Option<String>,
    /// Indica si el contenedor define un healthcheck.
    pub has_healthcheck: bool,
}

impl Default for Row {
    fn default() -> Self {
        Self {
            name: String::new(),
            full_id: String::new(),
            id: String::new(),
            image: String::new(),
            status: String::new(),
            health: String::new(),
            health_class: "na".to_string(),
            dns_name: String::new(),
            ports: "N/A".to_string(),
            compose_project: None,
            has_healthcheck: false,
        }
    }
}

/// Crea una conexion al daemon Docker usando configuracion local por defecto.
pub fn connect() -> Result<Docker> {
    Ok(Docker::connect_with_local_defaults()?)
}

/// Recupera los contenedores en ejecucion y los transforma en filas para la vista.
pub async fn fetch_rows(docker: &Docker) -> Result<Vec<Row>> {
    let options = ListContainersOptions::<String> {
        all: false,
        ..Default::default()
    };

    let containers = docker.list_containers(Some(options)).await?;
    let mut rows = Vec::with_capacity(containers.len());

    for container in containers {
        rows.push(build_row(docker, container).await);
    }

    rows.sort_by(|a, b| compare_names(&a.name, &b.name));
    Ok(rows)
}

/// Obtiene el hostname del host Docker (no el del contenedor de docker-care).
pub async fn host_name(docker: &Docker) -> String {
    if let Ok(info) = docker.info().await {
        if let Some(name) = info.name.filter(|n| !n.trim().is_empty()) {
            return name;
        }
    }

    std::fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "localhost".to_string())
}

/// Revisa la salud de contenedores en ejecucion y reinicia los que esten `unhealthy`.
pub async fn check_and_restart_unhealthy(docker: &Docker) -> Result<()> {
    let options = ListContainersOptions::<String> {
        all: false,
        ..Default::default()
    };

    let containers = docker.list_containers(Some(options)).await?;

    for container in containers {
        let full_id = match container.id {
            Some(id) => id,
            None => continue,
        };

        let name = container
            .names
            .and_then(|mut names| names.pop())
            .unwrap_or_else(|| full_id.chars().take(12).collect::<String>())
            .trim_start_matches('/')
            .to_string();

        if let Some(health) = get_health_status(docker, &full_id).await {
            if health.eq_ignore_ascii_case("unhealthy") {
                eprintln!("container unhealthy detected, restarting: {name}");
                if let Err(err) = docker
                    .restart_container(&full_id, None::<RestartContainerOptions>)
                    .await
                {
                    eprintln!("failed to restart {name}: {err}");
                }
            }
        }
    }

    Ok(())
}

/// Reinicia un contenedor por identificador o nombre.
pub async fn restart_container(docker: &Docker, container_id_or_name: &str) -> Result<()> {
    docker
        .restart_container(container_id_or_name, None::<RestartContainerOptions>)
        .await?;
    Ok(())
}

/// Lee las ultimas `tail` lineas de stdout/stderr de un contenedor.
pub async fn container_logs(docker: &Docker, container_id: &str, tail: u32) -> Result<ContainerLogs> {
    let details = docker
        .inspect_container(container_id, None::<InspectContainerOptions>)
        .await?;
    let name = details
        .name
        .unwrap_or_else(|| container_id.to_string())
        .trim_start_matches('/')
        .to_string();

    let options = LogsOptions::<String> {
        stdout: true,
        stderr: true,
        timestamps: true,
        tail: tail.to_string(),
        ..Default::default()
    };

    let mut stream = docker.logs(container_id, Some(options));
    let mut text = String::new();
    let mut truncated = false;
    while let Some(chunk) = stream.next().await {
        text.push_str(&String::from_utf8_lossy(&chunk?.into_bytes()));
        // Se recorta con holgura para no mover el buffer en cada fragmento.
        if text.len() > MAX_LOG_BYTES * 2 {
            truncated |= keep_tail(&mut text, MAX_LOG_BYTES);
        }
    }
    truncated |= keep_tail(&mut text, MAX_LOG_BYTES);

    Ok(ContainerLogs { name, text: strip_ansi(&text), truncated })
}

/// Conserva como maximo los ultimos `max` bytes. Devuelve `true` si recorto.
fn keep_tail(text: &mut String, max: usize) -> bool {
    if text.len() <= max {
        return false;
    }
    let mut start = text.len() - max;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    text.drain(..start);
    true
}

/// Quita las secuencias de escape ANSI (colores) que ensucian la vista HTML.
fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            out.push(c);
        } else if chars.next_if_eq(&'[').is_some() {
            // Secuencia CSI: termina en el primer byte entre '@' y '~'.
            for n in chars.by_ref() {
                if ('@'..='~').contains(&n) {
                    break;
                }
            }
        }
    }
    out
}

async fn build_row(docker: &Docker, container: ContainerSummary) -> Row {
    let name = container
        .names
        .and_then(|mut names| names.pop())
        .unwrap_or_else(|| "(sin nombre)".to_string())
        .trim_start_matches('/')
        .to_string();

    let full_id = container.id.unwrap_or_else(|| "desconocido".to_string());
    let id = full_id.chars().take(12).collect::<String>();
    let image = container.image.unwrap_or_else(|| "desconocida".to_string());
    let status = container.status.unwrap_or_else(|| "sin estado".to_string());
    let ports = format_ports(container.ports);

    let compose_project = container
        .labels
        .as_ref()
        .and_then(|labels| labels.get("com.docker.compose.project"))
        .map(|s| s.clone());

    let inspect = inspect_container(docker, &full_id).await;

    let health = health_from_inspect(&inspect).unwrap_or_else(|| "No disponible".to_string());
    let dns_name = dns_name_from_inspect(&inspect, &name);

    let health_class = health_to_css_class(&health).to_string();
    let has_healthcheck = health_class != "na";

    Row {
        name,
        full_id,
        id,
        image,
        status,
        health,
        health_class,
        dns_name,
        ports,
        compose_project,
        has_healthcheck,
    }
}

async fn get_health_status(docker: &Docker, container_id: &str) -> Option<String> {
    let details = inspect_container(docker, container_id).await;
    health_from_inspect(&details)
}

async fn inspect_container(docker: &Docker, container_id: &str) -> Option<ContainerInspectResponse> {
    docker
        .inspect_container(container_id, None::<InspectContainerOptions>)
        .await
        .ok()
}

fn health_from_inspect(details: &Option<ContainerInspectResponse>) -> Option<String> {
    details
        .as_ref()?
        .state
        .as_ref()?
        .health
        .as_ref()?
        .status
        .as_ref()
        .map(|status| format!("{status:?}"))
}

fn dns_name_from_inspect(details: &Option<ContainerInspectResponse>, fallback_name: &str) -> String {
    details
        .as_ref()
        .and_then(|inspect| inspect.config.as_ref())
        .and_then(|config| config.hostname.clone())
        .filter(|hostname| !hostname.trim().is_empty())
        .unwrap_or_else(|| fallback_name.to_string())
}

fn format_ports(ports: Option<Vec<Port>>) -> String {
    let Some(ports) = ports else {
        return "N/A".to_string();
    };

    if ports.is_empty() {
        return "N/A".to_string();
    }

    let mut rendered = Vec::with_capacity(ports.len());

    for port in ports {
        let private_port = port.private_port.to_string();
        let protocol = port
            .typ
            .map(|value| format!("{value:?}").to_lowercase())
            .unwrap_or_else(|| "tcp".to_string());

        let value = match (port.ip, port.public_port) {
            (Some(ip), Some(public_port)) => {
                format!("{ip}:{public_port}->{private_port}/{protocol}")
            }
            (None, Some(public_port)) => format!("{public_port}->{private_port}/{protocol}"),
            (_, None) => format!("{private_port}/{protocol}"),
        };

        rendered.push(value);
    }

    rendered.sort();
    rendered.join(", ")
}

fn health_to_css_class(health: &str) -> &'static str {
    match health.to_lowercase().as_str() {
        "healthy" => "ok",
        "unhealthy" => "bad",
        "starting" => "warn",
        _ => "na",
    }
}

fn compare_names(a: &str, b: &str) -> Ordering {
    a.to_lowercase().cmp(&b.to_lowercase())
}
