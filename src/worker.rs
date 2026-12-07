//! Trabajos periodicos en segundo plano.
//!
//! - Remediacion automatica de salud: reinicia contenedores `unhealthy`.
//! - Reporte al coordinador: en modo nodo, envia el estado de los contenedores cada minuto.

use anyhow::{anyhow, Result};
use bollard::Docker;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::time::{sleep, Duration};

use crate::auth::AuthStore;
use crate::config::OperationMode;
use crate::docker_client::{check_and_restart_unhealthy, fetch_rows, host_name, Row};

/// Intervalo entre reportes de un nodo al coordinador.
pub const REPORT_INTERVAL_SECS: u64 = 60;

/// Version de docker-care incluida en los reportes.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Reporte enviado por un nodo al coordinador.
#[derive(Debug, Serialize, Deserialize)]
pub struct NodeReport {
    /// Identificador unico y estable del nodo.
    pub node_uid: String,
    /// Hostname del host Docker del nodo.
    pub hostname: String,
    /// Version de docker-care del nodo.
    #[serde(default)]
    pub version: String,
    /// Contenedores en ejecucion y su estado.
    pub containers: Vec<Row>,
}

/// Inicia un worker asincrono que revisa salud de contenedores cada 60 segundos.
///
/// Si encuentra un contenedor `unhealthy`, intenta reiniciarlo.
pub fn start_health_worker(docker: Docker) {
    tokio::spawn(async move {
        loop {
            if let Err(err) = check_and_restart_unhealthy(&docker).await {
                eprintln!("health-check worker error: {err}");
            }
            sleep(Duration::from_secs(60)).await;
        }
    });
}

/// Inicia el worker que, en modo nodo, reporta el estado al coordinador cada minuto.
///
/// El modo y el coordinador se leen en cada iteracion, por lo que los cambios
/// hechos desde la pagina de configuracion se aplican sin reiniciar.
pub fn start_report_worker(docker: Docker, auth: AuthStore, http: reqwest::Client) {
    tokio::spawn(async move {
        loop {
            match auth.get_or_create_config() {
                Ok(config)
                    if OperationMode::from_str(&config.mode) == Some(OperationMode::Node)
                        && config.has_coordinator() =>
                {
                    let url = config.coordinator_url.clone().unwrap_or_default();
                    let key = config.coordinator_api_key.clone().unwrap_or_default();
                    if let Err(err) = report_and_record(&docker, &auth, &http, &config.node_uid, &url, &key).await {
                        eprintln!("report to coordinator failed: {err}");
                    }
                }
                Ok(_) => {}
                Err(err) => eprintln!("report worker config error: {err}"),
            }
            sleep(Duration::from_secs(REPORT_INTERVAL_SECS)).await;
        }
    });
}

/// Envia un reporte al coordinador y guarda el resultado (exito o error) en la configuracion.
pub async fn report_and_record(
    docker: &Docker,
    auth: &AuthStore,
    http: &reqwest::Client,
    node_uid: &str,
    coordinator_url: &str,
    coordinator_api_key: &str,
) -> Result<()> {
    let result = send_report(docker, http, node_uid, coordinator_url, coordinator_api_key).await;
    let now = Utc::now().to_rfc3339();
    let error = result.as_ref().err().map(|e| e.to_string());
    auth.record_report_result(&now, error.as_deref())?;
    result
}

async fn send_report(
    docker: &Docker,
    http: &reqwest::Client,
    node_uid: &str,
    coordinator_url: &str,
    coordinator_api_key: &str,
) -> Result<()> {
    let report = NodeReport {
        node_uid: node_uid.to_string(),
        hostname: host_name(docker).await,
        version: VERSION.to_string(),
        containers: fetch_rows(docker).await?,
    };

    let endpoint = format!("{}/api/v1/report", coordinator_url.trim_end_matches('/'));
    let response = http
        .post(&endpoint)
        .bearer_auth(coordinator_api_key)
        .json(&report)
        .send()
        .await
        .map_err(|err| anyhow!("no se pudo conectar con {endpoint}: {err}"))?;

    let status = response.status();
    if status.is_success() {
        return Ok(());
    }

    let body = response.text().await.unwrap_or_default();
    let body = body.trim();
    Err(match status.as_u16() {
        401 => anyhow!("HTTP 401: clave API rechazada por el coordinador"),
        403 => anyhow!("HTTP 403: la instancia destino no esta en modo coordinador"),
        404 => anyhow!("HTTP 404: la URL no corresponde a un coordinador docker-care"),
        _ if body.is_empty() => anyhow!("HTTP {status}"),
        _ => anyhow!("HTTP {status}: {}", body.chars().take(200).collect::<String>()),
    })
}
