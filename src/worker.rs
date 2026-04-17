//! Trabajo periodico para remediacion automatica de salud en contenedores.

use bollard::Docker;
use tokio::time::{sleep, Duration};

use crate::docker_client::check_and_restart_unhealthy;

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
