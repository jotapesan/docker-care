//! Punto de entrada de la aplicacion.
//!
//! Orquesta la conexion con Docker, el worker de salud y el servidor web.

use anyhow::Result;

mod auth;
mod config;
mod docker_client;
mod web;
mod worker;

#[tokio::main]
/// Inicia todos los componentes principales de la aplicacion.
async fn main() -> Result<()> {
    std::fs::create_dir_all("data")?;

    let docker = docker_client::connect()?;
    let auth = auth::AuthStore::new("data/docker-care.db")?;
    
    // Inicializa la configuracion si no existe (modo coordinador por defecto)
    let cfg = auth.get_or_create_config()?;
    println!("Docker Care mode: {}", cfg.mode);

    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .user_agent(concat!("docker-care/", env!("CARGO_PKG_VERSION")))
        .build()?;

    worker::start_health_worker(docker.clone());
    worker::start_report_worker(docker.clone(), auth.clone(), http.clone());

    web::run_server(web::AppState { docker, auth, http }).await
}
