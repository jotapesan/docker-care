//! Punto de entrada de la aplicacion.
//!
//! Orquesta la conexion con Docker, el worker de salud y el servidor web.

use anyhow::Result;

mod auth;
mod docker_client;
mod web;
mod worker;

#[tokio::main]
/// Inicia todos los componentes principales de la aplicacion.
async fn main() -> Result<()> {
    std::fs::create_dir_all("data")?;

    let docker = docker_client::connect()?;
    let auth = auth::AuthStore::new("data/docker-care.db")?;

    worker::start_health_worker(docker.clone());

    web::run_server(web::AppState { docker, auth }).await
}
