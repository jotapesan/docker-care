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
    
    // Inicializa la configuracion si no existe
    let _ = auth.get_or_create_config()?;
    let mode = config::get_mode(&auth)?;
    let api_key = config::get_api_key(&auth)?;
    println!("Docker Care mode: {} | API Key: {}", mode.as_str(), api_key);

    worker::start_health_worker(docker.clone());

    web::run_server(web::AppState { docker, auth }).await
}
