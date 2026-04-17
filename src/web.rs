//! Capa web HTTP para exponer el endpoint de estado y autenticacion.

use anyhow::Result;
use askama::Template;
use axum::extract::{Form, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::Router;
use axum_extra::extract::cookie::{Cookie, SameSite};
use axum_extra::extract::CookieJar;
use bollard::Docker;
use chrono::Utc;
use html_escape::encode_text;
use serde::Deserialize;

use crate::auth::{AuthenticatedUser, AuthStore, NodeInfo};
use crate::config::OperationMode;
use crate::docker_client::{fetch_rows, restart_container, Row};

const SESSION_COOKIE: &str = "simple_docker_check_session";
const LANG_COOKIE: &str = "docker_care_lang";

/// Estado compartido de la aplicacion web.
#[derive(Clone)]
pub struct AppState {
    /// Cliente Docker reutilizado por los handlers.
    pub docker: Docker,
    /// Persistencia local para usuarios y sesiones.
    pub auth: AuthStore,
}

#[derive(Clone, Copy)]
enum Lang {
    Es,
    En,
}

impl Lang {
    fn code(self) -> &'static str {
        match self {
            Self::Es => "es",
            Self::En => "en",
        }
    }

    fn is_en(self) -> bool {
        matches!(self, Self::En)
    }

    fn from_code(value: &str) -> Option<Self> {
        match value.trim().to_lowercase().as_str() {
            "es" => Some(Self::Es),
            "en" => Some(Self::En),
            _ => None,
        }
    }
}

#[derive(Deserialize, Default)]
struct LangQuery {
    lang: Option<String>,
}

/// Grupo de contenedores manejados por docker-compose en un host.
struct HostGroup {
    /// Hostname del servidor Docker.
    hostname: String,
    /// Filas de contenedores en este grupo.
    rows: Vec<Row>,
}

/// Plantilla Askama para renderizar la vista de `/status`.
#[derive(Template)]
#[template(path = "status.html")]
struct StatusPageTemplate<'a> {
    /// Timestamp de generacion en formato RFC3339.
    generated_at: &'a str,
    /// Grupos de contenedores manejados por compose, agrupados por host.
    host_groups: &'a [HostGroup],
    /// Contenedores sin proyecto docker-compose asociado.
    unmanaged: &'a [Row],
    /// Usuario actualmente autenticado.
    current_username: &'a str,
    /// Idioma actual para la vista.
    lang_code: &'a str,
    /// Ayudante para condicionales de i18n.
    is_en: bool,
}

/// Plantilla de login.
#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate<'a> {
    error: Option<&'a str>,
    lang_code: &'a str,
    is_en: bool,
}

/// Plantilla de setup inicial.
#[derive(Template)]
#[template(path = "setup.html")]
struct SetupTemplate<'a> {
    error: Option<&'a str>,
    lang_code: &'a str,
    is_en: bool,
}

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
}

#[derive(Deserialize)]
struct SetupForm {
    username: String,
    password: String,
    confirm_password: String,
}

/// Plantilla de configuracion.
#[derive(Template)]
#[template(path = "config.html")]
struct ConfigTemplate<'a> {
    error: Option<&'a str>,
    mode: &'a str,
    api_key: &'a str,
    lang_code: &'a str,
    is_en: bool,
}

/// Plantilla de coordinador - vista de nodos.
#[derive(Template)]
#[template(path = "coordinator.html")]
struct CoordinatorTemplate<'a> {
    nodes: &'a [NodeInfo],
    lang_code: &'a str,
    is_en: bool,
}

#[derive(Deserialize)]
struct ConfigForm {
    mode: String,
    new_api_key: Option<String>,
}

#[derive(Deserialize)]
struct AddNodeForm {
    ip: String,
    api_key: String,
}

#[derive(Deserialize)]
struct ApiRegisterForm {
    ip: String,
    api_key: String,
}

/// Construye el router HTTP principal.
pub fn app(state: AppState) -> Router {
    Router::new()
        .route("/", get(root_handler))
        .route("/status", get(status_handler))
        .route("/config", get(config_get_handler).post(config_post_handler))
        .route("/nodes", get(nodes_handler))
        .route("/containers/:container_id/restart", post(restart_handler))
        .route("/login", get(login_get_handler).post(login_post_handler))
        .route("/setup", get(setup_get_handler).post(setup_post_handler))
        .route("/logout", post(logout_post_handler))
        .route("/api/register-node", post(api_register_node_handler))
        .route("/api/nodes", get(api_nodes_handler))
        .route("/api/nodes/:node_id/remove", post(api_remove_node_handler))
        .with_state(state)
}

/// Levanta el servidor web en el puerto configurado por `PORT` o `9482` por defecto.
pub async fn run_server(state: AppState) -> Result<()> {
    let port = std::env::var("PORT")
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(9482);
    let bind_addr = format!("0.0.0.0:{port}");

    println!("Docker Care web listening on http://localhost:{port}");

    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    axum::serve(listener, app(state)).await?;

    Ok(())
}

async fn root_handler(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<LangQuery>,
) -> Response {
    let (jar, lang) = resolve_language(jar, &query);

    let response = match state.auth.has_users() {
        Ok(false) => Redirect::to("/setup").into_response(),
        Ok(true) => match get_authenticated_user(&state, &jar) {
            Ok(Some(_)) => Redirect::to("/status").into_response(),
            Ok(None) => Redirect::to("/login").into_response(),
            Err(err) => internal_error_response(lang, tr(lang, "Error al validar sesion", "Session validation error"), &err.to_string()),
        },
        Err(err) => internal_error_response(lang, tr(lang, "Error al consultar usuarios", "Error checking users"), &err.to_string()),
    };

    (jar, response).into_response()
}

async fn login_get_handler(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<LangQuery>,
) -> Response {
    let (jar, lang) = resolve_language(jar, &query);

    let response = match state.auth.has_users() {
        Ok(false) => Redirect::to("/setup").into_response(),
        Ok(true) => match get_authenticated_user(&state, &jar) {
            Ok(Some(_)) => Redirect::to("/status").into_response(),
            Ok(None) => render_login(lang, None),
            Err(err) => internal_error_response(lang, tr(lang, "Error al validar sesion", "Session validation error"), &err.to_string()),
        },
        Err(err) => internal_error_response(lang, tr(lang, "Error al consultar usuarios", "Error checking users"), &err.to_string()),
    };

    (jar, response).into_response()
}

async fn login_post_handler(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<LangQuery>,
    Form(form): Form<LoginForm>,
) -> Response {
    let (jar, lang) = resolve_language(jar, &query);

    let response = match state.auth.has_users() {
        Ok(false) => Redirect::to("/setup").into_response(),
        Ok(true) => {
            let username = form.username.trim();
            if username.is_empty() || form.password.is_empty() {
                return (jar, render_login(lang, Some(tr(lang, "Usuario y contrasena son obligatorios.", "Username and password are required.")))).into_response();
            }

            let user = match state.auth.authenticate(username, &form.password) {
                Ok(user) => user,
                Err(err) => {
                    return (jar, internal_error_response(lang, tr(lang, "Error de autenticacion", "Authentication error"), &err.to_string())).into_response();
                }
            };

            let Some(user) = user else {
                return (jar, render_login(lang, Some(tr(lang, "Credenciales invalidas.", "Invalid credentials.")))).into_response();
            };

            let token = match state.auth.create_session(user.id) {
                Ok(token) => token,
                Err(err) => {
                    return (jar, internal_error_response(lang, tr(lang, "Error al crear sesion", "Error creating session"), &err.to_string())).into_response();
                }
            };

            let jar = jar.add(build_session_cookie(token));
            return (jar, Redirect::to("/status")).into_response();
        }
        Err(err) => internal_error_response(lang, tr(lang, "Error al consultar usuarios", "Error checking users"), &err.to_string()),
    };

    (jar, response).into_response()
}

async fn setup_get_handler(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<LangQuery>,
) -> Response {
    let (jar, lang) = resolve_language(jar, &query);

    let response = match state.auth.has_users() {
        Ok(true) => match get_authenticated_user(&state, &jar) {
            Ok(Some(_)) => Redirect::to("/status").into_response(),
            Ok(None) => Redirect::to("/login").into_response(),
            Err(err) => internal_error_response(lang, tr(lang, "Error al validar sesion", "Session validation error"), &err.to_string()),
        },
        Ok(false) => render_setup(lang, None),
        Err(err) => internal_error_response(lang, tr(lang, "Error al consultar usuarios", "Error checking users"), &err.to_string()),
    };

    (jar, response).into_response()
}

async fn setup_post_handler(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<LangQuery>,
    Form(form): Form<SetupForm>,
) -> Response {
    let (jar, lang) = resolve_language(jar, &query);

    match state.auth.has_users() {
        Ok(true) => return (jar, Redirect::to("/login")).into_response(),
        Ok(false) => {}
        Err(err) => {
            return (jar, internal_error_response(lang, tr(lang, "Error al consultar usuarios", "Error checking users"), &err.to_string())).into_response();
        }
    }

    let username = form.username.trim();
    if username.is_empty() {
        return (jar, render_setup(lang, Some(tr(lang, "El usuario no puede estar vacio.", "Username cannot be empty.")))).into_response();
    }

    if form.password.len() < 8 {
        return (jar, render_setup(lang, Some(tr(lang, "La contrasena debe tener al menos 8 caracteres.", "Password must be at least 8 characters.")))).into_response();
    }

    if form.password != form.confirm_password {
        return (jar, render_setup(lang, Some(tr(lang, "Las contrasenas no coinciden.", "Passwords do not match.")))).into_response();
    }

    let user_id = match state.auth.create_first_user(username, &form.password) {
        Ok(user_id) => user_id,
        Err(err) => {
            if err.to_string().contains("already initialized") {
                return (jar, Redirect::to("/login")).into_response();
            }
            return (jar, internal_error_response(lang, tr(lang, "Error al crear usuario inicial", "Error creating initial user"), &err.to_string())).into_response();
        }
    };

    let token = match state.auth.create_session(user_id) {
        Ok(token) => token,
        Err(err) => {
            return (jar, internal_error_response(lang, tr(lang, "Error al crear sesion", "Error creating session"), &err.to_string())).into_response();
        }
    };

    let jar = jar.add(build_session_cookie(token));
    (jar, Redirect::to("/status")).into_response()
}

async fn logout_post_handler(State(state): State<AppState>, jar: CookieJar) -> Response {
    if let Some(token) = jar.get(SESSION_COOKIE).map(|cookie| cookie.value().to_string()) {
        let _ = state.auth.delete_session(&token);
    }

    let mut removal = Cookie::new(SESSION_COOKIE, "");
    removal.set_path("/");
    removal.make_removal();

    let jar = jar.remove(removal);
    (jar, Redirect::to("/login")).into_response()
}

async fn status_handler(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<LangQuery>,
) -> Response {
    let (jar, lang) = resolve_language(jar, &query);

    let response = match ensure_authenticated(&state, &jar, lang) {
        Ok(user) => match fetch_rows(&state.docker).await {
            Ok(rows) => {
                let generated_at = Utc::now().to_rfc3339();

                // Separar contenedores en manejados por compose y no manejados
                let mut managed: Vec<Row> = Vec::new();
                let mut unmanaged: Vec<Row> = Vec::new();

                for row in rows {
                    if row.compose_project.is_some() {
                        managed.push(row);
                    } else {
                        unmanaged.push(row);
                    }
                }

                // Ordenar managed: primero los con healthcheck, luego los sin
                managed.sort_by(|a, b| {
                    let a_has_health = a.health != "No disponible";
                    let b_has_health = b.health != "No disponible";
                    if a_has_health != b_has_health {
                        // Los con health primero
                        b_has_health.cmp(&a_has_health)
                    } else {
                        // Dentro del mismo grupo, ordenar alfabéticamente
                        a.name.to_lowercase().cmp(&b.name.to_lowercase())
                    }
                });

                let hostname = std::fs::read_to_string("/etc/hostname")
                    .map(|s| s.trim().to_string())
                    .unwrap_or_else(|_| std::env::var("HOSTNAME").unwrap_or_else(|_| "localhost".to_string()));

                let host_groups: Vec<HostGroup> = if managed.is_empty() {
                    vec![]
                } else {
                    vec![HostGroup { hostname, rows: managed }]
                };

                // Ordenar unmanaged: primero los con healthcheck, luego los sin
                unmanaged.sort_by(|a, b| {
                    let a_has_health = a.health != "No disponible";
                    let b_has_health = b.health != "No disponible";
                    if a_has_health != b_has_health {
                        // Los con health primero
                        b_has_health.cmp(&a_has_health)
                    } else {
                        // Dentro del mismo grupo, ordenar alfabéticamente
                        a.name.to_lowercase().cmp(&b.name.to_lowercase())
                    }
                });

                let template = StatusPageTemplate {
                    generated_at: &generated_at,
                    host_groups: &host_groups,
                    unmanaged: &unmanaged,
                    current_username: &user.username,
                    lang_code: lang.code(),
                    is_en: lang.is_en(),
                };

                match template.render() {
                    Ok(html) => (StatusCode::OK, Html(html)).into_response(),
                    Err(err) => internal_error_response(lang, tr(lang, "Error al renderizar plantilla", "Template rendering error"), &err.to_string()),
                }
            }
            Err(err) => internal_error_response(lang, tr(lang, "Error al consultar Docker", "Error querying Docker"), &err.to_string()),
        },
        Err(response) => response,
    };

    (jar, response).into_response()
}

async fn restart_handler(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(container_id): Path<String>,
) -> Response {
    let lang = current_lang(&jar, &LangQuery::default());

    if ensure_authenticated(&state, &jar, lang).is_err() {
        return Redirect::to("/login").into_response();
    }

    match restart_container(&state.docker, &container_id).await {
        Ok(_) => Redirect::to("/status").into_response(),
        Err(err) => internal_error_response(lang, tr(lang, "Error al reiniciar contenedor", "Error restarting container"), &err.to_string()),
    }
}

async fn config_get_handler(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<LangQuery>,
) -> Response {
    let (jar, lang) = resolve_language(jar, &query);

    let response = match ensure_authenticated(&state, &jar, lang) {
        Ok(_) => {
            let config = match state.auth.get_or_create_config() {
                Ok(cfg) => cfg,
                Err(err) => {
                    return (jar, internal_error_response(lang, tr(lang, "Error al obtener configuracion", "Error getting configuration"), &err.to_string())).into_response();
                }
            };

            let template = ConfigTemplate {
                error: None,
                mode: &config.mode,
                api_key: &config.api_key,
                lang_code: lang.code(),
                is_en: lang.is_en(),
            };

            match template.render() {
                Ok(html) => (StatusCode::OK, Html(html)).into_response(),
                Err(err) => internal_error_response(lang, tr(lang, "Error al renderizar plantilla", "Template rendering error"), &err.to_string()),
            }
        }
        Err(response) => response,
    };

    (jar, response).into_response()
}

async fn config_post_handler(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<LangQuery>,
    Form(form): Form<ConfigForm>,
) -> Response {
    let (jar, lang) = resolve_language(jar, &query);

    if ensure_authenticated(&state, &jar, lang).is_err() {
        return (jar, Redirect::to("/login").into_response()).into_response();
    }

    // Validar modo
    if OperationMode::from_str(&form.mode).is_none() {
        let config = match state.auth.get_or_create_config() {
            Ok(cfg) => cfg,
            Err(_) => {
                return (jar, internal_error_response(lang, tr(lang, "Error de configuracion", "Configuration error"), tr(lang, "No valido", "Invalid"))).into_response();
            }
        };

        let template = ConfigTemplate {
            error: Some(tr(lang, "Modo invalido. Use 'coordinator' o 'node'.", "Invalid mode. Use 'coordinator' or 'node'.")),
            mode: &config.mode,
            api_key: &config.api_key,
            lang_code: lang.code(),
            is_en: lang.is_en(),
        };

        return (jar, match template.render() {
            Ok(html) => (StatusCode::OK, Html(html)).into_response(),
            Err(err) => internal_error_response(lang, tr(lang, "Error al renderizar", "Rendering error"), &err.to_string()),
        }).into_response();
    }

    // Obtener configuracion actual
    let config = match state.auth.get_or_create_config() {
        Ok(cfg) => cfg,
        Err(err) => {
            return (jar, internal_error_response(lang, tr(lang, "Error al obtener configuracion", "Error getting configuration"), &err.to_string())).into_response();
        }
    };

    // Determinar nueva clave API
    let api_key = if let Some(ref new_key) = form.new_api_key {
        if !new_key.trim().is_empty() {
            new_key.trim().to_string()
        } else {
            config.api_key.clone()
        }
    } else {
        config.api_key.clone()
    };

    // Actualizar configuracion
    if let Err(err) = state.auth.set_config(&form.mode, &api_key) {
        let template = ConfigTemplate {
            error: Some(err.to_string().leak()),
            mode: &form.mode,
            api_key: &api_key,
            lang_code: lang.code(),
            is_en: lang.is_en(),
        };

        return (jar, match template.render() {
            Ok(html) => (StatusCode::OK, Html(html)).into_response(),
            Err(err) => internal_error_response(lang, tr(lang, "Error al renderizar", "Rendering error"), &err.to_string()),
        }).into_response();
    }

    (jar, Redirect::to("/config").into_response()).into_response()
}

async fn nodes_handler(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<LangQuery>,
) -> Response {
    let (jar, lang) = resolve_language(jar, &query);

    let response = match ensure_authenticated(&state, &jar, lang) {
        Ok(_) => {
            let nodes = match state.auth.get_nodes() {
                Ok(n) => n,
                Err(err) => {
                    return (jar, internal_error_response(lang, tr(lang, "Error al obtener nodos", "Error getting nodes"), &err.to_string())).into_response();
                }
            };

            let template = CoordinatorTemplate {
                nodes: &nodes,
                lang_code: lang.code(),
                is_en: lang.is_en(),
            };

            match template.render() {
                Ok(html) => (StatusCode::OK, Html(html)).into_response(),
                Err(err) => internal_error_response(lang, tr(lang, "Error al renderizar plantilla", "Template rendering error"), &err.to_string()),
            }
        }
        Err(response) => response,
    };

    (jar, response).into_response()
}

async fn api_register_node_handler(
    State(state): State<AppState>,
    Form(form): Form<ApiRegisterForm>,
) -> Response {
    let ip = form.ip.trim();
    let api_key = form.api_key.trim();

    if ip.is_empty() || api_key.is_empty() {
        return (StatusCode::BAD_REQUEST, "IP and API key are required").into_response();
    }

    // Verificar que el modo es coordinador
    let config = match state.auth.get_or_create_config() {
        Ok(cfg) => cfg,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "Configuration error").into_response(),
    };

    if config.mode != "coordinator" {
        return (StatusCode::FORBIDDEN, "This instance is not a coordinator").into_response();
    }

    match state.auth.add_node(ip, api_key) {
        Ok(_) => (StatusCode::CREATED, "Node registered successfully").into_response(),
        Err(err) => {
            let detail = format!("Error registering node: {}", err);
            (StatusCode::INTERNAL_SERVER_ERROR, detail).into_response()
        }
    }
}

async fn api_nodes_handler(
    State(state): State<AppState>,
) -> (StatusCode, axum::response::Json<Vec<NodeInfo>>) {
    let nodes = match state.auth.get_nodes() {
        Ok(n) => n,
        Err(_) => Vec::new(),
    };

    (StatusCode::OK, axum::response::Json(nodes))
}

async fn api_remove_node_handler(
    State(state): State<AppState>,
    Path(node_id): Path<i64>,
) -> Response {
    // Verificar autenticacion
    let config = match state.auth.get_or_create_config() {
        Ok(cfg) => cfg,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "Configuration error").into_response(),
    };

    if config.mode != "coordinator" {
        return (StatusCode::FORBIDDEN, "This instance is not a coordinator").into_response();
    }

    match state.auth.remove_node(node_id) {
        Ok(_) => (StatusCode::OK, "Node removed").into_response(),
        Err(err) => {
            let detail = format!("Error removing node: {}", err);
            (StatusCode::INTERNAL_SERVER_ERROR, detail).into_response()
        }
    }
}

fn ensure_authenticated(
    state: &AppState,
    jar: &CookieJar,
    lang: Lang,
) -> std::result::Result<AuthenticatedUser, Response> {
    match state.auth.has_users() {
        Ok(false) => return Err(Redirect::to("/setup").into_response()),
        Ok(true) => {}
        Err(err) => {
            return Err(internal_error_response(
                lang,
                tr(lang, "Error al consultar usuarios", "Error checking users"),
                &err.to_string(),
            ));
        }
    }

    match get_authenticated_user(state, jar) {
        Ok(Some(user)) => Ok(user),
        Ok(None) => Err(Redirect::to("/login").into_response()),
        Err(err) => Err(internal_error_response(
            lang,
            tr(lang, "Error al validar sesion", "Session validation error"),
            &err.to_string(),
        )),
    }
}

fn get_authenticated_user(state: &AppState, jar: &CookieJar) -> Result<Option<AuthenticatedUser>> {
    let Some(token) = jar.get(SESSION_COOKIE).map(|cookie| cookie.value().to_string()) else {
        return Ok(None);
    };

    state.auth.user_by_session(&token)
}

fn build_session_cookie(token: String) -> Cookie<'static> {
    let mut cookie = Cookie::new(SESSION_COOKIE, token);
    cookie.set_http_only(true);
    cookie.set_same_site(SameSite::Lax);
    cookie.set_path("/");
    cookie
}

fn build_lang_cookie(lang: Lang) -> Cookie<'static> {
    let mut cookie = Cookie::new(LANG_COOKIE, lang.code().to_string());
    cookie.set_http_only(false);
    cookie.set_same_site(SameSite::Lax);
    cookie.set_path("/");
    cookie
}

fn render_login(lang: Lang, error: Option<&str>) -> Response {
    let template = LoginTemplate {
        error,
        lang_code: lang.code(),
        is_en: lang.is_en(),
    };
    match template.render() {
        Ok(html) => (StatusCode::OK, Html(html)).into_response(),
        Err(err) => internal_error_response(lang, tr(lang, "Error al renderizar login", "Error rendering login"), &err.to_string()),
    }
}

fn render_setup(lang: Lang, error: Option<&str>) -> Response {
    let template = SetupTemplate {
        error,
        lang_code: lang.code(),
        is_en: lang.is_en(),
    };
    match template.render() {
        Ok(html) => (StatusCode::OK, Html(html)).into_response(),
        Err(err) => internal_error_response(lang, tr(lang, "Error al renderizar setup", "Error rendering setup"), &err.to_string()),
    }
}

fn internal_error_response(lang: Lang, title: &str, detail: &str) -> Response {
    let error_html = format!(
        "<!doctype html><html lang=\"{}\"><head><meta charset=\"utf-8\" /><title>{}</title></head><body><h1>{}</h1><p>{}</p></body></html>",
        lang.code(),
        encode_text(tr(lang, "Error", "Error")),
        encode_text(title),
        encode_text(detail)
    );
    (StatusCode::INTERNAL_SERVER_ERROR, Html(error_html)).into_response()
}

fn resolve_language(jar: CookieJar, query: &LangQuery) -> (CookieJar, Lang) {
    let lang = current_lang(&jar, query);

    if query.lang.as_deref().and_then(Lang::from_code).is_some() {
        (jar.add(build_lang_cookie(lang)), lang)
    } else {
        (jar, lang)
    }
}

fn current_lang(jar: &CookieJar, query: &LangQuery) -> Lang {
    if let Some(lang) = query.lang.as_deref().and_then(Lang::from_code) {
        return lang;
    }

    if let Some(lang) = jar
        .get(LANG_COOKIE)
        .and_then(|cookie| Lang::from_code(cookie.value()))
    {
        return lang;
    }

    Lang::Es
}

fn tr<'a>(lang: Lang, es: &'a str, en: &'a str) -> &'a str {
    match lang {
        Lang::Es => es,
        Lang::En => en,
    }
}
