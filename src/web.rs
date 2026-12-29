//! Capa web HTTP para exponer el endpoint de estado y autenticacion.

use anyhow::Result;
use askama::Template;
use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Form, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::Router;
use axum_extra::extract::cookie::{Cookie, SameSite};
use axum_extra::extract::CookieJar;
use bollard::Docker;
use chrono::{DateTime, Utc};
use html_escape::encode_text;
use serde::Deserialize;

use crate::auth::{AuthenticatedUser, AuthStore, ChildNode, Config, Profile, UserAccount};
use crate::config::OperationMode;
use crate::docker_client::{
    container_logs, fetch_rows, host_name, restart_container, ContainerLogs, Row,
};
use crate::worker::{report_and_record, NodeReport, REPORT_INTERVAL_SECS};

const SESSION_COOKIE: &str = "simple_docker_check_session";
const LANG_COOKIE: &str = "docker_care_lang";

/// Cantidades de lineas ofrecidas en la vista de logs.
const TAIL_OPTIONS: [u32; 4] = [100, 500, 1000, 5000];
const DEFAULT_TAIL: u32 = 500;

/// Estado compartido de la aplicacion web.
#[derive(Clone)]
pub struct AppState {
    /// Cliente Docker reutilizado por los handlers.
    pub docker: Docker,
    /// Persistencia local para usuarios y sesiones.
    pub auth: AuthStore,
    /// Cliente HTTP para reportar al coordinador.
    pub http: reqwest::Client,
}

/// Un nodo se considera fuera de linea si no reporta en este tiempo.
const OFFLINE_AFTER_SECS: i64 = (REPORT_INTERVAL_SECS as i64) * 3;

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

/// Hoja de estilos compartida por todas las vistas.
const APP_CSS: &str = include_str!("../templates/app.css");

/// Script del selector de tema claro/oscuro.
const THEME_JS: &str = include_str!("../templates/theme.js");

/// Grupo de contenedores de un host: con healthcheck o sin healthcheck.
struct ContainerGroup {
    /// `true` para el grupo con healthcheck.
    monitored: bool,
    /// Contenedores del grupo, ya ordenados.
    rows: Vec<Row>,
}

/// Vista de un host (local o nodo hijo) en la pagina de estado.
struct HostView {
    /// Hostname a mostrar.
    name: String,
    /// `true` si es el host donde corre esta instancia (permite reiniciar).
    is_local: bool,
    /// `false` si el nodo no ha reportado recientemente.
    online: bool,
    /// Direccion desde la que reporta (solo nodos hijos).
    address: String,
    /// Antiguedad legible del ultimo reporte (solo nodos hijos).
    last_seen_ago: String,
    /// Grupos de contenedores (con/sin healthcheck).
    groups: Vec<ContainerGroup>,
    /// Totales por estado.
    total: usize,
    healthy: usize,
    unhealthy: usize,
    starting: usize,
    unmonitored: usize,
}

/// Estado del enlace con el coordinador, mostrado en modo nodo.
struct CoordinatorLink {
    url: String,
    last_report_ago: Option<String>,
    last_error: Option<String>,
}

/// Plantilla Askama para renderizar la vista de `/status`.
#[derive(Template)]
#[template(path = "status.html")]
struct StatusPageTemplate<'a> {
    /// Timestamp de generacion en formato legible (UTC).
    generated_at: &'a str,
    /// Hosts a mostrar: el local primero y luego los nodos hijos.
    hosts: &'a [HostView],
    /// Totales agregados de todos los hosts.
    total: usize,
    healthy: usize,
    unhealthy: usize,
    starting: usize,
    unmonitored: usize,
    /// Nodos hijos en linea / registrados (modo coordinador).
    nodes_online: usize,
    nodes_total: usize,
    /// Modo nodo: estado del enlace con el coordinador (None si no esta configurado).
    coordinator: Option<CoordinatorLink>,
    /// Usuario actualmente autenticado.
    current_username: &'a str,
    /// Habilita las acciones de administracion.
    is_admin: bool,
    /// Muestra el enlace a nodos si la instancia es coordinador.
    is_coordinator: bool,
    /// Seccion activa de la navegacion.
    active: &'a str,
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
    notice: Option<&'a str>,
    config: &'a Config,
    /// Hostname del host Docker local.
    hostname: &'a str,
    /// Contenedores en ejecucion en el host local.
    container_count: usize,
    /// Antiguedad legible del ultimo reporte exitoso (modo nodo).
    last_report_ago: Option<String>,
    /// URL sugerida para que los nodos apunten a este coordinador.
    /// URLs por interfaz de red para que los nodos alcancen a este coordinador.
    coordinator_urls: &'a [CoordinatorUrl],
    report_interval: u64,
    current_username: &'a str,
    is_admin: bool,
    is_coordinator: bool,
    active: &'a str,
    lang_code: &'a str,
    is_en: bool,
}

/// Fila de la tabla de nodos hijos.
struct NodeRowView {
    node: ChildNode,
    online: bool,
    last_seen_ago: String,
    unhealthy: usize,
}

/// Plantilla de coordinador - vista de nodos.
#[derive(Template)]
#[template(path = "coordinator.html")]
struct CoordinatorTemplate<'a> {
    nodes: &'a [NodeRowView],
    /// URLs por interfaz de red para que los nodos alcancen a este coordinador.
    coordinator_urls: &'a [CoordinatorUrl],
    current_username: &'a str,
    is_admin: bool,
    is_coordinator: bool,
    active: &'a str,
    lang_code: &'a str,
    is_en: bool,
}

/// Plantilla de logs de un contenedor local.
#[derive(Template)]
#[template(path = "logs.html")]
struct LogsTemplate<'a> {
    logs: &'a ContainerLogs,
    container_id: &'a str,
    tail: u32,
    tail_options: &'a [u32],
    auto_refresh: bool,
    current_username: &'a str,
    is_admin: bool,
    is_coordinator: bool,
    active: &'a str,
    lang_code: &'a str,
    is_en: bool,
}

/// Plantilla de gestion de usuarios.
#[derive(Template)]
#[template(path = "users.html")]
struct UsersTemplate<'a> {
    error: Option<&'a str>,
    users: &'a [UserAccount],
    current_user_id: i64,
    current_username: &'a str,
    is_admin: bool,
    is_coordinator: bool,
    active: &'a str,
    lang_code: &'a str,
    is_en: bool,
}

#[derive(Deserialize)]
struct LogsQuery {
    lang: Option<String>,
    tail: Option<u32>,
    auto: Option<u8>,
}

#[derive(Deserialize)]
struct UserForm {
    username: String,
    password: String,
    profile: String,
}

#[derive(Deserialize)]
struct ProfileForm {
    profile: String,
}

#[derive(Deserialize)]
struct ModeForm {
    mode: String,
}

#[derive(Deserialize)]
struct CoordinatorForm {
    url: String,
    api_key: String,
}

/// Construye el router HTTP principal.
pub fn app(state: AppState) -> Router {
    Router::new()
        .route("/", get(root_handler))
        .route("/assets/app.css", get(css_handler))
        .route("/assets/theme.js", get(theme_js_handler))
        .route("/status", get(status_handler))
        .route("/config", get(config_get_handler))
        .route("/config/mode", post(config_mode_handler))
        .route("/config/api-key/regenerate", post(config_regenerate_key_handler))
        .route("/config/coordinator", post(config_coordinator_handler))
        .route("/config/coordinator/remove", post(config_coordinator_remove_handler))
        .route("/config/coordinator/report", post(config_report_now_handler))
        .route("/nodes", get(nodes_handler))
        .route("/nodes/:node_id/remove", post(node_remove_handler))
        .route("/containers/:container_id/restart", post(restart_handler))
        .route("/containers/:container_id/logs", get(logs_handler))
        .route("/users", get(users_get_handler).post(users_create_handler))
        .route("/users/:user_id/profile", post(user_profile_handler))
        .route("/users/:user_id/remove", post(user_remove_handler))
        .route("/login", get(login_get_handler).post(login_post_handler))
        .route("/setup", get(setup_get_handler).post(setup_post_handler))
        .route("/logout", post(logout_post_handler))
        .route("/api/v1/report", post(api_report_handler))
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
    axum::serve(
        listener,
        app(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;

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

    let user = match ensure_authenticated(&state, &jar, lang) {
        Ok(user) => user,
        Err(response) => return (jar, response).into_response(),
    };

    let config = match state.auth.get_or_create_config() {
        Ok(cfg) => cfg,
        Err(err) => return (jar, internal_error_response(lang, tr(lang, "Error al obtener configuracion", "Error getting configuration"), &err.to_string())).into_response(),
    };
    let coordinator_mode = is_coordinator_mode(&config);

    let rows = match fetch_rows(&state.docker).await {
        Ok(rows) => rows,
        Err(err) => return (jar, internal_error_response(lang, tr(lang, "Error al consultar Docker", "Error querying Docker"), &err.to_string())).into_response(),
    };

    let now = Utc::now();
    let mut hosts = vec![build_host_view(host_name(&state.docker).await, rows, true, true, String::new(), String::new())];

    let mut nodes_online = 0;
    let mut nodes_total = 0;
    let mut coordinator = None;

    if coordinator_mode {
        let children = match state.auth.get_child_nodes() {
            Ok(nodes) => nodes,
            Err(err) => return (jar, internal_error_response(lang, tr(lang, "Error al obtener nodos", "Error getting nodes"), &err.to_string())).into_response(),
        };
        nodes_total = children.len();
        for child in children {
            let online = is_online(&child.last_seen, now);
            if online {
                nodes_online += 1;
            }
            let ago = time_ago(&child.last_seen, now, lang);
            hosts.push(build_host_view(child.hostname, child.containers, false, online, child.address, ago));
        }
    } else if config.has_coordinator() {
        coordinator = Some(CoordinatorLink {
            url: config.coordinator_url.clone().unwrap_or_default(),
            last_report_ago: config.last_report_at.as_deref().map(|t| time_ago(t, now, lang)),
            last_error: config.last_report_error.clone(),
        });
    }

    let sum = |f: fn(&HostView) -> usize| hosts.iter().map(f).sum::<usize>();
    let generated_at = now.format("%Y-%m-%d %H:%M:%S UTC").to_string();

    let template = StatusPageTemplate {
        generated_at: &generated_at,
        hosts: &hosts,
        total: sum(|h| h.total),
        healthy: sum(|h| h.healthy),
        unhealthy: sum(|h| h.unhealthy),
        starting: sum(|h| h.starting),
        unmonitored: sum(|h| h.unmonitored),
        nodes_online,
        nodes_total,
        coordinator,
        current_username: &user.username,
        is_admin: user.is_admin(),
        is_coordinator: coordinator_mode,
        active: "status",
        lang_code: lang.code(),
        is_en: lang.is_en(),
    };

    let response = match template.render() {
        Ok(html) => (StatusCode::OK, Html(html)).into_response(),
        Err(err) => internal_error_response(lang, tr(lang, "Error al renderizar plantilla", "Template rendering error"), &err.to_string()),
    };

    (jar, response).into_response()
}

/// Agrupa los contenedores de un host en "con healthcheck" y "sin healthcheck".
fn build_host_view(
    name: String,
    rows: Vec<Row>,
    is_local: bool,
    online: bool,
    address: String,
    last_seen_ago: String,
) -> HostView {
    let total = rows.len();
    let (mut monitored, mut unmonitored): (Vec<Row>, Vec<Row>) =
        rows.into_iter().partition(|row| row.has_healthcheck);

    // Con healthcheck: primero los problemas (unhealthy, starting), luego por nombre
    monitored.sort_by(|a, b| {
        health_rank(&a.health_class)
            .cmp(&health_rank(&b.health_class))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    unmonitored.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));

    let count = |class: &str| monitored.iter().filter(|r| r.health_class == class).count();
    let healthy = count("ok");
    let unhealthy = count("bad");
    let starting = count("warn");
    let unmonitored_count = unmonitored.len();

    let mut groups = vec![ContainerGroup { monitored: true, rows: monitored }];
    if !unmonitored.is_empty() {
        groups.push(ContainerGroup { monitored: false, rows: unmonitored });
    }

    HostView {
        name,
        is_local,
        online,
        address,
        last_seen_ago,
        groups,
        total,
        healthy,
        unhealthy,
        starting,
        unmonitored: unmonitored_count,
    }
}

async fn restart_handler(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(container_id): Path<String>,
) -> Response {
    let lang = current_lang(&jar, &LangQuery::default());

    if let Err(response) = ensure_admin(&state, &jar, lang) {
        return response;
    }
    if !is_valid_container_ref(&container_id) {
        return StatusCode::BAD_REQUEST.into_response();
    }

    match restart_container(&state.docker, &container_id).await {
        Ok(_) => Redirect::to("/status").into_response(),
        Err(err) => internal_error_response(lang, tr(lang, "Error al reiniciar contenedor", "Error restarting container"), &err.to_string()),
    }
}

async fn logs_handler(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(container_id): Path<String>,
    Query(query): Query<LogsQuery>,
) -> Response {
    let (jar, lang) = resolve_language(jar, &LangQuery { lang: query.lang.clone() });

    let user = match ensure_authenticated(&state, &jar, lang) {
        Ok(user) => user,
        Err(response) => return (jar, response).into_response(),
    };
    if !is_valid_container_ref(&container_id) {
        return (jar, StatusCode::BAD_REQUEST).into_response();
    }

    let config = match state.auth.get_or_create_config() {
        Ok(cfg) => cfg,
        Err(err) => return (jar, internal_error_response(lang, tr(lang, "Error al obtener configuracion", "Error getting configuration"), &err.to_string())).into_response(),
    };

    let tail = query.tail.filter(|t| TAIL_OPTIONS.contains(t)).unwrap_or(DEFAULT_TAIL);
    let logs = match container_logs(&state.docker, &container_id, tail).await {
        Ok(logs) => logs,
        Err(err) => return (jar, internal_error_response(lang, tr(lang, "Error al leer los logs", "Error reading logs"), &err.to_string())).into_response(),
    };

    let template = LogsTemplate {
        logs: &logs,
        container_id: &container_id,
        tail,
        tail_options: &TAIL_OPTIONS,
        auto_refresh: query.auto == Some(1),
        current_username: &user.username,
        is_admin: user.is_admin(),
        is_coordinator: is_coordinator_mode(&config),
        active: "status",
        lang_code: lang.code(),
        is_en: lang.is_en(),
    };

    let response = match template.render() {
        // Los logs pueden contener datos sensibles: no se guardan en cache.
        Ok(html) => ([(axum::http::header::CACHE_CONTROL, "no-store")], Html(html)).into_response(),
        Err(err) => internal_error_response(lang, tr(lang, "Error al renderizar plantilla", "Template rendering error"), &err.to_string()),
    };

    (jar, response).into_response()
}

async fn users_get_handler(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<LangQuery>,
) -> Response {
    let (jar, lang) = resolve_language(jar, &query);
    let response = match ensure_admin(&state, &jar, lang) {
        Ok(user) => render_users(&state, &user, lang, None),
        Err(response) => response,
    };
    (jar, response).into_response()
}

async fn users_create_handler(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(form): Form<UserForm>,
) -> Response {
    let lang = current_lang(&jar, &LangQuery::default());
    let admin = match ensure_admin(&state, &jar, lang) {
        Ok(user) => user,
        Err(response) => return response,
    };
    let fail = |msg: &str| render_users(&state, &admin, lang, Some(msg));

    let username = form.username.trim();
    if username.is_empty() {
        return fail(tr(lang, "El usuario no puede estar vacio.", "Username cannot be empty."));
    }
    if form.password.len() < 8 {
        return fail(tr(lang, "La contrasena debe tener al menos 8 caracteres.", "Password must be at least 8 characters."));
    }
    let Some(profile) = Profile::from_code(&form.profile) else {
        return fail(tr(lang, "Perfil invalido.", "Invalid profile."));
    };
    match state.auth.list_users() {
        Ok(users) if users.iter().any(|u| u.username == username) => {
            return fail(tr(lang, "Ese usuario ya existe.", "That user already exists."));
        }
        Ok(_) => {}
        Err(err) => return fail(&err.to_string()),
    }

    match state.auth.create_user(username, &form.password, profile) {
        Ok(_) => Redirect::to("/users").into_response(),
        Err(err) => fail(&err.to_string()),
    }
}

async fn user_profile_handler(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(user_id): Path<i64>,
    Form(form): Form<ProfileForm>,
) -> Response {
    let lang = current_lang(&jar, &LangQuery::default());
    let admin = match ensure_admin(&state, &jar, lang) {
        Ok(user) => user,
        Err(response) => return response,
    };
    // Impedir cambios sobre si mismo garantiza que siempre quede un administrador.
    if user_id == admin.id {
        return render_users(&state, &admin, lang, Some(tr(lang, "No puedes cambiar tu propio perfil.", "You cannot change your own profile.")));
    }
    let Some(profile) = Profile::from_code(&form.profile) else {
        return render_users(&state, &admin, lang, Some(tr(lang, "Perfil invalido.", "Invalid profile.")));
    };

    match state.auth.set_profile(user_id, profile) {
        Ok(()) => Redirect::to("/users").into_response(),
        Err(err) => render_users(&state, &admin, lang, Some(&err.to_string())),
    }
}

async fn user_remove_handler(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(user_id): Path<i64>,
) -> Response {
    let lang = current_lang(&jar, &LangQuery::default());
    let admin = match ensure_admin(&state, &jar, lang) {
        Ok(user) => user,
        Err(response) => return response,
    };
    if user_id == admin.id {
        return render_users(&state, &admin, lang, Some(tr(lang, "No puedes eliminar tu propio usuario.", "You cannot delete your own user.")));
    }

    match state.auth.delete_user(user_id) {
        Ok(()) => Redirect::to("/users").into_response(),
        Err(err) => render_users(&state, &admin, lang, Some(&err.to_string())),
    }
}

fn render_users(state: &AppState, user: &AuthenticatedUser, lang: Lang, error: Option<&str>) -> Response {
    let config = match state.auth.get_or_create_config() {
        Ok(cfg) => cfg,
        Err(err) => return internal_error_response(lang, tr(lang, "Error al obtener configuracion", "Error getting configuration"), &err.to_string()),
    };
    let users = match state.auth.list_users() {
        Ok(users) => users,
        Err(err) => return internal_error_response(lang, tr(lang, "Error al consultar usuarios", "Error checking users"), &err.to_string()),
    };

    let template = UsersTemplate {
        error,
        users: &users,
        current_user_id: user.id,
        current_username: &user.username,
        is_admin: user.is_admin(),
        is_coordinator: is_coordinator_mode(&config),
        active: "users",
        lang_code: lang.code(),
        is_en: lang.is_en(),
    };

    match template.render() {
        Ok(html) => (StatusCode::OK, Html(html)).into_response(),
        Err(err) => internal_error_response(lang, tr(lang, "Error al renderizar plantilla", "Template rendering error"), &err.to_string()),
    }
}

async fn config_get_handler(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Query(query): Query<LangQuery>,
) -> Response {
    let (jar, lang) = resolve_language(jar, &query);
    let response = match ensure_admin(&state, &jar, lang) {
        Ok(user) => render_config(&state, &user, &headers, lang, None, None).await,
        Err(response) => response,
    };
    (jar, response).into_response()
}

async fn config_mode_handler(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Form(form): Form<ModeForm>,
) -> Response {
    let lang = current_lang(&jar, &LangQuery::default());
    let user = match ensure_admin(&state, &jar, lang) {
        Ok(user) => user,
        Err(response) => return response,
    };

    let Some(mode) = OperationMode::from_str(&form.mode) else {
        return render_config(&state, &user, &headers, lang, Some(tr(lang, "Modo invalido.", "Invalid mode.")), None).await;
    };

    match state.auth.set_mode(mode.as_str()) {
        Ok(()) => Redirect::to("/config").into_response(),
        Err(err) => render_config(&state, &user, &headers, lang, Some(&err.to_string()), None).await,
    }
}

async fn config_regenerate_key_handler(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
) -> Response {
    let lang = current_lang(&jar, &LangQuery::default());
    let user = match ensure_admin(&state, &jar, lang) {
        Ok(user) => user,
        Err(response) => return response,
    };

    match state.auth.regenerate_api_key() {
        Ok(_) => render_config(
            &state, &user, &headers, lang, None,
            Some(tr(lang,
                "Clave API regenerada. Actualiza la clave en todos los nodos registrados.",
                "API key regenerated. Update the key on every registered node.")),
        ).await,
        Err(err) => render_config(&state, &user, &headers, lang, Some(&err.to_string()), None).await,
    }
}

async fn config_coordinator_handler(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Form(form): Form<CoordinatorForm>,
) -> Response {
    let lang = current_lang(&jar, &LangQuery::default());
    let user = match ensure_admin(&state, &jar, lang) {
        Ok(user) => user,
        Err(response) => return response,
    };

    let url = normalize_url(&form.url);
    let api_key = form.api_key.trim();
    if url.is_empty() || api_key.is_empty() {
        return render_config(&state, &user, &headers, lang,
            Some(tr(lang, "La URL y la clave API del coordinador son obligatorias.", "Coordinator URL and API key are required.")), None).await;
    }

    let config = match state.auth.get_or_create_config() {
        Ok(cfg) => cfg,
        Err(err) => return render_config(&state, &user, &headers, lang, Some(&err.to_string()), None).await,
    };

    // Probar el enlace con un reporte real antes de guardar.
    if let Err(err) = report_and_record(&state.docker, &state.auth, &state.http, &config.node_uid, &url, api_key).await {
        let msg = format!("{}: {err}", tr(lang, "No se pudo registrar en el coordinador", "Could not register with the coordinator"));
        return render_config(&state, &user, &headers, lang, Some(&msg), None).await;
    }

    if let Err(err) = state.auth.set_coordinator(&url, api_key) {
        return render_config(&state, &user, &headers, lang, Some(&err.to_string()), None).await;
    }

    render_config(&state, &user, &headers, lang, None,
        Some(tr(lang, "Nodo registrado. El estado se enviará al coordinador cada minuto.", "Node registered. Status will be sent to the coordinator every minute."))).await
}

async fn config_coordinator_remove_handler(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
) -> Response {
    let lang = current_lang(&jar, &LangQuery::default());
    let user = match ensure_admin(&state, &jar, lang) {
        Ok(user) => user,
        Err(response) => return response,
    };

    match state.auth.clear_coordinator() {
        Ok(()) => render_config(&state, &user, &headers, lang, None,
            Some(tr(lang, "Este nodo dejó de reportar al coordinador.", "This node stopped reporting to the coordinator."))).await,
        Err(err) => render_config(&state, &user, &headers, lang, Some(&err.to_string()), None).await,
    }
}

async fn config_report_now_handler(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
) -> Response {
    let lang = current_lang(&jar, &LangQuery::default());
    let user = match ensure_admin(&state, &jar, lang) {
        Ok(user) => user,
        Err(response) => return response,
    };

    let config = match state.auth.get_or_create_config() {
        Ok(cfg) => cfg,
        Err(err) => return render_config(&state, &user, &headers, lang, Some(&err.to_string()), None).await,
    };
    let (Some(url), Some(key)) = (config.coordinator_url.as_deref(), config.coordinator_api_key.as_deref()) else {
        return Redirect::to("/config").into_response();
    };

    match report_and_record(&state.docker, &state.auth, &state.http, &config.node_uid, url, key).await {
        Ok(()) => render_config(&state, &user, &headers, lang, None, Some(tr(lang, "Reporte enviado correctamente.", "Report sent successfully."))).await,
        Err(err) => render_config(&state, &user, &headers, lang, Some(&err.to_string()), None).await,
    }
}

async fn render_config(
    state: &AppState,
    user: &AuthenticatedUser,
    headers: &HeaderMap,
    lang: Lang,
    error: Option<&str>,
    notice: Option<&str>,
) -> Response {
    let config = match state.auth.get_or_create_config() {
        Ok(cfg) => cfg,
        Err(err) => return internal_error_response(lang, tr(lang, "Error al obtener configuracion", "Error getting configuration"), &err.to_string()),
    };

    let hostname = host_name(&state.docker).await;
    let container_count = fetch_rows(&state.docker).await.map(|r| r.len()).unwrap_or(0);
    let last_report_ago = config.last_report_at.as_deref().map(|t| time_ago(t, Utc::now(), lang));
    let coordinator_urls = coordinator_urls(headers);

    let template = ConfigTemplate {
        error,
        notice,
        config: &config,
        hostname: &hostname,
        container_count,
        last_report_ago,
        coordinator_urls: &coordinator_urls,
        report_interval: REPORT_INTERVAL_SECS,
        current_username: &user.username,
        is_admin: user.is_admin(),
        is_coordinator: is_coordinator_mode(&config),
        active: "config",
        lang_code: lang.code(),
        is_en: lang.is_en(),
    };

    match template.render() {
        Ok(html) => (StatusCode::OK, Html(html)).into_response(),
        Err(err) => internal_error_response(lang, tr(lang, "Error al renderizar plantilla", "Template rendering error"), &err.to_string()),
    }
}

async fn nodes_handler(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Query(query): Query<LangQuery>,
) -> Response {
    let (jar, lang) = resolve_language(jar, &query);

    let user = match ensure_admin(&state, &jar, lang) {
        Ok(user) => user,
        Err(response) => return (jar, response).into_response(),
    };

    let config = match state.auth.get_or_create_config() {
        Ok(cfg) => cfg,
        Err(err) => return (jar, internal_error_response(lang, tr(lang, "Error al obtener configuracion", "Error getting configuration"), &err.to_string())).into_response(),
    };
    if !is_coordinator_mode(&config) {
        return (jar, Redirect::to("/config")).into_response();
    }

    let nodes = match state.auth.get_child_nodes() {
        Ok(n) => n,
        Err(err) => return (jar, internal_error_response(lang, tr(lang, "Error al obtener nodos", "Error getting nodes"), &err.to_string())).into_response(),
    };

    let now = Utc::now();
    let nodes: Vec<NodeRowView> = nodes
        .into_iter()
        .map(|node| NodeRowView {
            online: is_online(&node.last_seen, now),
            last_seen_ago: time_ago(&node.last_seen, now, lang),
            unhealthy: node.containers.iter().filter(|r| r.health_class == "bad").count(),
            node,
        })
        .collect();

    let coordinator_urls = coordinator_urls(&headers);
    let template = CoordinatorTemplate {
        nodes: &nodes,
        coordinator_urls: &coordinator_urls,
        current_username: &user.username,
        is_admin: user.is_admin(),
        is_coordinator: true,
        active: "nodes",
        lang_code: lang.code(),
        is_en: lang.is_en(),
    };

    let response = match template.render() {
        Ok(html) => (StatusCode::OK, Html(html)).into_response(),
        Err(err) => internal_error_response(lang, tr(lang, "Error al renderizar plantilla", "Template rendering error"), &err.to_string()),
    };

    (jar, response).into_response()
}

async fn node_remove_handler(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(node_id): Path<i64>,
) -> Response {
    let lang = current_lang(&jar, &LangQuery::default());
    if let Err(response) = ensure_admin(&state, &jar, lang) {
        return response;
    }

    match state.auth.remove_child_node(node_id) {
        Ok(()) => Redirect::to("/nodes").into_response(),
        Err(err) => internal_error_response(lang, tr(lang, "Error al eliminar nodo", "Error removing node"), &err.to_string()),
    }
}

/// Recibe el reporte periodico de un nodo hijo.
///
/// Autenticacion: `Authorization: Bearer <clave API del coordinador>`.
async fn api_report_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let config = match state.auth.get_or_create_config() {
        Ok(cfg) => cfg,
        Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "configuration error"),
    };

    let provided = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if provided.is_empty() || !constant_time_eq(provided.as_bytes(), config.api_key.as_bytes()) {
        return json_error(StatusCode::UNAUTHORIZED, "invalid api key");
    }

    if !is_coordinator_mode(&config) {
        return json_error(StatusCode::FORBIDDEN, "this instance is not a coordinator");
    }

    let report: NodeReport = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(err) => return json_error(StatusCode::BAD_REQUEST, &format!("invalid report: {err}")),
    };

    let node_uid = report.node_uid.trim();
    if node_uid.is_empty() || node_uid.len() > 64 {
        return json_error(StatusCode::BAD_REQUEST, "invalid node_uid");
    }
    if node_uid == config.node_uid {
        return json_error(StatusCode::BAD_REQUEST, "a coordinator cannot register itself as a node");
    }

    let hostname: String = report.hostname.trim().chars().take(255).collect();
    let hostname = if hostname.is_empty() { peer.ip().to_string() } else { hostname };
    let version: String = report.version.chars().take(32).collect();

    match state.auth.upsert_child_node(
        node_uid,
        &hostname,
        &peer.ip().to_string(),
        &version,
        &report.containers,
        &Utc::now().to_rfc3339(),
    ) {
        Ok(()) => (
            StatusCode::OK,
            axum::Json(serde_json::json!({ "ok": true, "interval_secs": REPORT_INTERVAL_SECS })),
        )
            .into_response(),
        Err(err) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &err.to_string()),
    }
}

fn json_error(status: StatusCode, message: &str) -> Response {
    (status, axum::Json(serde_json::json!({ "ok": false, "error": message }))).into_response()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn is_coordinator_mode(config: &Config) -> bool {
    OperationMode::from_str(&config.mode) != Some(OperationMode::Node)
}

/// Normaliza la URL del coordinador: agrega `http://` si falta y quita la `/` final.
fn normalize_url(raw: &str) -> String {
    let url = raw.trim().trim_end_matches('/');
    if url.is_empty() {
        return String::new();
    }
    if url.starts_with("http://") || url.starts_with("https://") {
        url.to_string()
    } else {
        format!("http://{url}")
    }
}

/// URL sugerida para que los nodos alcancen a este coordinador.
struct CoordinatorUrl {
    /// Nombre de la interfaz de red (ej. `eth0`), o vacio si viene del navegador.
    interface: String,
    /// URL completa, ej. `http://192.168.1.10:9482`.
    url: String,
}

/// Prefijos de interfaces virtuales que no sirven para que otros hosts lleguen aqui.
const VIRTUAL_IFACE_PREFIXES: &[&str] = &["docker", "br-", "veth", "virbr", "cni", "flannel", "cali", "kube", "lxc", "vnet"];

/// URLs de este coordinador segun las IP de sus interfaces de red.
///
/// Usa el puerto con el que el navegador accedio (cabecera `Host`), o `PORT`.
/// Si no hay interfaces utilizables, devuelve la URL vista por el navegador.
fn coordinator_urls(headers: &HeaderMap) -> Vec<CoordinatorUrl> {
    let host_header = headers
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let scheme = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("http");

    let port = host_header
        .rsplit_once(':')
        .filter(|(_, p)| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        .map(|(_, p)| p.to_string())
        .or_else(|| std::env::var("PORT").ok())
        .unwrap_or_else(|| "9482".to_string());
    let default_port = matches!((scheme, port.as_str()), ("http", "80") | ("https", "443"));

    let mut interfaces: Vec<(String, std::net::IpAddr)> = if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter(|iface| !iface.is_loopback())
        .filter(|iface| !VIRTUAL_IFACE_PREFIXES.iter().any(|p| iface.name.starts_with(p)))
        .map(|iface| (iface.name.clone(), iface.ip()))
        .filter(|(_, ip)| match ip {
            std::net::IpAddr::V4(v4) => !v4.is_link_local(),
            std::net::IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) != 0xfe80,
        })
        .collect();
    // IPv4 primero, luego por nombre de interfaz
    interfaces.sort_by(|a, b| a.1.is_ipv6().cmp(&b.1.is_ipv6()).then_with(|| a.0.cmp(&b.0)));

    let mut urls: Vec<CoordinatorUrl> = interfaces
        .into_iter()
        .map(|(name, ip)| {
            let host = match ip {
                std::net::IpAddr::V4(v4) => v4.to_string(),
                std::net::IpAddr::V6(v6) => format!("[{v6}]"),
            };
            let url = if default_port { format!("{scheme}://{host}") } else { format!("{scheme}://{host}:{port}") };
            CoordinatorUrl { interface: name, url }
        })
        .collect();

    if urls.is_empty() {
        let host = if host_header.is_empty() { format!("localhost:{port}") } else { host_header.to_string() };
        urls.push(CoordinatorUrl { interface: String::new(), url: format!("{scheme}://{host}") });
    }

    urls
}

fn parse_ts(ts: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(ts).ok().map(|t| t.with_timezone(&Utc))
}

fn is_online(last_seen: &str, now: DateTime<Utc>) -> bool {
    parse_ts(last_seen).is_some_and(|t| (now - t).num_seconds() <= OFFLINE_AFTER_SECS)
}

/// Antiguedad legible: "hace 2 min" / "2 min ago".
fn time_ago(ts: &str, now: DateTime<Utc>, lang: Lang) -> String {
    let Some(t) = parse_ts(ts) else {
        return ts.to_string();
    };
    let secs = (now - t).num_seconds().max(0);
    let (value, unit_es, unit_en) = match secs {
        0..=59 => (secs, "s", "s"),
        60..=3599 => (secs / 60, "min", "min"),
        3600..=86399 => (secs / 3600, "h", "h"),
        _ => (secs / 86400, "d", "d"),
    };
    match lang {
        Lang::Es => format!("hace {value} {unit_es}"),
        Lang::En => format!("{value} {unit_en} ago"),
    }
}

async fn css_handler() -> Response {
    (
        [
            (axum::http::header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (axum::http::header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        APP_CSS,
    )
        .into_response()
}

async fn theme_js_handler() -> Response {
    (
        [
            (axum::http::header::CONTENT_TYPE, "application/javascript; charset=utf-8"),
            (axum::http::header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        THEME_JS,
    )
        .into_response()
}

/// Prioridad de orden para estados de salud: problemas primero.
fn health_rank(health_class: &str) -> u8 {
    match health_class {
        "bad" => 0,
        "warn" => 1,
        "ok" => 2,
        _ => 3,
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

/// Exige una sesion con perfil administrador; en otro caso responde 403.
fn ensure_admin(
    state: &AppState,
    jar: &CookieJar,
    lang: Lang,
) -> std::result::Result<AuthenticatedUser, Response> {
    let user = ensure_authenticated(state, jar, lang)?;
    if user.is_admin() {
        return Ok(user);
    }
    Err((
        StatusCode::FORBIDDEN,
        tr(lang, "Tu perfil no permite esta accion.", "Your profile does not allow this action."),
    )
        .into_response())
}

/// Valida un id o nombre de contenedor antes de usarlo en la API de Docker.
fn is_valid_container_ref(value: &str) -> bool {
    value.starts_with(|c: char| c.is_ascii_alphanumeric())
        && value.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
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
        "<!doctype html><html lang=\"{}\"><head><meta charset=\"utf-8\" /><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" /><title>{} - Docker Care</title><script src=\"/assets/theme.js\"></script><link rel=\"stylesheet\" href=\"/assets/app.css\" /></head><body class=\"auth-page\"><section class=\"auth-card\"><div class=\"alert alert-error\"><strong>{}</strong><span>{}</span></div><a class=\"btn btn-secondary\" href=\"/status\">&larr; Docker Care</a></section></body></html>",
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
