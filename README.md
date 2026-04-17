# docker-care

## Espanol

Proyecto para monitorear contenedores docker mediante una interfaz web, escrito es rust, útil y liviano

Tambien ejecuta un trabajo en segundo plano cada 1 minuto: si detecta un contenedor con salud `unhealthy`, intenta reiniciarlo automaticamente.

El monitor esta protegido con login y sesion.
Usa una base local SQLite en `data/docker-care.db` para usuarios y sesiones.

Si no existe ningun usuario, al entrar redirige a `/setup` para crear el primer usuario.

Soporte de idioma en templates: `es` y `en`.
Puedes cambiar con `?lang=es` o `?lang=en` (por ejemplo `http://localhost:9482/login?lang=en`).
El idioma seleccionado se guarda en cookie para las siguientes paginas.

### Requisitos

- Docker instalado y activo
- Acceso al socket de Docker (`/var/run/docker.sock`)

### Ejecutar en local (sin contenedor)

```bash
cargo run
```

Luego visita:

```text
http://localhost:9482
```

La primera vez se mostrara setup para crear el primer usuario.

Cada request renderiza HTML actualizado en tiempo real.

Puerto por defecto: `9482`.
Puedes cambiarlo con:

```bash
PORT=18080 cargo run
```

### Ejecutar con Docker

```bash
docker compose up --build
```

El contenedor monta el socket de Docker del host para poder leer y reiniciar contenedores cuando sea necesario.

Luego visita:

```text
http://localhost:9482
```

### Guardar la salida en archivo

```bash
curl -sS -c cookies.txt -X POST -d "username=TU_USUARIO&password=TU_PASSWORD" http://localhost:9482/login > /dev/null
curl -sS -b cookies.txt http://localhost:9482/status > reporte.html
```

Sin autenticacion, `/status` redirige a login.

```bash
curl -sS http://localhost:9482/status > reporte.html
```

Despues abre `reporte.html` en tu navegador.

## English

A project for

Project to monitor Docker containers through a web interface, written in Rust, useful and lightweight

It also runs a background job every 1 minute: if a container health is `unhealthy`, it attempts an automatic restart.

The monitor is protected with login and session authentication.
It uses a local SQLite database at `data/docker-care.db` for users and sessions.

If no user exists, the app redirects to `/setup` to create the first user.

Template language support is available for `es` and `en`.
You can switch with `?lang=es` or `?lang=en` (for example `http://localhost:9482/login?lang=en`).
The selected language is stored in a cookie for subsequent pages.

### Requirements

- Docker installed and running
- Access to Docker socket (`/var/run/docker.sock`)

### Run locally (without container)

```bash
cargo run
```

Then visit:

```text
http://localhost:9482
```

On first run, setup is shown to create the first user.

Each request renders fresh HTML in real time.

Default port: `9482`.
You can override it with:

```bash
PORT=18080 cargo run
```

### Run with Docker

```bash
docker compose up --build
```

The container mounts the host Docker socket so it can read and restart containers when needed.

Then visit:

```text
http://localhost:9482
```

### Save HTML output to file

```bash
curl -sS -c cookies.txt -X POST -d "username=YOUR_USER&password=YOUR_PASSWORD" http://localhost:9482/login > /dev/null
curl -sS -b cookies.txt http://localhost:9482/status > report.html
```

Without authentication, `/status` redirects to login.

```bash
curl -sS http://localhost:9482/status > report.html
```

Then open `report.html` in your browser.
