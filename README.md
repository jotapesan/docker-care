# docker-care

## Español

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

### Perfiles de usuario y logs

- **Administrador**: acceso total (reiniciar, configuración, nodos y usuarios). El primer usuario y los ya existentes tienen este perfil.
- **Logs**: solo ve el listado de contenedores y sus logs. No puede reiniciar ni acceder a configuración, nodos o usuarios.

Los usuarios se crean en **Usuarios**. El botón **Logs** de cada contenedor muestra las últimas 100 a 5000 líneas (máximo 1 MiB), con filtro y seguimiento cada 5 s. Solo está disponible para los contenedores del host local; para los de un nodo, ingresa a la interfaz de ese nodo.

### Modos: coordinador y nodo

Cada instancia funciona en uno de dos modos (se cambia en **Configuración**):

- **Coordinador** (predeterminado): monitorea los contenedores del host local y muestra también los de los nodos hijos registrados, cada uno en su propia sección con estado en línea / sin conexión.
- **Nodo**: monitorea el host local y envía cada 1 minuto el estado de sus contenedores al coordinador.

Para agregar un nodo:

1. En el coordinador, abre **Configuración** y copia la URL y la clave API.
2. En el otro host, cambia el modo a **Nodo** y registra el coordinador con esa URL y clave. Se envía un reporte de prueba y la configuración solo se guarda si funciona.

Los nodos reportan con `POST /api/v1/report` y el encabezado `Authorization: Bearer <clave API del coordinador>`. Un nodo se marca **sin conexión** si no reporta en 3 minutos. Los contenedores de los nodos se ven en modo lectura: el reinicio automático de contenedores `unhealthy` lo hace cada nodo en su host.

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

### User profiles and logs

- **Administrator**: full access (restart, settings, nodes and users). The first user and all existing users get this profile.
- **Logs**: only sees the container list and their logs. Cannot restart, nor access settings, nodes or users.

Users are created under **Users**. Each container's **Logs** button shows the last 100 to 5000 lines (1 MiB max), with filtering and 5 s follow. It is only available for local host containers; for a node's containers, use that node's own interface.

### Modes: coordinator and node

Each instance runs in one of two modes (changed under **Settings**):

- **Coordinator** (default): monitors the local host's containers and also shows those of registered child nodes, each in its own section with online / offline status.
- **Node**: monitors the local host and sends its containers' state to the coordinator every minute.

To add a node:

1. On the coordinator, open **Settings** and copy the URL and API key.
2. On the other host, switch the mode to **Node** and register the coordinator with that URL and key. A test report is sent and settings are saved only if it succeeds.

Nodes report via `POST /api/v1/report` with the header `Authorization: Bearer <coordinator API key>`. A node is marked **offline** if it doesn't report for 3 minutes. Node containers are read-only on the coordinator: each node auto-restarts its own `unhealthy` containers.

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
