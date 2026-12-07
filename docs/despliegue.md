# Despliegue en una máquina propia (homelab): Docker y systemd

**Estado: NO PROBADO.** Estos ficheros se escribieron el 4 dic 2026 en un servidor donde no se podía ejecutar Docker ni usar
`sudo`. Solo se ha comprobado que la unidad de usuario pasa `systemd-analyze verify` y que el dashboard arranca desde un
entorno virtual de Python. **La primera prueba real hay que hacerla en el homelab.** Si algo no funciona, corrige este
documento: lo que pone aquí es lo que se esperaba, no lo que se ha visto.

## Antes de nada: tres avisos
1. **El dashboard va sin login** (cualquiera que llegue al puerto lo ve y lo usa). La clave interna de Flask está escrita en el código (`dashboard/app.py`) con el aviso
   «do not expose». Nunca lo publiques en `0.0.0.0` ni lo pongas detrás de un proxy abierto a internet. Acceso: túnel SSH o
   una red privada (Tailscale/WireGuard).
2. **Solo vigilas lo que ve la máquina.** Instalado en un equipo suelto, captura el tráfico de ESE equipo. Para ver tu red de
   casa necesita estar en el router/cortafuegos, o recibir un puerto espejo (SPAN) del switch.
3. **Aviso legal.** Captura solo redes que son tuyas o donde tengas permiso escrito (ver el aviso del README). El cortafuegos
   activo y el sumidero de DNS del proyecto modifican la red: **vienen apagados** (`firewall.auto_block: false`) y esta guía no
   los activa.

## Opción A · Docker (recomendada para el homelab)
Requisitos: Docker y el plugin `docker compose`.

```bash
git clone https://github.com/codewithserr/homenetguard.git && cd homenetguard
cp config/config.example.yaml config/config.yaml        # revisa interfaz y alertas
cp .env.example .env && chmod 600 .env                  # solo si usarás AbuseIPDB, VirusTotal o Telegram
docker compose up -d dashboard                          # panel SIN captura, en 127.0.0.1:5000
```
Ábrelo con `ssh -L 5000:127.0.0.1:5000 usuario@homelab` y `http://localhost:5000`.

**Captura real** (perfil aparte; no arranca si no lo pides):
```bash
HNG_INTERFAZ=eth0 docker compose --profile captura up -d captura
```
- Usa **la red del host** o anfitrión (`network_mode: host`): sin eso solo vería la red virtual de Docker.
- Lleva **solo** `NET_RAW` y `NET_ADMIN`. No es `privileged`.
- Los datos van al volumen `hng-data`. Copia de seguridad: `docker run --rm -v homenetguard_hng-data:/d -v "$PWD":/b alpine tar czf /b/hng-data.tgz -C /d .`
- GeoIP (opcional): descarga `GeoLite2-City.mmdb` con `scripts/download_geoip.sh` (pide clave gratuita de MaxMind) a `config/geoip/`.

## Opción B · systemd sin Docker
**Dashboard (servicio de usuario, sin sudo):**
```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt -e .     # o: uv venv && uv pip install ...
mkdir -p ~/.config/systemd/user && cp deploy/homenetguard-dashboard.service ~/.config/systemd/user/
# edita WorkingDirectory/ExecStart si el repo no está en ~/GitHub/homenetguard
systemctl --user daemon-reload && systemctl --user enable --now homenetguard-dashboard
systemctl --user status homenetguard-dashboard
loginctl enable-linger "$USER"        # para que arranque sin sesión abierta (necesita sudo una vez)
```
**Captura (servicio de sistema, necesita sudo para instalarlo):**
```bash
sudo useradd --system --home /opt/homenetguard --shell /usr/sbin/nologin homenetguard
sudo cp -r . /opt/homenetguard && sudo chown -R homenetguard: /opt/homenetguard
sudo cp deploy/homenetguard-captura.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now homenetguard-captura
```
La unidad da solo `CAP_NET_RAW` y `CAP_NET_ADMIN`. Alternativa sin servicio: `sudo setcap cap_net_raw,cap_net_admin+eip` sobre el
Python real del `.venv` (`readlink -f .venv/bin/python`).

## Qué se comprueba automáticamente
`tests/unit/test_despliegue.py` fija por escrito: puertos solo en `127.0.0.1`, sin `privileged`, sin root, la captura como
perfil aparte con solo las dos capacidades, ningún secreto en la imagen, y el cortafuegos activo apagado. No ejecuta Docker.

## Lo que falta por verificar en el homelab (NO VERIFICADO)
- `docker build` y que la imagen arranca; el `HEALTHCHECK`.
- Que `read_only: true` + `tmpfs` no rompe nada del dashboard (puede que necesite escribir en otra ruta: si falla, quítalo y anótalo).
- Que dentro del contenedor las rutas relativas `data/` y `logs/` caen en el volumen (se usa un enlace `/app/data -> /data`).
- Que la captura con `NET_RAW`/`NET_ADMIN` ve el tráfico y que `tshark` no pide más permisos.
- La unidad `homenetguard-captura.service` con `systemd-analyze verify` en la máquina destino (usa rutas de `/opt`).
- Python 3.13 en la imagen frente a los 3.14 con los que se probó el dashboard en el VPS.
