# HomeNetGuard · imagen para el homelab.
# NO PROBADA todavía: se escribió en un VPS donde no se podía ejecutar Docker (4 dic 2026). La primera prueba real
# debe hacerse en el homelab; ver docs/despliegue.md.
#
# Por defecto arranca SOLO el dashboard (sin captura, sin cortafuegos). La captura es un perfil aparte de docker-compose.
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# Dependencias del sistema que pide el proyecto (scripts/install_system_deps.sh): libpcap y tshark para capturar,
# cairo/pango/gdk-pixbuf para los informes PDF (WeasyPrint), iproute2 para el limitador de velocidad.
RUN apt-get update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      libpcap0.8 tshark iproute2 \
      libcairo2 libpango-1.0-0 libpangocairo-1.0-0 libgdk-pixbuf-2.0-0 libffi8 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt pyproject.toml README.md ./
RUN pip install -r requirements.txt

COPY homenetguard ./homenetguard
COPY config ./config
RUN pip install --no-deps -e .

# Sin root: lo justo para escribir sus datos. La captura añade capacidades de red desde docker-compose, no desde aquí.
RUN useradd --system --uid 10001 --create-home hng \
 && mkdir -p /data /app/logs \
 && chown -R hng:hng /data /app/logs
USER hng

# Las rutas relativas del proyecto (data/, logs/) apuntan al volumen montado en /data.
RUN ln -sfn /data /app/data

EXPOSE 5000
HEALTHCHECK --interval=60s --timeout=5s --start-period=30s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/api/v1/status', timeout=4)"

# Dentro del contenedor el dashboard escucha en 0.0.0.0 para que el puerto publicado funcione; docker-compose lo publica
# SOLO en 127.0.0.1 del anfitrión. El dashboard NO tiene login: no lo publiques en otra interfaz.
CMD ["homenetguard", "dashboard", "--host", "0.0.0.0", "--port", "5000"]
