"""Despliegue (Docker y systemd): comprobaciones estáticas de los ficheros de `deploy/` y de la raíz.

No se puede ejecutar Docker en todas las máquinas donde corre CI, así que aquí se fijan por escrito las decisiones de
SEGURIDAD que no deben cambiar sin querer: el dashboard no sale al exterior, el cortafuegos activo sigue apagado, el
contenedor no corre como root más de lo necesario y ningún secreto entra en la imagen ni en el repositorio.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

RAIZ = Path(__file__).resolve().parents[2]


def leer(*partes: str) -> str:
    return (RAIZ.joinpath(*partes)).read_text(encoding="utf-8")


def sin_comentarios(texto: str) -> str:
    return "\n".join(l for l in texto.splitlines() if not l.lstrip().startswith("#"))


class TestDockerfile:
    def test_existe_y_usa_python_soportado(self):
        d = leer("Dockerfile")
        assert re.search(r"^FROM python:3\.(11|12|13)[\w.-]*", d, re.M), "imagen base de una versión que el CI prueba (3.11-3.13)"

    def test_instala_las_dependencias_del_sistema_que_pide_el_proyecto(self):
        d = leer("Dockerfile")
        for paquete in ("libpcap", "tshark", "libcairo2", "libpango"):
            assert paquete in d, paquete

    def test_no_corre_como_root(self):
        assert re.search(r"^USER\s+(?!root\b)\S+", leer("Dockerfile"), re.M)

    def test_ningun_secreto_en_la_imagen(self):
        d = sin_comentarios(leer("Dockerfile"))
        assert not re.search(r"(API_KEY|PASSWORD|TOKEN|SECRET)\s*=\s*\S+", d, re.I)
        ign = leer(".dockerignore")
        for e in (".env", ".git", "data", "logs", ".venv"):
            assert re.search(r"^%s/?$" % re.escape(e), ign, re.M), ".dockerignore debe excluir " + e

    def test_el_arranque_por_defecto_no_captura_ni_toca_el_firewall(self):
        d = leer("Dockerfile")
        cmd = re.findall(r"^(?:CMD|ENTRYPOINT)\s+(.*)$", d, re.M)
        assert cmd, "falta CMD o ENTRYPOINT"
        todo = " ".join(cmd)
        assert "dashboard" in todo
        assert "start" not in todo and "firewall" not in todo


class TestCompose:
    @pytest.fixture()
    def servicios(self):
        return yaml.safe_load(leer("docker-compose.yml"))["services"]

    def test_el_dashboard_no_publica_puertos_al_exterior(self, servicios):
        for nombre, s in servicios.items():
            for p in s.get("ports", []) or []:
                assert str(p).startswith("127.0.0.1:"), f"{nombre}: el puerto {p} debe ir ligado a 127.0.0.1"

    def test_el_servicio_base_no_tiene_privilegios(self, servicios):
        base = servicios["dashboard"]
        assert not base.get("privileged")
        assert "cap_add" not in base and base.get("network_mode") != "host"
        assert "no-new-privileges:true" in (base.get("security_opt") or [])

    def test_la_captura_es_un_perfil_aparte_con_solo_los_permisos_justos(self, servicios):
        cap = servicios["captura"]
        assert "captura" in (cap.get("profiles") or []), "la captura solo arranca si se pide con --profile captura"
        assert set(cap.get("cap_add", [])) <= {"NET_RAW", "NET_ADMIN"}
        assert not cap.get("privileged")
        assert cap.get("network_mode") == "host"

    def test_los_datos_van_en_volumenes_y_la_config_se_monta_de_solo_lectura(self, servicios):
        for s in servicios.values():
            vols = " ".join(str(v) for v in s.get("volumes", []))
            assert "/data" in vols
            assert re.search(r"config\.yaml:.*:ro", vols)

    def test_los_secretos_vienen_de_un_env_fuera_del_repo(self, servicios):
        texto = leer("docker-compose.yml")
        assert not re.search(r"(API_KEY|PASSWORD|TOKEN)\s*[:=]\s*[\"']?[A-Za-z0-9]{8,}", sin_comentarios(texto))


class TestSystemd:
    def test_la_unidad_del_dashboard_es_de_usuario_y_solo_local(self):
        u = leer("deploy", "homenetguard-dashboard.service")
        assert "--host 127.0.0.1" in u
        assert "NoNewPrivileges=yes" in u
        assert "WantedBy=default.target" in u
        assert "sudo" not in sin_comentarios(u)

    def test_la_unidad_de_captura_solo_da_las_capacidades_de_red(self):
        u = leer("deploy", "homenetguard-captura.service")
        assert "AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN" in u
        assert re.search(r"CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN\s*$", u, re.M)
        assert "NoNewPrivileges=yes" in u
        assert "--no-dashboard" in u or "start" in u
        assert "User=root" not in u


class TestNoSeActivaElFirewall:
    def test_la_config_de_ejemplo_no_bloquea_ips_sola(self):
        cfg = yaml.safe_load(leer("config", "config.example.yaml"))
        assert cfg["firewall"]["auto_block"] is False


class TestDocs:
    def test_la_guia_existe_y_avisa_de_lo_importante(self):
        g = leer("docs", "despliegue.md")
        for clave in ("sin login", "127.0.0.1", "cortafuegos", "red del host", "aviso legal"):
            assert clave.lower() in g.lower(), clave
