#!/usr/bin/env python3
"""Testes da redescoberta automática de IP (v1.1), sem câmera real.

Servidores TCP simulados em endereços 127.0.0.x fazem o papel das
câmeras na rede; a confirmação de identidade (snapshot) e a série
ONVIF são simuladas por funções injetadas, como o código permite.
Cobre: câmera muda de IP e é reencontrada; ambiguidade não troca;
opção desligada não varre; IP de outra câmera não é roubado; série
ONVIF desambigua; intervalo mínimo entre procuras; leitura ONVIF.
"""
import os
import shutil
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DATA = "/tmp/camdata-rediscovery"
shutil.rmtree(DATA, ignore_errors=True)
os.environ["DATA_DIR"] = DATA
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
import server  # noqa: E402

results = []

def check(name, ok, extra=""):
    results.append((name, ok))
    print(("OK  " if ok else "FAIL"), name, extra)

server.init_db()
# Migração: colunas novas existem e a opção vem ligada por padrão
cam = server.get_camera(1)
check("colunas de identidade/aviso existem",
      all(k in cam for k in ("device_id", "ip_updated_at", "ip_notice")))
check("opção 'achar sozinho' ligada por padrão",
      server.get_settings()["auto_rediscover"] is True)

def set_camera(cam_id, host, device_id=""):
    with server.db() as c:
        c.execute("UPDATE cameras SET host=?, device_id=?, ip_notice='', "
                  "ip_updated_at='' WHERE id=?", (host, device_id, cam_id))
    server._rediscovery_last_attempt.pop(cam_id, None)

def run(cam_id=1, candidates=(), accepts=(), ids=None, **kw):
    ids = ids or {}
    return server.rediscover_camera(
        cam_id,
        scanner=lambda cam, claimed: list(candidates),
        verifier=lambda cam, ip: ip in accepts,
        device_id_getter=lambda cam, ip: ids.get(ip, ""),
        **kw)

# --- 1. Câmera muda de IP e é reencontrada -------------------------------
set_camera(1, "127.0.0.10")
set_camera(2, "127.0.0.20")
# 127.0.0.20 (outra câmera) também aceitaria a senha, mas é reivindicado
res = run(candidates=["127.0.0.20", "127.0.0.35"],
          accepts={"127.0.0.20", "127.0.0.35"})
cam = server.get_camera(1)
check("câmera reencontrada no IP novo", res["status"] == "updated"
      and cam["host"] == "127.0.0.35", str(res))
check("aviso de IP atualizado gravado p/ o painel",
      "atualizado automaticamente" in cam["ip_notice"]
      and bool(cam["ip_updated_at"]), cam["ip_notice"])

# --- 2. Ambiguidade (mesma senha em duas) não troca ----------------------
set_camera(1, "127.0.0.10")
res = run(candidates=["127.0.0.35", "127.0.0.36"],
          accepts={"127.0.0.35", "127.0.0.36"})
cam = server.get_camera(1)
check("ambiguidade não troca o IP", res["status"] == "ambiguous"
      and cam["host"] == "127.0.0.10", str(res))
check("ambiguidade avisa no painel", "mais de uma" in cam["ip_notice"],
      cam["ip_notice"])

# --- 3. Série ONVIF desambigua -------------------------------------------
set_camera(1, "127.0.0.10", device_id="yoosee|modelo|serie-certa")
res = run(candidates=["127.0.0.35", "127.0.0.36"],
          accepts={"127.0.0.35", "127.0.0.36"},
          ids={"127.0.0.35": "yoosee|modelo|outra-serie",
               "127.0.0.36": "yoosee|modelo|serie-certa"})
cam = server.get_camera(1)
check("série ONVIF escolhe a câmera certa", res["status"] == "updated"
      and cam["host"] == "127.0.0.36", str(res))

# --- 4. IP de outra câmera nunca é roubado -------------------------------
set_camera(1, "127.0.0.10")
set_camera(2, "127.0.0.20")
res = run(candidates=["127.0.0.20"], accepts={"127.0.0.20"})
cam = server.get_camera(1)
check("só candidato é de outra câmera: não rouba",
      res["status"] == "not_found" and cam["host"] == "127.0.0.10", str(res))

# --- 5. Opção desligada: nunca varre nem troca ---------------------------
server.save_settings({"auto_rediscover": False})
set_camera(1, "127.0.0.10")
called = []
res = server.rediscover_camera(
    1, scanner=lambda cam, claimed: called.append("scan") or ["127.0.0.35"],
    verifier=lambda cam, ip: called.append("verify") or True,
    device_id_getter=lambda cam, ip: "")
check("desligada: não varre, não verifica, não troca",
      res["status"] == "disabled" and not called
      and server.get_camera(1)["host"] == "127.0.0.10", str(res))
server.save_settings({"auto_rediscover": True})

# --- 6. IP atual respondendo: não varre ----------------------------------
set_camera(1, "127.0.0.35")
called = []
res = server.rediscover_camera(
    1, scanner=lambda cam, claimed: called.append("scan") or [],
    verifier=lambda cam, ip: True,
    device_id_getter=lambda cam, ip: "yoosee|modelo|serie-aprendida")
cam = server.get_camera(1)
check("IP atual ok: sem varredura e aprende a série ONVIF",
      res["status"] == "current_ok" and not called
      and cam["device_id"] == "yoosee|modelo|serie-aprendida", str(res))

# --- 7. Intervalo mínimo entre procuras ----------------------------------
set_camera(1, "127.0.0.10")
run(candidates=[], accepts=set(), now=1_000_000)
res = run(candidates=["127.0.0.35"], accepts={"127.0.0.35"},
          now=1_000_000 + 60)
check("segunda procura dentro do intervalo é pulada",
      res["status"] == "skipped_interval"
      and server.get_camera(1)["host"] == "127.0.0.10", str(res))

# --- 8. Varredura real acha servidores simulados e exclui reivindicados --
listeners = []
def fake_camera(ip, port=18554):
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((ip, port))
    sock.listen(5)
    listeners.append(sock)
    def accept_loop():
        while True:
            try:
                conn, _ = sock.accept()
                conn.close()
            except OSError:
                return
    threading.Thread(target=accept_loop, daemon=True).start()

for ip in ("127.0.0.20", "127.0.0.35", "127.0.0.36"):
    fake_camera(ip)
cam = dict(server.get_camera(1), host="127.0.0.10", port=18554)
found = server.scan_rtsp_candidates(cam, {"127.0.0.20"})
check("varredura acha porta de vídeo e exclui IP de outra câmera",
      found == ["127.0.0.35", "127.0.0.36"], str(found))
for sock in listeners:
    sock.close()

# --- 9. Leitura ONVIF GetDeviceInformation (servidor simulado) -----------
SOAP = (b'<?xml version="1.0"?><s:Envelope '
        b'xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body>'
        b'<GetDeviceInformationResponse '
        b'xmlns="http://www.onvif.org/ver10/device/wsdl">'
        b'<Manufacturer>Yoosee</Manufacturer><Model>IPC</Model>'
        b'<SerialNumber>ABC123</SerialNumber>'
        b'</GetDeviceInformationResponse></s:Body></s:Envelope>')

class OnvifHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.send_response(200)
        self.send_header("Content-Type", "application/soap+xml")
        self.send_header("Content-Length", str(len(SOAP)))
        self.end_headers()
        self.wfile.write(SOAP)
    def log_message(self, *args):
        pass

try:
    httpd = ThreadingHTTPServer(("127.0.0.40", 80), OnvifHandler)
except OSError:
    httpd = None
if httpd:
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    cam = dict(server.get_camera(1), host="127.0.0.40",
               username="admin", password_enc=server.encrypt_text("segredo"))
    device_id = server.onvif_device_id(cam, "127.0.0.40")
    check("ONVIF devolve fabricante|modelo|série",
          device_id == "yoosee|ipc|abc123", device_id)
    httpd.shutdown()
else:
    check("ONVIF devolve fabricante|modelo|série (sem permissão p/ porta 80, só parser)",
          server._onvif_parse_device_id(SOAP) == "yoosee|ipc|abc123")

failed = [n for n, ok in results if not ok]
print("\n%d/%d testes de redescoberta passaram"
      % (len(results) - len(failed), len(results)))
sys.exit(1 if failed else 0)
