#!/usr/bin/env python3
"""Testes da v1.3.2 (ver vídeos do Drive), rclone simulado, sem rede real."""
import json
import os
import shutil
import stat
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

DATA = "/tmp/camdata-v132"
shutil.rmtree(DATA, ignore_errors=True)
os.makedirs(DATA)
os.environ["DATA_DIR"] = DATA

# rclone falso: lsjson recursivo, lsjson de arquivo e cat com offset/count.
FAKE = os.path.join(DATA, "fake-rclone")
with open(FAKE, "w") as f:
    f.write(r'''#!/usr/bin/env python3
import json, sys
args = sys.argv[1:]
CONTENT = bytes(range(256)) * 4  # 1024 bytes
if args and args[0] == "lsjson" and "--recursive" in args:
    print(json.dumps([
        {"Path": "Frente/2026-12-25/alerta-1.mp4", "Name": "alerta-1.mp4",
         "Size": 1024, "ModTime": "2026-12-25T01:00:00.000Z", "IsDir": False},
        {"Path": "Quintal/2026-12-24/alerta-2.mp4", "Name": "alerta-2.mp4",
         "Size": 2048, "ModTime": "2026-12-24T23:00:00.000Z", "IsDir": False},
        {"Path": "Frente/2026-12-25/foto.jpg", "Name": "foto.jpg",
         "Size": 10, "ModTime": "2026-12-25T02:00:00.000Z", "IsDir": False},
        {"Path": "Frente", "Name": "Frente", "Size": -1,
         "ModTime": "2026-12-25T02:00:00.000Z", "IsDir": True},
    ]))
elif args and args[0] == "lsjson":
    if "alerta-1.mp4" in args[-1]:
        print(json.dumps([{"Path": "alerta-1.mp4", "Name": "alerta-1.mp4",
                           "Size": 1024, "IsDir": False}]))
    else:
        sys.stderr.write("error: object not found\n"); sys.exit(1)
elif args and args[0] == "cat":
    offset = int(args[args.index("--offset") + 1]) if "--offset" in args else 0
    count = int(args[args.index("--count") + 1]) if "--count" in args else len(CONTENT)
    sys.stdout.buffer.write(CONTENT[offset:offset + count])
else:
    sys.exit(2)
''')
os.chmod(FAKE, os.stat(FAKE).st_mode | stat.S_IEXEC)

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
import server  # noqa: E402

server.RCLONE = FAKE
results = []


def check(name, ok, extra=""):
    results.append((name, ok))
    print(("OK  " if ok else "FAIL"), name, extra)


server.init_db()
check("versão >= 1.3.2", tuple(map(int, server.APP_VERSION.split("."))) >= (1,3,2), server.APP_VERSION)
check("padrão: ver Drive ligado, limite 200",
      server.get_settings()["drive_browse_enabled"] is True
      and server.get_settings()["drive_browse_limit"] == 200)

# Sem rclone.conf: erro em português.
try:
    server.list_drive_videos()
    check("não configurado: erro PT", False)
except ValueError as exc:
    check("não configurado: erro PT", "ainda não conectado" in str(exc), str(exc))

with open(server.RCLONE_CONF, "w") as f:
    f.write("[gdrive]\ntype = drive\n")

items = server.list_drive_videos()
check("lista só vídeos, mais novo primeiro",
      [i["name"] for i in items] == ["alerta-1.mp4", "alerta-2.mp4"], str(items))
check("câmera/data/tamanho extraídos",
      items[0]["camera"] == "Frente" and items[0]["date"] == "2026-12-25"
      and items[0]["size"] == 1024, str(items[0]))
check("limite respeitado", len(server.list_drive_videos(1)) == 1)
check("limite configurável nas opções",
      (server.save_settings({"drive_browse_limit": 1}),
       len(server.list_drive_videos()) == 1)[1])
server.save_settings({"drive_browse_limit": 200})

# Traversal / caminhos inválidos.
for bad in ("../segredo.mp4", "Frente/../../etc.mp4", "/abs.mp4",
            "gdrive:Frente/a.mp4", "Frente/foto.jpg", "", "..\\x.mp4"):
    check("bloqueia %r" % bad, server.validate_drive_rel_path(bad) is None)
check("aceita caminho normal",
      server.validate_drive_rel_path("Frente/2026-12-25/a.mp4")
      == "Frente/2026-12-25/a.mp4")

# Desligado nas opções.
server.save_settings({"drive_browse_enabled": False})
try:
    server.list_drive_videos()
    check("desligado: erro PT", False)
except ValueError as exc:
    check("desligado: erro PT", "desligado" in str(exc), str(exc))
server.save_settings({"drive_browse_enabled": True})

# HTTP autenticado.
httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
threading.Thread(target=httpd.serve_forever, daemon=True).start()
base = "http://127.0.0.1:%d" % httpd.server_address[1]
cookie = "cameras_session=" + server.make_session()


def http(path, headers=None, auth=True):
    h = dict(headers or {})
    if auth:
        h["Cookie"] = cookie
    req = urllib.request.Request(base + path, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


code, _h, body = http("/api/drive/videos", auth=False)
check("sem login: 401", code == 401, str(code))
code, _h, body = http("/api/drive/videos")
data = json.loads(body)
check("HTTP lista vídeos", code == 200 and data["count"] == 2, str(data)[:200])

code, h, body = http("/api/drive/file?path=Frente%2F2026-12-25%2Falerta-1.mp4")
check("HTTP arquivo completo 200 + Accept-Ranges",
      code == 200 and len(body) == 1024 and h.get("Accept-Ranges") == "bytes",
      "%s %d" % (code, len(body)))
code, h, body = http("/api/drive/file?path=Frente%2F2026-12-25%2Falerta-1.mp4",
                     {"Range": "bytes=100-199"})
check("HTTP Range 206 com trecho certo",
      code == 206 and len(body) == 100 and body[0] == 100
      and h.get("Content-Range") == "bytes 100-199/1024",
      "%s %s" % (code, h.get("Content-Range")))
code, h, body = http("/api/drive/file?path=Frente%2F2026-12-25%2Falerta-1.mp4",
                     {"Range": "bytes=-10"})
check("HTTP Range sufixo", code == 206 and len(body) == 10
      and h.get("Content-Range") == "bytes 1014-1023/1024", str(code))
code, _h, _b = http("/api/drive/file?path=..%2F..%2Fetc%2Fpasswd.mp4")
check("HTTP traversal: 404", code == 404, str(code))
code, _h, _b = http("/api/drive/file?path=Frente%2Fnao-existe.mp4")
check("HTTP inexistente: 404", code == 404, str(code))

httpd.shutdown()
failed = [n for n, ok in results if not ok]
print("\n%d/%d testes passaram" % (len(results) - len(failed), len(results)))
sys.exit(1 if failed else 0)
