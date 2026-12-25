#!/usr/bin/env python3
"""v1.3: assistente fácil de Google Drive no painel.

Sobe um servidor de token simulado (sem rede real) e o app, e confere:
validação amigável do ID/chave, link de autorização, extração do código
do endereço colado, erros do Google em português, escrita do rclone.conf
(600, preservando outras seções) e que segredo/código/token nunca aparecem
nas respostas nem no log do servidor.
"""
import http.cookiejar
import json
import os
import shutil
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

BASE = "http://127.0.0.1:18767"
DATA = "/tmp/camdata-drive"
APP = os.path.join(os.path.dirname(__file__), "..", "app", "server.py")
CLIENT_ID = "123456789-abcdefghij.apps.googleusercontent.com"
SECRET = "GOCSPX-segredo-de-teste-xyz"
CODE = "codigo-de-teste-abc123"
REFRESH = "refresh-token-de-teste"
results = []
token_requests = []


def check(name, ok, extra=""):
    results.append(ok)
    print(("OK  " if ok else "FAIL"), name, extra)


class TokenHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(length).decode())
        token_requests.append({k: v[0] for k, v in form.items()})
        if form.get("code", [""])[0].startswith("bad"):
            body = json.dumps({"error": "invalid_client"}).encode()
            self.send_response(400)
        else:
            body = json.dumps({
                "access_token": "access-token-de-teste",
                "token_type": "Bearer",
                "refresh_token": REFRESH,
                "expires_in": 3599,
            }).encode()
            self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


token_server = HTTPServer(("127.0.0.1", 18768), TokenHandler)
threading.Thread(target=token_server.serve_forever, daemon=True).start()

jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def req(path, data=None):
    r = urllib.request.Request(
        BASE + path,
        data=json.dumps(data).encode() if data is not None else None,
        headers={"Content-Type": "application/json"})
    try:
        with opener.open(r, timeout=15) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


shutil.rmtree(DATA, ignore_errors=True)
env = dict(os.environ, DATA_DIR=DATA, PORT="18767",
           GOOGLE_OAUTH_TOKEN_URL="http://127.0.0.1:18768/token")
proc = subprocess.Popen([sys.executable, APP], env=env,
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                        text=True)
responses = []
try:
    for _ in range(50):
        try:
            req("/api/auth/state")
            break
        except Exception:
            time.sleep(0.3)
    req("/api/auth/setup", {"password": "senha-de-teste-123"})

    code, body = req("/api/drive/oauth/start",
                     {"client_id": "curto", "client_secret": SECRET})
    responses.append(body)
    check("ID incompleto: mensagem amigável",
          code == 400 and ".apps.googleusercontent.com" in body, body)
    code, body = req("/api/drive/oauth/start",
                     {"client_id": SECRET, "client_secret": CLIENT_ID})
    responses.append(body)
    check("ID e chave trocados: avisa", code == 400 and "trocados" in body)
    code, body = req("/api/drive/oauth/start",
                     {"client_id": " " + CLIENT_ID + " ",
                      "client_secret": SECRET})
    responses.append(body)
    auth = json.loads(body).get("auth_url", "")
    params = urllib.parse.parse_qs(urllib.parse.urlparse(auth).query)
    check("link de autorização correto",
          code == 200
          and auth.startswith("https://accounts.google.com/o/oauth2/v2/auth?")
          and params.get("client_id") == [CLIENT_ID]
          and params.get("redirect_uri") == ["http://127.0.0.1:53682/"]
          and params.get("access_type") == ["offline"]
          and params.get("prompt") == ["consent"]
          and "drive" in params.get("scope", [""])[0]
          and bool(params.get("state", [""])[0]))
    state = params["state"][0]

    code, body = req("/api/drive/oauth/finish", {
        "client_id": CLIENT_ID, "client_secret": SECRET,
        "return_url": "http://127.0.0.1:53682/?error=access_denied"})
    responses.append(body)
    check("access_denied traduzido", code == 400 and "cancelada" in body)
    code, body = req("/api/drive/oauth/finish", {
        "client_id": CLIENT_ID, "client_secret": SECRET,
        "return_url": "http://127.0.0.1:53682/?state=velho&code=" + CODE})
    responses.append(body)
    check("state antigo recusado", code == 400 and "antiga" in body)
    code, body = req("/api/drive/oauth/finish", {
        "client_id": CLIENT_ID, "client_secret": SECRET,
        "return_url": "texto sem codigo nenhum aqui"})
    responses.append(body)
    check("texto sem código: orienta colar o endereço",
          code == 400 and "endereço inteiro" in body)

    # rclone.conf preexistente com outra seção + gdrive velho
    conf_path = os.path.join(DATA, "rclone.conf")
    with open(conf_path, "w") as f:
        f.write("[outro]\ntype = local\n\n[gdrive]\ntype = drive\n"
                "token = velho\n")

    code, body = req("/api/drive/oauth/finish", {
        "client_id": CLIENT_ID, "client_secret": SECRET,
        "return_url": "http://127.0.0.1:53682/?state=%s&code=%s"
                      % (state, CODE)})
    responses.append(body)
    check("concluir conexão pelo endereço colado",
          code == 200 and json.loads(body).get("ok") is True, body)
    sent = token_requests[-1]
    check("troca de token com os campos certos",
          sent.get("code") == CODE and sent.get("client_id") == CLIENT_ID
          and sent.get("client_secret") == SECRET
          and sent.get("redirect_uri") == "http://127.0.0.1:53682/"
          and sent.get("grant_type") == "authorization_code")
    conf = open(conf_path).read()
    check("rclone.conf gravado com remote e token",
          "[gdrive]" in conf and "type = drive" in conf
          and "scope = drive" in conf and REFRESH in conf
          and "token = velho" not in conf)
    check("outra seção do rclone.conf preservada", "[outro]" in conf)
    check("rclone.conf com permissão 600",
          stat.S_IMODE(os.stat(conf_path).st_mode) == 0o600)

    code, body = req("/api/drive/oauth/finish", {
        "client_id": CLIENT_ID, "client_secret": SECRET,
        "return_url": "bad-code-123456"})
    responses.append(body)
    check("invalid_client traduzido sem vazar segredo",
          code == 400 and "invalid_client" in body and SECRET not in body)

    code, html = req("/")
    check("aba Drive tem o assistente com links e passos",
          "assistente fácil" in html and "Autorizar no Google" in html
          and "console.cloud.google.com/projectcreate" in html
          and "apis/library/drive.googleapis.com" in html
          and "apis/credentials" in html
          and "erro de conexão" in html
          and "Opção avançada" in html)
    check("ajuda não manda mais usar terminal/rclone no PC",
          "rclone config" not in html)
    check("segredo/código/token fora das respostas",
          all(SECRET not in r and CODE not in r and REFRESH not in r
              for r in responses))
finally:
    proc.terminate()
    try:
        out, _ = proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate()
    token_server.shutdown()

check("segredo/código/token fora do log do servidor",
      SECRET not in out and CODE not in out and REFRESH not in out)
print("%d/%d passaram" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
