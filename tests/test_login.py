#!/usr/bin/env python3
"""Regressão v1.2: senha errada mostra "senha incorreta", não "login".

Confere (1) o servidor responde 401 com a mensagem certa e (2) o JS do
painel trata 401 de /api/auth/* como erro de senha, mantendo o fluxo de
sessão expirada para as outras rotas.
"""
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:18766"
DATA = "/tmp/camdata-login"
APP = os.path.join(os.path.dirname(__file__), "..", "app", "server.py")
results = []


def check(name, ok, extra=""):
    results.append(ok)
    print(("OK  " if ok else "FAIL"), name, extra)


def req(path, data=None):
    r = urllib.request.Request(
        BASE + path,
        data=json.dumps(data).encode() if data is not None else None,
        headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(r, timeout=10) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


shutil.rmtree(DATA, ignore_errors=True)
env = dict(os.environ, DATA_DIR=DATA, PORT="18766")
proc = subprocess.Popen([sys.executable, APP], env=env,
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                        text=True)
try:
    for _ in range(50):
        try:
            req("/api/auth/state")
            break
        except Exception:
            time.sleep(0.3)
    code, _ = req("/api/auth/setup", {"password": "senha-certa-123"})
    check("cria senha do painel", code == 200, str(code))
    code, body = req("/api/auth/login", {"password": "senha-errada-456"})
    check("senha errada: 401 com 'senha incorreta'",
          code == 401 and json.loads(body).get("error") == "senha incorreta",
          body.strip())
    code, _ = req("/api/auth/login", {"password": "senha-certa-123"})
    check("senha certa entra", code == 200, str(code))
    code, html = req("/")
    check("JS mostra mensagem do servidor no login",
          "path.startsWith('/api/auth/')" in html
          and "data.error||'senha incorreta'" in html)
    check("JS mantém fluxo de sessão expirada",
          "sessão expirada" in html and "showLogin()" in html)
    check("bug antigo removido (sem Error('login'))",
          "Error('login')" not in html)
finally:
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()

print("%d/%d passaram" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
