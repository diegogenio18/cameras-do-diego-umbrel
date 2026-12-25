#!/bin/sh
# Ajusta o dono da pasta de dados e roda o servidor como usuário comum.
# A pasta ${APP_DATA_DIR}/data do Umbrel pode nascer com dono diferente do
# uid 1000 do container; sem este ajuste o app morre com PermissionError
# ao criar /data/recordings na primeira instalação.
set -e
mkdir -p /data
if [ "$(id -u)" = "0" ]; then
  if [ "$(stat -c %u /data)" != "1000" ]; then
    chown -R cameras:cameras /data
  fi
  exec gosu cameras "$@"
fi
exec "$@"
