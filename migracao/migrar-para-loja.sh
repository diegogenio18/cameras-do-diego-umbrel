#!/usr/bin/env bash
# Migração segura do "Câmeras do Diego": instalação manual -> loja do Umbrel.
#
# NÃO rode este script sem ler o MIGRACAO.md ao lado. Ele NÃO apaga nada
# sozinho: cada etapa pede confirmação e a remoção da instalação manual é
# uma etapa separada, só para depois de conferir que está tudo funcionando.
#
# Uso (no Terminal do umbrelOS, com sudo):
#   sudo bash migrar-para-loja.sh backup     # 1. backup completo dos dados
#   sudo bash migrar-para-loja.sh parar      # 2. para o app manual (libera a porta 8765)
#   #    3. instale o app pela loja comunitária no Umbrel (ícone aparece)
#   sudo bash migrar-para-loja.sh copiar     # 4. copia os dados para a pasta do app da loja
#   #    5. reinicie o app pela tela do Umbrel e confira painel + APK
#   sudo bash migrar-para-loja.sh conferir   # 6. confere banco + chave no lugar novo
#   sudo bash migrar-para-loja.sh remover    # 7. SÓ depois de conferir: remove o manual
set -euo pipefail

APP_ID="diego-cameras"
CONTAINER_MANUAL="cameras-do-diego"
PASTA_MANUAL="/home/umbrel/cameras-do-diego"
PASTA_LOJA="/home/umbrel/umbrel/app-data/${APP_ID}/data"
BACKUP_DIR="/home/umbrel/backup-cameras-$(date +%Y%m%d-%H%M%S)"

confirmar() {
  read -r -p "$1 [s/N] " resp
  case "$resp" in s|S|sim|SIM) ;; *) echo "Cancelado, nada foi feito."; exit 1;; esac
}

volume_manual() {
  # Acha o volume de dados da instalação manual (nome pode ter prefixo do
  # projeto do compose, ex.: cameras-do-diego_cameras_diego_data).
  docker volume ls --format '{{.Name}}' | grep -E 'cameras_diego_data$' | head -n1
}

[ "$(id -u)" -eq 0 ] || { echo "Rode com sudo: sudo bash $0 ${1:-}"; exit 1; }
VOL="$(volume_manual || true)"

case "${1:-}" in
  backup)
    [ -n "$VOL" ] || { echo "Volume de dados manual não encontrado."; exit 1; }
    echo "Volume atual: $VOL"
    confirmar "Fazer backup completo desse volume em $BACKUP_DIR?"
    mkdir -p "$BACKUP_DIR"
    # Usa a própria imagem do app (já existe no Umbrel) só para o tar.
    # Leva TUDO junto: cameras.db + .key (chave que cifra as senhas das
    # câmeras) + rclone.conf + gravações/eventos. Banco sem a chave não
    # serve: as senhas das câmeras ficariam ilegíveis.
    docker run --rm -v "$VOL":/data:ro -v "$BACKUP_DIR":/backup \
      --entrypoint tar cameras-do-diego:1.1.0 \
      -czf /backup/dados-cameras.tar.gz -C /data .
    ls -lh "$BACKUP_DIR/dados-cameras.tar.gz"
    echo "Backup pronto. Guarde esse arquivo até a migração terminar e ser conferida."
    ;;
  parar)
    echo "Isso para o app manual e libera a porta 8765 para o app da loja."
    echo "Os dados NÃO são apagados (ficam no volume $VOL)."
    confirmar "Parar o container manual '$CONTAINER_MANUAL'?"
    docker stop "$CONTAINER_MANUAL" || true
    docker update --restart=no "$CONTAINER_MANUAL" || true
    echo "Parado. Agora instale o app pela loja comunitária no Umbrel."
    ;;
  copiar)
    [ -n "$VOL" ] || { echo "Volume de dados manual não encontrado."; exit 1; }
    [ -d "$PASTA_LOJA" ] || { echo "Pasta do app da loja não existe ainda: $PASTA_LOJA"; echo "Instale o app pela loja primeiro."; exit 1; }
    echo "Origem (volume manual): $VOL"
    echo "Destino (app da loja):  $PASTA_LOJA"
    echo "Antes de copiar, pare o app da loja pela tela do Umbrel (ou ele"
    echo "pode estar usando o banco vazio que criou na instalação)."
    confirmar "Copiar banco, chave, rclone.conf e gravações para a pasta da loja?"
    # Limpa só o conteúdo inicial vazio criado pela instalação da loja,
    # depois de confirmar que o backup existe.
    ls /home/umbrel/backup-cameras-*/dados-cameras.tar.gz >/dev/null 2>&1 \
      || { echo "Backup não encontrado em /home/umbrel/backup-cameras-*. Rode a etapa 'backup' antes."; exit 1; }
    rm -rf "${PASTA_LOJA:?}/"* "${PASTA_LOJA:?}/".key 2>/dev/null || true
    docker run --rm -v "$VOL":/origem:ro -v "$PASTA_LOJA":/destino \
      --entrypoint sh cameras-do-diego:1.1.0 \
      -c 'cp -a /origem/. /destino/ && chown -R 1000:1000 /destino'
    echo "Cópia feita. Reinicie o app pela tela do Umbrel e confira:"
    echo "  - painel abre na porta 8765 e pede a MESMA senha de antes"
    echo "  - as 5 câmeras aparecem cadastradas, foto e ao vivo funcionam"
    echo "  - o APK do celular conecta sem mudar o endereço"
    ;;
  conferir)
    echo "Conferindo $PASTA_LOJA ..."
    for f in cameras.db .key; do
      if [ -s "$PASTA_LOJA/$f" ]; then echo "OK   $f presente"; else echo "FALTA $f  <-- NÃO remova a instalação manual"; fi
    done
    du -sh "$PASTA_LOJA" 2>/dev/null || true
    docker ps --format '{{.Names}}  {{.Status}}' | grep -i camera || true
    ;;
  remover)
    echo "ÚLTIMA etapa: remove o container manual e a pasta $PASTA_MANUAL."
    echo "O volume de dados ($VOL) e o backup NÃO são apagados por este script."
    echo "Só continue se o app da loja já foi conferido (painel, câmeras, APK)."
    confirmar "O app da loja está funcionando e conferido?"
    confirmar "Remover mesmo a instalação manual?"
    docker rm -f "$CONTAINER_MANUAL" || true
    rm -rf "$PASTA_MANUAL"
    echo "Manual removido. O volume $VOL ficou como reserva;"
    echo "apague-o só depois de alguns dias de uso normal, se quiser:"
    echo "  sudo docker volume rm $VOL"
    ;;
  *)
    sed -n '2,20p' "$0"
    exit 1
    ;;
esac
