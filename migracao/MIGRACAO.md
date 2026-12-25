# Migração: instalação manual → app da loja do Umbrel (com ícone)

Objetivo: o **Câmeras do Diego** passar a aparecer com ícone na tela inicial
do Umbrel, **sem perder** câmeras cadastradas, senha do painel, configurações,
gravações nem o envio ao Google Drive — e sem quebrar o APK do celular.

## Por que a porta continua 8765

O APK do celular conecta no painel pela porta **8765**. O app da loja mantém
a mesma porta de propósito, então depois da migração o APK continua
funcionando com o mesmo endereço, sem reconfigurar nada.

Consequência: a instalação manual e a da loja **não podem rodar ao mesmo
tempo** (as duas querem a porta 8765). Por isso a ordem abaixo para o app
manual antes de instalar o da loja. Os dados não se perdem ao parar: eles
ficam no volume Docker da instalação manual até a cópia.

## O que precisa migrar junto (importante)

Tudo que está no volume de dados atual, **junto**:

- `cameras.db` — câmeras, configurações, senha do painel (hash), eventos;
- `.key` — chave local que cifra as senhas das câmeras. **Banco sem essa
  chave = senhas das câmeras ilegíveis.** Nunca copie um sem o outro;
- `rclone.conf` — configuração do Google Drive, se já tiver sido feita;
- `recordings/`, `events/`, `snapshots/` — gravações e fotos dos alertas.

Destino: a pasta de dados do app da loja no Umbrel,
`~/umbrel/app-data/diego-cameras/data/` (é o `${APP_DATA_DIR}/data` do
`docker-compose.yml` da loja, montado como `/data` no container).

## Passo a passo

Pré-requisitos: repositório no GitHub publicado, imagem no GHCR pública e
loja comunitária adicionada no Umbrel (ver `README.md` na raiz).

1. **Backup primeiro.** No Terminal do umbrelOS:
   `sudo bash migrar-para-loja.sh backup`
   Confira que o arquivo `dados-cameras.tar.gz` foi criado e tem tamanho
   compatível com as gravações. Não avance sem backup.
2. **Parar o app manual** (libera a porta 8765; dados ficam no volume):
   `sudo bash migrar-para-loja.sh parar`
   A partir daqui o painel e o APK ficam fora do ar até o passo 5 — faça a
   migração de uma vez, sem deixar pela metade.
3. **Instalar pela loja.** No Umbrel: App Store → loja "Loja do Diego" →
   **Câmeras do Diego** → Instalar. O ícone aparece na tela inicial.
   Na primeira abertura ele cria um banco vazio e pediria senha nova —
   **não crie senha nem cadastre nada**: os dados reais entram no passo 4.
4. **Copiar os dados.** Pare o app da loja pela tela do Umbrel (botão de
   parar no app) e rode:
   `sudo bash migrar-para-loja.sh copiar`
   O script exige o backup do passo 1, limpa só o conteúdo vazio inicial da
   pasta da loja e copia banco + chave + rclone + gravações, ajustando o
   dono dos arquivos para o usuário do container (uid 1000).
5. **Reiniciar e conferir.** Inicie o app pela tela do Umbrel e confira:
   - painel abre em `http://umbrel.local:8765` (ou pelo Tailscale) e aceita
     a **mesma senha do painel de antes**;
   - as 5 câmeras aparecem cadastradas, foto de teste e ao vivo funcionam;
   - alertas/gravações antigos estão na linha do tempo;
   - o **APK do celular conecta sem mudar o endereço** e a notificação chega;
   - versão no topo do painel: **v1.2.0**.
   Rode também `sudo bash migrar-para-loja.sh conferir`.
6. **Só então remover o manual:**
   `sudo bash migrar-para-loja.sh remover`
   Remove o container manual e a pasta `~/cameras-do-diego`. O volume de
   dados antigo e o backup **não** são apagados pelo script: guarde os dois
   por alguns dias de uso normal antes de apagar, se quiser.

## Se algo der errado (voltar atrás)

- Antes do passo 6, a instalação manual está intacta: pare/desinstale o app
  da loja pela tela do Umbrel e suba o manual de novo
  (`sudo docker start cameras-do-diego`, ou o instalador de sempre).
- Se os dados da pasta da loja ficarem ruins, restaure o backup nela com o
  app parado: extraia `dados-cameras.tar.gz` dentro de
  `~/umbrel/app-data/diego-cameras/data/` e ajuste o dono para uid 1000.
- Nunca rode a etapa `remover` sem ter conferido painel + câmeras + APK.

## Observações

- O script é **revisável**: cada etapa pede confirmação e nada é apagado
  além do conteúdo vazio inicial da pasta da loja (passo 4) e, na etapa
  final, do container/pasta manuais.
- A senha do painel e as senhas das câmeras **não** vão para o GitHub em
  nenhum momento: o repositório só tem código; os dados ficam no Umbrel.
