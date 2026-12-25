# Câmeras do Diego — app para o Umbrel (com ícone na tela inicial)

App próprio para as câmeras Yoosee de casa: foto e ao vivo leve, alerta de
pessoa, carro e animal com foto (quadradinho + nome do que foi detectado),
gravação de eventos e/ou 24 horas com liga/desliga por
câmera, limite de espaço, linha do tempo e envio dos alertas ao Google
Drive. Painel em português, na porta **8765** (a mesma que o APK do celular
usa). Este repositório é a **loja comunitária do Umbrel** do app: é ele que
faz o ícone aparecer na tela inicial do Umbrel.

> Nenhuma senha, IP ou dado das câmeras fica neste repositório — só código.
> Os dados moram no Umbrel, na pasta do app.

## Como funciona

- `app/server.py` + `Dockerfile` — o app em si.
- `.github/workflows/publicar-imagem.yml` — a cada envio para o GitHub, o
  GitHub Actions compila a imagem e publica em
  `ghcr.io/diegogenio18/cameras-do-diego:1.2.0` (amd64 + arm64).
- `umbrel-app-store.yml` — a loja ("Loja do Diego", id `diego`).
- `diego-cameras/` — o app na loja (id `diego-cameras`, começa com o id da
  loja, como o Umbrel exige): manifesto, compose apontando para a imagem do
  GHCR, `exports.sh` e `icon.png`.
- `migracao/` — plano e script para migrar da instalação manual atual para
  o app da loja sem perder dados. **Leia antes de instalar**, se você já usa
  a instalação manual.

O Umbrel não compila o app: ele baixa a imagem pronta do GHCR. Por isso a
imagem precisa estar **pública** (passo 3 abaixo).

## Passo a passo (uma vez só)

### 1. Criar o repositório no GitHub

1. Entre em https://github.com com a conta **diegogenio18**.
2. Clique em **New repository** (botão verde ou o `+` no topo).
3. Nome: `cameras-do-diego-umbrel`. Visibilidade: **Public**
   (a loja comunitária do Umbrel precisa ler o repositório).
4. Não marque nenhuma opção de inicialização (sem README, sem .gitignore).
5. Clique em **Create repository**.

### 2. Subir os arquivos

Na página do repositório recém-criado, clique em
**uploading an existing file** e arraste **todo o conteúdo** da pasta deste
pacote (não a pasta em si): `app/`, `diego-cameras/`, `migracao/`, `tests/`,
`.github/`, `Dockerfile`, `README.md`, `umbrel-app-store.yml` etc.
Confirme com **Commit changes**.

> Se a pasta `.github` não aparecer para arrastar (pasta oculta), suba o
> resto primeiro e depois crie o arquivo pelo botão
> **Add file → Create new file**, digitando o caminho
> `.github/workflows/publicar-imagem.yml` e colando o conteúdo.

### 3. Esperar a imagem e deixar o pacote público

1. Abra a aba **Actions** do repositório: o workflow
   "Publicar imagem no GHCR" roda sozinho e leva alguns minutos.
   Espere ficar verde (✓).
2. Abra o seu perfil no GitHub → aba **Packages** → pacote
   `cameras-do-diego` → **Package settings** (à direita).
3. Em **Danger Zone / Change visibility**, mude para **Public** e confirme.
   Sem isso o Umbrel não consegue baixar a imagem.

### 4. Adicionar a loja no Umbrel

1. No Umbrel, abra a **App Store**.
2. Clique nos **três pontos** (canto superior) → **Community App Stores**.
3. Cole o endereço do repositório:
   `https://github.com/diegogenio18/cameras-do-diego-umbrel`
4. Confirme. A **Loja do Diego** aparece na App Store com o app
   **Câmeras do Diego**.

### 5. Instalar — atenção à migração

Se você **já usa a instalação manual** (painel na porta 8765 com as câmeras
cadastradas), **não instale direto**: siga primeiro o
[`migracao/MIGRACAO.md`](migracao/MIGRACAO.md). Resumo: backup dos dados →
parar o app manual (libera a porta 8765) → instalar pela loja → copiar os
dados (banco + chave juntos) → conferir painel/câmeras/APK → só então
remover o manual. A porta continua 8765, então o APK do celular segue
funcionando com o mesmo endereço.

Instalação do zero (sem dados anteriores): App Store → Loja do Diego →
**Câmeras do Diego** → **Instalar**. O ícone aparece na tela inicial; na
primeira abertura o painel pede para criar a senha.

## Atualizar o app depois

1. Altere o código, suba a versão em `app/server.py` (`APP_VERSION`),
   `diego-cameras/umbrel-app.yml` e nas tags do workflow/compose.
2. Envie para o GitHub (push na `main`): o Actions publica a imagem nova.
3. No Umbrel, o app mostra atualização disponível na App Store; atualize
   por lá. Os dados ficam na pasta do app e não se perdem.

## Detecção pessoa/carro/animal (v1.4.0)

Movimento acorda a análise e o modelo leve **SSD MobileNet v1 COCO**
(300×300, OpenCV DNN, pesos em `app/models/` — fonte e licença Apache 2.0 em
`app/models/README-MODELO.md`) confirma o que é: pessoa; carro, moto, ônibus
ou caminhão; ou animal (cachorro, gato, pássaro, cavalo, ovelha, vaca,
elefante, urso, zebra, girafa). Por câmera: liga/desliga de cada tipo
(padrão: só pessoa) e confiança mínima (padrão 50%). A foto do alerta leva
quadradinho + nome, o clipe termina em `-pessoa`/`-carro`/`-animal`, a aba
Alertas filtra por tipo e a aba Google Drive escolhe quais tipos enviar
(padrão: só pessoa). Se o modelo faltar/falhar, o app volta a detectar só
pessoa (HOG antigo) e avisa no painel, sem quebrar.

## Testes

```bash
python3 tests/test_login.py        # senha errada mostra "senha incorreta"
python3 tests/test_rediscovery.py  # achar a câmera se o IP mudar
python3 tests/test_v140.py         # pessoa/carro/animal: modelo real, migração, Drive
python3 tests/test_app.py          # painel, gravação, eventos (precisa de ffmpeg e /tmp/test-cam.mp4)
```
