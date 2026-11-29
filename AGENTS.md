# AGENTS.md — Guia de Engenharia e Arquitetura para Agentes de IA (`arkhos`)

Este documento é a **fonte de verdade operacional** para qualquer agente principal ou subagente que atue neste repositório. Sempre leia e siga estas diretrizes antes de explorar, planejar, criar ou modificar código e infraestrutura.

---

## 1. Contexto do Projeto

O **`arkhos`** (**Arkhos**) é um microserviço backend open-source em **Go (Golang)** que centraliza, protege e abstrai o armazenamento de arquivos multi-cloud com Envelope Encryption e URLs assinadas.
- **Documentação de Referência Obrigatória:**
  - [docs/PRD.md](file:///Users/zarathon/Devel/arkhos/docs/PRD.md) — Requisitos funcionais orientados pelas 5 Jornadas Evolutivas, contratos de API, esquema do PostgreSQL e delta entre clouds.
  - [docs/PLANO_IMPLEMENTACAO.md](file:///Users/zarathon/Devel/arkhos/docs/PLANO_IMPLEMENTACAO.md) — Plano executável passo a passo por jornada, tarefas TDD, ondas de paralelismo e Definition of Done (DoD).
  - [docs/GLOSSARIO.md](file:///Users/zarathon/Devel/arkhos/docs/GLOSSARIO.md) — Glossário didático de conceitos arquiteturais e dicionário completo de siglas para contribuidores Open Source.
  - [docs/ANALISE_MERCADO_E_ARQUITETURA.md](file:///Users/zarathon/Devel/arkhos/docs/ANALISE_MERCADO_E_ARQUITETURA.md) — Referências de criptografia, padrões de engenharia e benchmarks do mercado.

---

## 2. Mapa de Diretórios e Responsabilidades (Regra Estrita)

Nunca crie arquivos fora de seus diretórios designados:

```text
arkhos/
├── AGENTS.md            # Este guia de engenharia para agentes e subagentes
├── CODE_OF_CONDUCT.md   # Código de Conduta Open Source (Contributor Covenant v2.1)
├── CONTRIBUTING.md      # Guia de contribuição, setup local, TDD e invariantes arquiteturais
├── LICENSE              # Licença Apache 2.0
├── NOTICE               # Aviso de atribuição Apache 2.0
├── README.md            # Visão geral do projeto, quickstart e índice de documentação
├── SECURITY.md          # Política de segurança e divulgação responsável de vulnerabilidades
├── .github/             # Workflows de CI/CD, Dependabot, CODEOWNERS e templates de Issue/PR
├── docs/                # Documentação de arquitetura, PRD, ADRs e especificações OpenAPI
│   ├── PRD.md
│   └── ANALISE_MERCADO_E_ARQUITETURA.md
├── iac/                 # Infraestrutura como Código e Ambiente Local
│   ├── docker-compose.yml (PostgreSQL, MinIO/S3, fake-gcs-server, Azurite)
│   └── ...              # Scripts de bootstrap de buckets, OpenTofu (tofu), K8s, Dockerfiles
├── src/                 # Código-fonte exclusivo da aplicação Go (Módulo Go: github.com/zarathon/arkhos)
│   ├── go.mod / go.sum
│   ├── cmd/
│   │   ├── arkhos/      # Entrypoint principal do servidor HTTP + Background Workers
│   │   └── arkhosctl/   # CLI administrativo do Arkhos
│   ├── internal/        # Código privado do domínio (api, auth, config, crypto, kms, domain, repository, service, storage, worker)
│   ├── pkg/             # Pacotes exportáveis / SDK cliente Go (arkhos-sdk)
│   └── migrations/      # Migrations SQL do PostgreSQL
├── sdks/                # SDKs clientes multi-linguagem oficiais do Arkhos
│   ├── node/            # SDK Node.js / TypeScript (@arkhos/sdk)
│   ├── java-kotlin/     # SDK Java 11+ & Kotlin (io.arkhos:arkhos-sdk)
│   └── rust/            # SDK Rust (arkhos-sdk crate)
└── dist/                # Binários compilados e artefatos de build (ex: dist/arkhos, dist/arkhosctl)
```

> **REGRA DE OURO DE PATHS:**
> - O `go.mod` deve residir dentro de `src/go.mod` (módulo `github.com/zarathon/arkhos` ou `arkhos`). Todos os comandos `go build`, `go test`, `go vet` devem ser executados a partir de `src/` (ou apontando para `src/`).
> - Todo binário compilado (`go build -o ...`) deve ter como destino a pasta `dist/` (ex: `dist/arkhos`).
> - Todo arquivo de container, emulador de cloud ou banco local (`docker-compose.yml`, scripts de init) deve ficar em `iac/`.

---

## 3. Invariantes Arquiteturais (Não Negociáveis)

Qualquer agente implementando features no `src/` deve respeitar estes 6 pilares:

### 3.1. Streaming em Memória Constante ($O(1)$ RAM)
- **PROIBIDO** usar `io.ReadAll(r)` ou carregar o payload completo de um arquivo de upload/download na memória RAM ou em arquivos temporários em disco sem criptografia.
- Todo upload e download via File Vault deve operar em **stream** (`io.Reader` / `io.Writer`) processando blocos fixos (padrão: chunks de `4 MB`) com reutilização de buffers quando aplicável.
- Durante o stream de upload, o cálculo de `SHA-256` (`io.TeeReader` / `hash.Hash`) e a detecção de MIME Type (*Magic Bytes* nos primeiros `512 bytes`) devem acontecer *on-the-fly*.

### 3.2. Server-Side Envelope Encryption (Chunked AEAD)
- Algoritmo padrão: **`AES-256-GCM`** em chunks enumerados.
- Cada arquivo possui uma **`DEK` (Data Encryption Key)** única de 32 bytes (256 bits) gerada via `crypto/rand`.
- **Prevenção contra Reordenação e Truncamento de Chunks:**
  - O `Nonce` (12 bytes) de cada chunk nunca deve ser repetido. Use um prefixo aleatório de 7 bytes por arquivo + `uint32` big-endian (4 bytes) indicando o índice sequencial do chunk (`0, 1, 2...`) + `1 byte` de flag (`0x00` para chunk intermediário, `0x01` para o último chunk do arquivo).
  - Passe o índice do chunk e metadados essenciais como **AAD (Additional Authenticated Data)** no `gcm.Seal` / `gcm.Open`.
- Ao finalizar a operação em memória, limpe (zero-out) os slices contendo `plaintextDEK` e `plaintextKEK`.
- **Suporte a HTTP Range Requests:** Ao receber `Range: bytes=start-end`, calcule quais chunks criptografados cobrem o intervalo, busque apenas esses bytes no Cloud Storage, descriptografe os chunks correspondentes e retorne o slice exato com status `206 Partial Content`.

### 3.3. Interface Híbrida de KMS (`KMSProvider`)
- A `DEK` de cada arquivo é criptografada pela **`KEK` (Key Encryption Key)** exclusiva do Cliente (`clients.encrypted_kek`).
- A `KEK` do cliente é protegida através da interface `kms.KMSProvider`:
  - **`INTERNAL_MASTER_KEY` (Padrão Dia 1):** Deriva chaves via `HKDF-SHA256` a partir da `VAULT_MASTER_KEY` do ambiente e usa `AES-256-GCM` vinculando o `client_id` como `AAD`.
  - Arquitetura aberta para plugar `AWS_KMS`, `GCP_KMS` e `AZURE_KEYVAULT` por cliente, com cache seguro em memória (com TTL) para evitar chamadas excessivas de rede.

### 3.4. Modelo Multi-Cliente: "1 Big Bucket por Cliente + Divisão Livre"
- Cada cliente cadastrado na tabela `clients` possui um `cloud_provider` (`AWS_S3`, `GCP_GCS`, `AZURE_BLOB`, `LOCAL_DISK`) e um `bucket_name` (**Big Bucket**).
- Dentro desse Big Bucket, o cliente organiza arquivos livremente passando um `logical_path` (ex: `financeiro/2026/11/nf-123.pdf`).
- **Segurança de Path:** Sempre sanitize `logical_path` (bloqueie `..`, caminhos vazios, caracteres de controle ou barras duplicadas) antes de compor a chave do objeto no storage.

### 3.5. Paridade Multi-Cloud (AWS S3, GCP GCS, Azure Blob) e URLs Assinadas
- A interface `storage.Provider` deve abstrair as diferenças entre **AWS S3**, **Google Cloud Storage** e **Azure Blob Storage**.
- **Equalização do Delta de Upload Assinado:**
  - Sempre retorne um mapa `required_headers` na geração de `presign-upload`.
  - No **Azure Blob Storage**, inclua obrigatoriamente `"x-ms-blob-type": "BlockBlob"` em `required_headers`.
  - No callback de confirmação (`POST /v1/files/{id}/confirm`) e no Worker de Reconciliação, execute `Stat/HeadObject/GetProperties` na cloud para validar:
    1. Se o objeto realmente existe;
    2. Se foi submetido dentro da janela de prazo (`upload_expires_at`);
    3. Se o `size_bytes` real na cloud bate com o tamanho autorizado (deletando o objeto imediatamente caso viole a política!).

### 3.6. Autenticação Dual (API Key + JWT) e Auditoria Imutável
- O middleware de autenticação deve aceitar tanto **API Keys** do cliente (verificadas por hash `SHA-256` e validadas contra `scopes` e `allowed_path_prefixes`) quanto **Tokens JWT** (validados contra a configuração `jwt_config` do cliente).
- Toda operação sensível deve registrar um evento na tabela `audit_logs` mantendo o encadeamento criptográfico (`entry_hash = SHA256(prev_hash + payload)`).

---

## 4. Padrões de Código Go (Code Style & Tooling)

1. **100% English Codebase (Regra Estrita):** Todo código escrito (nomes de pacotes, structs, interfaces, funções, variáveis, constantes, comentários, docstrings, mensagens de erro, mensagens de log, schemas SQL, migrations e scripts de IaC) **DEVE ser escrito exclusivamente em inglês**.
2. **Idiomatic Go:** Siga os padrões da standard library, *Effective Go* e trate todos os erros explicitamente com contexto (`fmt.Errorf("doing X: %w", err)`). Nunca ignore erros com `_` em operações de I/O, banco ou criptografia.
3. **Logs e Observabilidade:** Use exclusivamente `log/slog` (structured logging JSON). Nunca logue chaves (`DEK`, `KEK`, `MasterKey`, `API Key` em texto claro ou URLs assinadas completas com token em logs públicos).
4. **Testabilidade:**
   - Todo pacote crítico (`internal/crypto`, `internal/kms`, `internal/storage`, `internal/service`) deve ter testes unitários (`*_test.go`) cobrindo casos felizes, arquivos multi-chunk, adulteração de bytes (esperando erro de autenticação GCM), `Range` requests e expiração de prazo.
5. **Verificação antes de concluir qualquer tarefa:**
   ```bash
   cd /Users/zarathon/Devel/arkhos/src && go vet ./... && go test -race ./...
   ```

---

## 5. Diretrizes de Orquestração para Subagentes

Quando o agente coordenador delegar tarefas para subagentes (ou workers paralelos), siga esta divisão clara de domínios para evitar conflitos de edição de arquivos:

| Papel do Subagente | Escopo de Diretórios | Responsabilidade Principal |
| :--- | :--- | :--- |
| **Infra & DB Agent** | `iac/`, `src/migrations/`, `src/internal/config/` | `docker-compose.yml` (Postgres, MinIO, Azurite, fake-gcs-server), OpenTofu (`tofu`), migrations SQL e setup de ambiente. |
| **Crypto & KMS Agent** | `src/internal/crypto/`, `src/internal/kms/` | Motor de stream `AES-256-GCM` chunked, cálculo de `SHA-256` on-the-fly, cálculo de offsets para `HTTP Range`, e `KMSProvider` (`INTERNAL_MASTER_KEY` + cache). |
| **Multi-Cloud Storage Agent** | `src/internal/storage/` | Interface `StorageProvider` e adaptadores para **AWS S3**, **GCP Cloud Storage**, **Azure Blob Storage** e **Local Disk** (incluindo Pre-signed URLs e `Stat/Head`). |
| **Domain, Repo & Auth Agent** | `src/internal/domain/`, `src/internal/repository/`, `src/internal/auth/` | Entidades, queries PostgreSQL (`pgx`), cadastro de clientes, autenticação Dual (API Key + JWT), e Audit Log hash-chained. |
| **API & Worker Agent** | `src/internal/api/`, `src/internal/service/`, `src/internal/worker/`, `src/cmd/` | Handlers HTTP REST, orquestração de upload/download/presign/confirm, Worker de reconciliação de prazos e binário principal em `dist/`. |

### Regras para Subagentes:
1. **Leia antes de codar:** Todo subagente deve ler este `AGENTS.md` e o `docs/PRD.md` ao iniciar.
2. **Contratos primeiro:** Se dois subagentes trabalham em paralelo, as interfaces em `src/internal/domain/` (ou nos pacotes base) devem ser definidas e acordadas primeiro.
3. **Não quebre o build:** Nenhum subagente deve encerrar sua tarefa sem rodar `go build` e `go test` nos pacotes que alterou.




## Principles for Coding Tasks

Strictly follow  KISS principle, both in code and communication.

- **Code:** Implement only what the current problem requires. Choose the simplest solution that works. No abstractions, configurations, or generalizations "for the future".
- **TDD:** First write the test and see it fail. Then write the minimum implementation to make it pass.
- **Communication:** Short and direct responses. No options that won't be pursued and no unrequested explanations.
- **Language:** All code and comments must be in English.
- **Design:** Low coupling, high cohesion, and software always divided into layers (domain, controller, service, repository, config).
- **Docs:** All documents live in the docs folder; create and update what is there.

## Tests

- **Unit:** Mandatory for all code involving business logic.
- **Integration:** Mandatory for every API.
- **End-to-end:** When finishing a feature, update the Postman collection; if it doesn't exist, create it.