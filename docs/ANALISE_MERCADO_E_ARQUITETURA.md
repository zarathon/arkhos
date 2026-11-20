# Análise de Mercado e Arquitetura: Backend para File Vault (Cofre de Arquivos)

> **Objetivo deste Documento:** Mapear o ecossistema atual de soluções comerciais (pagas) e Open Source para **Cofres de Arquivos (File Vaults)**, analisando o que fazem, como funcionam sob o capô (arquitetura e criptografia), design de APIs, estrutura de custos e os requisitos técnicos essenciais para implementarmos nossa própria solução backend.

---

## 1. O que é um "File Vault" (e como ele difere de um Storage comum)?

Diferente de um armazenamento em nuvem tradicional (como um bucket AWS S3 padrão, Dropbox ou Google Drive básico), um **File Vault** tem como premissa central a **confidencialidade criptográfica, governança estrita de acesso, imutabilidade de auditoria e ciclo de vida controlado**.

Ao analisar o mercado, um File Vault geralmente se posiciona em um (ou numa combinação) dos três modelos arquiteturais abaixo:

1. **Zero-Knowledge / Client-Side Encryption (E2EE):** O servidor atua como um "armazém cego" (*blind storage*). Os arquivos, nomes de arquivos e metadados sensíveis são criptografados na ponta (SDK, CLI ou Browser) antes do upload. O backend nunca vê o texto plano (*plaintext*) nem possui a chave de descriptografia.
2. **Envelope Encryption / Server-Side Vault (KMS-Backed):** O cliente envia o arquivo via canal seguro (TLS 1.3 / mTLS) para a API do Vault. O backend gera uma chave única por arquivo (**DEK** - *Data Encryption Key*), criptografa o arquivo em stream, e criptografa a DEK com uma chave mestra (**KEK** - *Key Encryption Key*) isolada em um KMS/HSM (como HashiCorp Vault, AWS KMS ou chave por Tenant).
3. **Compliance & Data Privacy Vault (Tokenização & Governança):** Focado em documentos críticos (PII, PHI, contratos financeiros, PCI). Ao enviar um documento, o backend retorna um `token` ou `document_id`, aplica políticas estritas de RBAC/ABAC, retenção legal (*WORM - Write Once, Read Many*), links efêmeros, varredura de malware e trilha de auditoria à prova de adulteração.

---

## 2. Sondagem do Mercado Pago (Soluções Comerciais)

O mercado comercial divide-se em três subcategorias principais: **APIs de Data Privacy/Compliance B2B**, **Plataformas Enterprise de Gestão de Conteúdo Seguro**, e **Cofres Zero-Knowledge com SDK/API**.

### 2.1. APIs B2B de Data Privacy & Tokenização (Developer-First)
Focadas em empresas (Fintechs, Healthtechs, SaaS) que precisam guardar documentos sensíveis (identidades, contratos, laudos médicos) fora do escopo de seus bancos de dados principais para cumprir LGPD, GDPR, HIPAA e PCI-DSS.

| Solução | O que faz | Como faz (Arquitetura & API) | Modelo de Custos |
| :--- | :--- | :--- | :--- |
| **Skyflow** | Data Privacy Vault via API para dados estruturados (PII/PCI) e arquivos não estruturados (documentos, imagens, PDFs). | **Isolamento por Vault:** Usa criptografia polimórfica e Envelope Encryption. A API REST/gRPC permite upload direto para o cofre retornando um *token* determinístico ou aleatório. Possui motor de políticas (Zero-Trust) e *redaction* automático para IA/LLMs. | **Baseado em Volume / Data Subjects:** Não cobra por chamada de API para incentivar o uso, mas sim pelo volume de registros/arquivos protegidos. Contratos Enterprise costumam iniciar na faixa de **$2.000 a $5.000+/mês** (possui tier de Sandbox gratuito). |
| **Very Good Security (VGS)** | Plataforma "Zero Data" focada em redução de escopo de compliance (PCI/PII) e cofre de arquivos/payloads. | **Reverse/Forward Proxy:** Em vez de o cliente chamar seu backend diretamente, o tráfego passa pelo proxy da VGS. O proxy intercepta o arquivo/dado sensível no voo, armazena no Vault criptografado e entrega apenas um alias/token ao seu backend. | **Custom / Enterprise:** Planos baseados em throughput e módulos de compliance. Historicamente possui planos iniciais em torno de **$1.000+/mês** escalando conforme volume de tráfego e proxies. |
| **Evervault** | Infraestrutura de criptografia e processamento seguro para desenvolvedores. | **Encryption Engine + Enclaves:** Oferece APIs, SDKs e um proxy (*Relay*) que criptografa payloads e arquivos com AES-256-GCM. Permite processar arquivos sensíveis dentro de *Secure Enclaves* (AWS Nitro) sem expor os dados ao servidor host. | **Base + Uso:** Plano plataforma inicia em **$995/mês + uso** (computação em enclave e tráfego). Possui tier gratuito para testes/desenvolvimento. |
| **Virtru** | Proteção de dados ponta-a-ponta (arquivos e e-mails) centrada no padrão aberto **TDF** (*Trusted Data Format*). | **Object-Level Protection (TDF):** Cada arquivo é empacotado em um container criptográfico `.tdf`. As chaves ficam em um servidor de controle de acesso separado (KAS) via API HTTP/gRPC. Permite revogar acesso a um arquivo mesmo depois que ele foi baixado! | **Por Usuário / Tier Enterprise:** Planos SaaS iniciam em **~$119/mês** (Starter, 5 usuários) e **$219/mês** (Business). O acesso pesado às APIs/SDKs TDF e Audit API exige plano **Enterprise** sob consulta. |

### 2.2. Cofres Zero-Knowledge & Cloud Storage com API/SDK
Focados em armazenamento criptografado de arquivos em larga escala, compartilhamento seguro e sincronização.

| Solução | O que faz | Como faz (Arquitetura & API) | Modelo de Custos |
| :--- | :--- | :--- | :--- |
| **Tresorit** | Cofre corporativo Zero-Knowledge E2EE com foco em compliance suíço/europeu e compartilhamento seguro (Data Rooms). | **Client-Side Crypto:** Chaves geradas no cliente (AES-256 + RSA/ECC). Nomes de arquivos e árvore de diretórios são criptografados. Oferece CLI e API Enterprise para automação, provisionamento e integração de fluxos de documentos. | **Por Assento (Seat):** Planos Business de **$15 a $25 / usuário / mês** (com 1 TB a 4 TB por usuário). API corporativa disponível nos planos Enterprise. |
| **MEGA (S4 / Pro)** | Armazenamento Zero-Knowledge em nuvem e Object Storage compatível com S3. | **SDK C++ / REST / MEGAcmd:** O SDK oficial realiza chunking e criptografia AES-128/256 no cliente antes de enviar aos nós de armazenamento. Verifica integridade via MACs por bloco. | **Muito competitivo por TB:** Planos Pro Flexi a partir de **~$16.45/mês** (3 TB inclusos, ~**$3.84 por TB** adicional). |
| **Box Platform (c/ Box Shield & EKM)** | Plataforma Enterprise de gestão de documentos e API de conteúdo para aplicações. | **APIs RESTful ricas + Enterprise Key Management (EKM):** Não é zero-knowledge puro (pois gera previews e indexa texto no servidor), mas permite que o cliente controle as chaves raiz em seu próprio AWS KMS/HSM. | **API Calls + Storage + Seats:** Planos Platform cobrados por chamadas de API, largura de banda e armazenamento (contratos corporativos a partir de centenas a milhares de dólares mensais). |

### 2.3. Infraestrutura "Do-It-Yourself" (IaaS Storage + KMS)
Muitas soluções de mercado constroem o backend do File Vault sobre provedores de Object Storage baratos:
* **Cloudflare R2:** **$0.015 / GB / mês ($15/TB)** e **$0 de custo de Egress (download)**. Ideal para APIs de File Vault com alto volume de downloads.
* **Backblaze B2:** **$6.00 a $6.95 / TB / mês**, com egress gratuito até 3x o volume armazenado.
* **AWS S3 + AWS KMS:** **~$23 / TB / mês** + **$0.09/GB de egress** + **$1/mês por chave KMS** (mais ~$0.03 por 10.000 requisições ao KMS).

---

## 3. Sondagem de Opções Open Source (Self-Hosted)

O ecossistema Open Source oferece excelentes referências arquiteturais — algumas prontas para uso, outras ideais para estudar o código-fonte e padrões de engenharia.

| Projeto | Stack Tecnológica | O que faz & Arquitetura | Como funciona a Criptografia & API | Licença |
| :--- | :--- | :--- | :--- | :--- |
| **Ente (`ente-io/ente`)** | **Backend:** Go (*Museum*)<br>**DB:** PostgreSQL<br>**Storage:** S3 / MinIO | Plataforma Zero-Knowledge E2EE originalmente criada para fotos/vídeos e expandida para arquivos/autenticação. Arquitetura extremamente limpa e moderna. | **Crypto:** `Argon2id` para derivar chave mestra, `XChaCha20-Poly1305` para arquivos e metadados, `X25519` para compartilhamento entre usuários.<br>**API:** O backend Go (*Museum*) gerencia autenticação, quotas e metadados criptografados, emitindo **Pre-signed URLs** para upload/download direto no S3. | AGPL-3.0 |
| **Hoodik (`hudikhq/hoodik`)** | **Backend:** Rust (Actix-web)<br>**Frontend:** Vue 3<br>**DB:** PostgreSQL / SQLite | Servidor leve de armazenamento em nuvem E2EE self-hosted, focado em velocidade e segurança pós-quântica. | **Crypto:** Usa `AEGIS-128L` para dados em chunks e criptografia híbrida resistente a computadores quânticos (`X25519 + ML-KEM-768`) para wrapping de chaves. Implementa *search tokens* seguros para buscar arquivos sem expor o nome em texto plano ao servidor! | MIT / Apache (Open Source) |
| **Seafile (`haiwen/seafile-server`)** | **Core:** C / Go / Python<br>**DB:** MySQL/MariaDB<br>**Storage:** Blocos / S3 | Sistema de armazenamento e sincronização de alta performance com suporte a "Bibliotecas Criptografadas" (Encrypted Libraries). | **Crypto:** Divide arquivos em blocos de tamanho variável (*Content-Defined Chunking* para deduplicação). Usa `PBKDF2-SHA256` / `Argon2` e `AES-256-CBC/GCM`.<br>**API:** REST API v2.1 completa para gerenciar repositórios, blocos, links de upload/download e permissões. | GPLv2 / Edição Comunitária |
| **YeetFile (`benbusby/yeetfile`)** | **Backend:** Go / Docker<br>**DB:** PostgreSQL<br>**Storage:** Local / S3 / B2 | Cofre Zero-Knowledge self-hosted para envio seguro de arquivos e armazenamento de arquivos/credenciais com CLI/TUI e Web UI. | **Crypto:** Criptografia no cliente (Web/CLI) antes do envio.<br>**API:** API REST consumida pela Web UI e pela ferramenta de linha de comando (CLI) para upload em chunks, links temporários e expiração automática. | MIT |
| **Filen (`FilenCloudDienste`)** | **SDK/API:** TypeScript / Node.js / Rust | Serviço comercial que mantém seus clientes, SDKs e especificações criptográficas abertas no GitHub. | **Crypto:** `AES-256-GCM` (chunks de 1MB), `RSA-OAEP-SHA512` para compartilhamento.<br>**API:** Arquitetura separada em 3 serviços: `gateway` (metadados e auth), `ingest` (upload de chunks) e `egest` (download de chunks). | GPL-3.0 (Clientes/SDK) |
| **Cryptomator (`cryptomator`)** | **Core:** Java (`cryptolib`) / Kotlin / Swift | Camada de criptografia client-side que transforma qualquer storage (S3, WebDAV, Disco Local) em um cofre Zero-Knowledge. | **Crypto:** `Scrypt` + `AES-256-GCM` para conteúdo (em chunks de 32KB) e `AES-SIV` para criptografar e ofuscar nomes de arquivos e estrutura de pastas.<br>**Nota:** Excelente referência matemática de como estruturar um sistema de arquivos criptografado. | GPLv3 (Apps) / Apache 2.0 (`cryptolib`) |
| **MinIO + KES** | **Backend:** Go | Object Storage compatível com S3 de altíssima performance + *Key Encryption Service* (KES) stateless. | **Crypto:** Server-Side Encryption (`SSE-S3`, `SSE-C`, `SSE-KMS`) usando `AES-256-GCM` ou `ChaCha20-Poly1305`. Integra nativamente com HashiCorp Vault / OpenBao. | AGPLv3 |
| **OpenBao / HashiCorp Vault** | **Backend:** Go | Cofre de segredos e motor de *Encryption-as-a-Service* (Transit Secrets Engine). | **Não armazena arquivos grandes diretamente** (limite de payload no KV é de poucos MBs), mas é o **padrão ouro como KMS/Crypto Engine** para o nosso backend gerar e proteger as chaves (DEKs/KEKs) dos arquivos! | MPL 2.0 (OpenBao) |
| **OpenTDF (`opentdf/platform`)** | **Backend:** Go (gRPC / REST) | Implementação open-source do padrão *Trusted Data Format* (criado pela Virtru e usado pelo governo dos EUA/DoD). | **Crypto & ABAC:** Separa o arquivo criptografado (TDF) do servidor de chaves (KAS). Aplica *Attribute-Based Access Control* (ABAC) diretamente na chave criptográfica de cada arquivo. | BSD-3-Clause |

---

## 4. Anatomia Técnica: Como esses sistemas funcionam por dentro?

Para implementarmos nossa própria solução backend de File Vault, precisamos entender os **5 pilares de engenharia** que os melhores produtos do mercado utilizam:

### 4.1. Estratégia de Criptografia (Envelope Encryption vs. E2EE)
Nunca se usa uma única chave para criptografar todos os arquivos. O padrão da indústria é a **Hierarquia de Chaves (Envelope Encryption)**:

```mermaid
flowchart TD
    subgraph KMS ["Camada de Controle de Chaves (KMS / Cliente)"]
        MK["Master Key / Root Key (HSM, OpenBao ou Senha via Argon2id)"]
        KEK["Tenant / User KEK (Key Encryption Key)"]
        MK -->|Envelopa / Deriva| KEK
    end

    subgraph FileVault ["Camada de Dados (Por Arquivo / Por Chunk)"]
        DEK["File DEK (Chave Efêmera Única de 256-bits)"]
        Plain["Arquivo Original (Stream / Chunks)"]
        Cipher["Arquivo Criptografado (Ciphertext + Auth Tag)"]
        EncDEK["Encrypted DEK + Nonce/IV (Salvo no Postgres)"]

        KEK -->|Criptografa DEK| EncDEK
        DEK -->|AES-256-GCM ou XChaCha20-Poly1305| Cipher
        Plain --> Cipher
    end
```

* **Por que isso é brilhante?**
  1. **Rotação Instantânea de Chaves:** Se você precisar rotacionar a chave de um cliente (KEK), você **não** precisa descriptografar e recriptografar terabytes de arquivos no S3. Você apenas recriptografa as pequenas DEKs salvas no banco de dados!
  2. **Crypto-Shredding (Exclusão Criptográfica Instantânea):** Para cumprir ordens de exclusão (LGPD/GDPR) ou destruir um arquivo imediatamente, basta apagar a `DEK` do banco de dados. Mesmo que o arquivo permaneça em backups frios do storage, ele se torna ruído matemático irreversível.
  3. **Proteção de Memória (Chunked AEAD):** Arquivos grandes (ex: 5 GB) não podem ser carregados inteiros na memória RAM para criptografar. Eles são divididos em blocos (ex: chunks de `1 MB` a `4 MB`). Cada chunk recebe um `Nonce/IV` derivado sequencialmente (com um contador de bloco para impedir *chunk reordering attacks*, onde um invasor troca a ordem dos blocos do arquivo) e uma `Auth Tag` (GCM/Poly1305) que garante que nenhum byte foi corrompido ou adulterado.

### 4.2. Separação entre Control Plane (Metadados) e Data Plane (Payloads)
Um erro clássico em backends iniciantes é fazer upload de arquivos gigantes passando tudo por dentro da memória da API REST principal sem controle de stream, ou guardar blobs no banco relacional. As soluções de mercado separam:
* **Control Plane (API Core + PostgreSQL):** Gerencia autenticação, permissões (RBAC/ABAC), estrutura de pastas virtuais, metadados do arquivo (hash SHA-256, tamanho, MIME type, tags), a `Encrypted DEK` e os logs de auditoria.
* **Data Plane (Worker de Stream ou S3 Pre-signed URLs):**
  * *No Modelo Zero-Knowledge (Client-Side):* O cliente criptografa localmente e a API apenas emite uma **Pre-signed URL** (S3/R2/MinIO) para o cliente enviar os bytes criptografados direto para o Object Storage. Custo de CPU e banda no seu backend = quase zero!
  * *No Modelo Server-Side / Hybrid Vault:* O cliente envia o arquivo via stream (`multipart/form-data` ou protocolo `tus.io` para uploads resumíveis) para o endpoint de Ingestão do seu backend. O backend faz um **pipeline em stream** na memória (Buffer de 64KB -> Hash SHA-256 -> Virus Scan via socket ClamAV -> Criptografia AES-GCM Stream -> S3 Multipart Upload) sem nunca gravar o arquivo aberto no disco local do servidor!

### 4.3. Desafios Invisíveis (e como o mercado resolve)
1. **Busca em Metadados Criptografados (Blind Indexing):** Se os nomes dos arquivos ou tags (ex: `CPF`, `Contrato_X`) forem criptografados no banco com IV aleatório, você não consegue fazer um `WHERE filename = ...` ou busca por prefixo.
   * *Solução:* Usa-se **Blind Indexing** com `HMAC-SHA256` (usando uma chave secreta de índice separada) ou *Search Tokens* para permitir busca exata por tags/identificadores sem revelar o texto claro ao banco de dados.
2. **Deduplicação vs. Criptografia:** Dois arquivos idênticos criptografados com chaves (DEKs) diferentes geram ciphertexts 100% diferentes.
   * *Solução (se deduplicação for desejada dentro do mesmo Tenant):* **Convergent Encryption (Message-Locked Encryption)**, onde a chave do bloco é derivada do próprio hash SHA-256 do bloco + um segredo do Tenant. (Porém, a maioria dos File Vaults de alta segurança desativa deduplicação global para evitar ataques de *side-channel*).
3. **Compartilhamento Seguro e Links Efêmeros:**
   * Suporte a links temporários com políticas atreladas: **TTL** (expira em 15 minutos), **Max Downloads** (autodestruição após 1 download - *burn-after-reading*), **Password Protected** e **IP Whitelisting**.

---

## 5. Padrão de Design de API para um File Vault

Abaixo está uma especificação de referência combinando as melhores práticas de APIs como **Skyflow, Ente, Filen e Box**:

### Principais Endpoints RESTful

| Método & Rota | Descrição | Detalhes Técnicos |
| :--- | :--- | :--- |
| `POST /v1/vaults` | Cria um cofre lógico (isolamento por Tenant, Projeto ou Departamento). | Define a política do cofre: modo de criptografia (`SERVER_MANAGED`, `CUSTOMER_KEY` ou `ZERO_KNOWLEDGE`), política de retenção (WORM) e tamanho máximo. |
| `POST /v1/vaults/{vault_id}/files/init` | Inicia o upload de um arquivo (Single ou Multipart/Chunked). | Recebe metadados (`name`, `size`, `sha256`, `content_type`, `ttl`). Retorna `file_id`, `upload_strategy` (direto via URL assinada ou stream) e parâmetros criptográficos. |
| `PUT /v1/vaults/{vault_id}/files/{file_id}/content` | Stream direto do arquivo (para modo Server-Side Encryption) ou upload de chunk. | Processa em stream (`application/octet-stream`), valida o checksum `SHA-256` on-the-fly, criptografa os blocos e persiste no Object Storage. |
| `POST /v1/vaults/{vault_id}/files/{file_id}/complete` | Finaliza o upload e sela o arquivo no cofre. | Verifica integridade dos chunks, muda o status para `SEALED` e registra o evento imutável no Audit Log. |
| `GET /v1/vaults/{vault_id}/files/{file_id}` | Retorna apenas os **metadados** e status de governança do arquivo. | Não trafega o binário. Retorna versão, hashes, tags, status de retenção e quem tem acesso. |
| `GET /v1/vaults/{vault_id}/files/{file_id}/content` | Faz o download (descriptografado em stream ou ciphertext se E2EE). | Suporta header `Range: bytes=0-1048575` (descriptografando apenas os chunks necessários!) para permitir streaming de vídeo/PDFs grandes sem baixar o arquivo todo. |
| `POST /v1/vaults/{vault_id}/files/{file_id}/shares` | Cria um token/link efêmero de compartilhamento externo ou delegado. | Aceita `{ "expires_in_seconds": 3600, "max_downloads": 1, "require_password": true, "allowed_ips": ["..."] }`. |
| `DELETE /v1/vaults/{vault_id}/files/{file_id}` | Exclusão lógica ou **Crypto-Shredding** (`?shred=true`). | Se `shred=true` (e não houver *Legal Hold* ativo), destrói permanentemente a DEK do arquivo e remove os chunks do storage. |
| `GET /v1/vaults/{vault_id}/audit-logs` | Consulta a trilha de auditoria do cofre. | Retorna logs encadeados por hash (estilo blockchain/Merkle tree) comprovando quem acessou, baixou ou tentou acessar cada arquivo. |

---

## 6. Detalhes Críticos para a Nossa Implementação

Para construirmos uma solução robusta, moderna e competitiva neste repositório (`file-vault`), aqui estão as decisões de arquitetura e recomendações técnicas que julgo fundamentais:

### 6.1. Modelo Híbrido de Criptografia (O Grande Diferencial)
Em vez de ficarmos presos apenas em Server-Side ou apenas em Client-Side, podemos projetar o backend para suportar **3 Modos de Cofre (Vault Modes)**:
1. **Modo 1: Managed Vault (Envelope Encryption Transparente):** Super fácil para qualquer sistema legado integrar via API REST simples (`curl -F file=@doc.pdf`). Nosso backend recebe o stream via TLS, criptografa em chunks com `AES-256-GCM` (ou `XChaCha20-Poly1305`) usando uma DEK única protegida pela KEK do Tenant, e salva no S3/MinIO.
2. **Modo 2: Bring Your Own Key (BYOK / SSE-C):** A aplicação cliente envia o arquivo junto com uma chave no header (`X-Vault-Encryption-Key`) que **não é persistida** no nosso banco de dados. Nós criptografamos em memória e descartamos a chave. Para baixar, o cliente precisa reenviar a chave no header.
3. **Modo 3: Zero-Knowledge (Client-Side E2EE):** Para clientes usando nosso SDK/CLI/Web. O cliente criptografa na ponta e nosso backend atua como orquestrador de metadados criptografados e emissor de URLs assinadas de upload/download.

### 6.2. Funcionalidades que Elevam o Produto ao Nível Enterprise
* **Audit Log Imutável (Hash-Chained Auditing):** Cada linha na tabela `audit_logs` deve conter uma coluna `prev_hash` e `current_hash = SHA256(prev_hash + timestamp + actor + action + file_id)`. Isso permite provar matematicamente em auditorias que nenhum log foi deletado ou alterado no banco de dados.
* **WORM (Write-Once-Read-Many) & Legal Hold:** Capacidade de marcar um arquivo ou cofre com `retention_until: 2030-01-01`. Enquanto a data não passar, nem mesmo um administrador com chave raiz da API pode deletar ou sobrescrever o arquivo.
* **Versionamento Criptográfico:** Enviar uma nova versão de um documento não sobrescreve os bytes antigos (a menos que configurado); cria uma `file_version` com uma nova `DEK` e novo `SHA-256`, mantendo histórico completo.
* **Suporte a HTTP Range Requests em Arquivos Criptografados:** Ao dividir o arquivo em chunks fixos (ex: blocos de `1 MB` ou `4 MB` criptografados individualmente com `AES-256-GCM`), nosso backend consegue responder a um pedido de `Range: bytes=5000000-6000000` buscando e descriptografando **apenas o chunk #5** no storage, sem precisar descriptografar o arquivo desde o byte zero!
* **Pipeline de Segurança na Ingestão (Para Modos 1 e 2):**
  * Validação real de *Magic Bytes* (impedir que um `.exe` renomeado para `.pdf` passe, caso o cofre tenha restrição de MIME types).
  * Hook opcional para varredura de Malware em stream (via protocolo TCP do **ClamAV** / `clamd`) antes de selar o arquivo.
  * Políticas de expiração automática (*Auto-TTL / Burn-after-reading*) executadas por um background worker.

### 6.3. Recomendação de Stack Tecnológica para o Backend

| Componente | Recomendação Principal | Alternativa | Por quê? |
| :--- | :--- | :--- | :--- |
| **Linguagem / Runtime** | **Go (Golang)** ou **Rust** | **Node.js / TypeScript** (Fastify/NestJS) ou **Python** (FastAPI) | **Go** e **Rust** são o padrão da indústria para File Vaults (usados por *HashiCorp Vault, MinIO, Ente, Hoodik, OpenTDF*) devido ao gerenciamento impecável de streams de memória (`io.Reader`/`io.Writer`), altíssima velocidade criptográfica nativa (AES-NI / ChaCha20) e baixo consumo de RAM em uploads concorrentes. |
| **Banco de Dados (Control Plane)** | **PostgreSQL** | SQLite (para modo single-node / embedded) | Suporte nativo a `JSONB` (ótimo para metadados customizados e tags de arquivos), Row-Level Security (RLS) para multi-tenancy e transações ACID fortes para consistência de chaves e logs. |
| **Storage Backend (Data Plane)** | **Interface Pluggable (Local Disk + S3-Compatible)** | - | Usando uma interface abstrata (`StorageProvider`), você desenvolve localmente salvando em disco ou **MinIO** via Docker, e em produção aponta para **Cloudflare R2** (zero custo de download), **Backblaze B2** ou **AWS S3**. |
| **Key Management (KMS)** | **Envelope Interno + Pluggable KMS** | OpenBao / HashiCorp Vault / AWS KMS | Começamos com uma `Master Key` configurada via ambiente/HSM que envelopa as chaves dos Tenants (`KEKs`) no banco, mas com interface pronta para plugar no **OpenBao** ou **AWS KMS**. |

---

## 7. Próximos Passos Sugeridos para o Projeto

Para começarmos a implementação do **File Vault**, precisamos definir algumas escolhas de escopo inicial:

1. **Qual linguagem/stack você prefere utilizar para este backend?** (ex: Go, Rust, Node.js/TypeScript, Python, Java/Kotlin, C#?)
2. **Qual modelo de criptografia deve ser o foco do nosso MVP?**
   * *Opção A:* **Server-Side Envelope Encryption** (a API recebe o arquivo via stream, valida, criptografa em chunks de forma transparente e guarda no S3/Disco — mais fácil de consumir por qualquer frontend ou microserviço).
   * *Opção B:* **Zero-Knowledge E2EE** (o cliente criptografa antes do upload).
   * *Opção C:* **Híbrido** (suportar ambos já na arquitetura base).
3. **Quem será o consumidor principal dessa API?** (Outros microserviços internos da sua empresa, um produto SaaS multi-tenant B2B, ou um app com interface web/mobile própria?)
