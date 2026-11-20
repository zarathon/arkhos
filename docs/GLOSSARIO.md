# Glossário de Conceitos e Siglas — Arkhos (`arkhos`)

> **Bem-vindo(a) à documentação aberta do Arkhos!**
> Como o **Arkhos** é um projeto **Open Source** na interseção entre **Criptografia Aplicada**, **Armazenamento Multi-Cloud** e **Engenharia de Sistemas em Go**, este documento foi criado para desmistificar cada conceito arquitetural e cada sigla utilizada no [PRD](file:///Users/zarathon/Devel/arkhos/docs/PRD.md) e no código-fonte.
>
> O objetivo é que **qualquer pessoa desenvolvedora** — mesmo sem formação prévia em criptografia avançada — consiga entender exatamente como o Arkhos funciona por dentro e contribuir com segurança.

---

## 1. Conceitos Fundamentais do Arkhos (Explicados de Forma Simples)

### 1.1. O que é um "File Vault" (Cofre de Arquivos)?
Um *Object Storage* comum (como AWS S3, Google Cloud Storage ou Azure Blob) é excelente para guardar terabytes de arquivos, mas cada nuvem tem uma API diferente, regras diferentes de URLs assinadas e modelos próprios de permissão. Além disso, se as credenciais do bucket vazarem, todos os arquivos ficam expostos.

O **Arkhos** funciona como um **Cofre Inteligente e Unificador** na frente das nuvens:
- Ele oferece **uma única API REST padronizada** independente de onde o arquivo será salvo (AWS, GCP, Azure ou Disco Local).
- Ele criptografa arquivos sensíveis com uma chave única por arquivo antes mesmo de enviá-los para a nuvem (**Envelope Encryption**).
- Ele controla quem pode acessar qual pasta, por quanto tempo um arquivo não pode ser deletado e registra uma trilha de auditoria à prova de fraude.

---

### 1.2. Modelo "1 Big Bucket por Cliente + Divisão Livre"
Em vez de criar dezenas de buckets físicos na AWS/GCP/Azure para cada departamento ou funcionalidade de um sistema (o que gera limites de conta e complexidade de infraestrutura):
- **Big Bucket:** Cada aplicação ou empresa cadastrada no Arkhos (**Cliente / Tenant**) recebe **um único bucket físico grande** na nuvem de sua escolha (ex: `arkhos-acme-prod`).
- **Divisão Livre (`logical_path`):** Dentro desse Big Bucket, o cliente organiza seus arquivos passando qualquer caminho lógico no momento do upload (ex: `financeiro/2026/11/nota-fiscal.pdf` ou `rh/holerites/9912.pdf`).
- **Chave Física (`storage_object_key`):** No bucket real da nuvem, o Arkhos salva o arquivo prefixando o nome com o identificador único daquela versão (`<pasta>/<file_id>_<nome_arquivo>`), evitando que um arquivo novo sobrescreva acidentalmente o antigo.

---

### 1.3. Os Dois Modos de Operação: `STREAM_ENVELOPE` vs. `PRESIGNED_CLOUD`

```mermaid
flowchart TD
    subgraph Mode1 ["Modo 1: STREAM_ENVELOPE (Máxima Segurança Criptográfica)"]
        App1["Aplicação Cliente"] -->|"1. Stream HTTP"| Arkhos1["Arkhos (Go)\nValida Magic Bytes + SHA-256\nCriptografa em Chunks de 4MB (AES-256-GCM)"]
        Arkhos1 -->|"2. Salva Bytes Criptografados"| Cloud1["Big Bucket (S3 / GCS / Azure / Local)"]
    end

    subgraph Mode2 ["Modo 2: PRESIGNED_CLOUD (Máxima Performance / Offload de Banda)"]
        App2["Aplicação / Frontend"] -->|"1. Pede URL Assinada"| Arkhos2["Arkhos (Go)"]
        Arkhos2 -->|"2. Retorna upload_url + required_headers"| App2
        App2 -->|"3. Upload PUT Direto"| Cloud2["Big Bucket (S3 / GCS / Azure)"]
        App2 -->|"4. POST /confirm"| Arkhos2
        Arkhos2 -->|"5. Valida Prazo e Tamanho Exato (Stat)"| Cloud2
    end
```

1. **`STREAM_ENVELOPE` (Criptografia por Envelope em Stream):**
   - **Como funciona:** O arquivo passa por dentro do Arkhos em pequenos blocos de memória (**stream**), é criptografado com chaves controladas pelo Arkhos e salvo na nuvem.
   - **Quando usar:** Documentos confidenciais, contratos, laudos médicos, documentos pessoais (LGPD/GDPR), notas fiscais. Mesmo que alguém invada a conta da AWS/GCP/Azure diretamente, verá apenas ruído criptográfico indecifrável.
2. **`PRESIGNED_CLOUD` (URL Assinada Direta da Nuvem):**
   - **Como funciona:** O Arkhos gera um link temporário assinado pela própria nuvem (ex: válido por 10 minutos). O navegador ou app mobile envia o arquivo pesado direto para a AWS/GCP/Azure sem consumir a banda de rede do servidor Arkhos. Em seguida, o Arkhos confere na nuvem se o arquivo chegou dentro do prazo e com o tamanho exato autorizado.
   - **Quando usar:** Vídeos pesados, fotos de vistoria, backups grandes ou mídias onde a performance de upload direto do frontend para a nuvem é prioridade.

---

### 1.4. Envelope Encryption (Criptografia por Envelope)
Por que não usamos uma única senha/chave para criptografar todos os arquivos do sistema? Porque se essa chave precisasse ser trocada, teríamos que baixar, descriptografar e recriptografar terabytes de arquivos!

A **Criptografia por Envelope** resolve isso criando uma hierarquia de **3 níveis de chaves** (como colocar uma carta dentro de um envelope, e esse envelope dentro de um cofre):

1. **`DEK` (*Data Encryption Key* — Chave do Arquivo):**
   - Para **cada arquivo** enviado, o Arkhos sorteia uma chave nova de 256 bits (`DEK`).
   - Essa `DEK` criptografa os bytes daquele único arquivo.
2. **`KEK` (*Key Encryption Key* — Chave do Cliente):**
   - Cada Cliente cadastrado no Arkhos possui sua própria chave `KEK`.
   - A `KEK` do cliente é usada para **criptografar ("envelopar") a `DEK`** de cada arquivo antes de salvar a `DEK` no banco de dados PostgreSQL (`files.encrypted_dek`).
3. **`Master Key / KMS` (Chave Mestra do Cofre):**
   - Protege a `KEK` do cliente (`clients.encrypted_kek`).

> **Vantagem prática:** Para trocar a chave de um cliente, basta recriptografar as pequenas chaves `KEK/DEK` no PostgreSQL em milissegundos, sem tocar em nenhum arquivo na nuvem!

---

### 1.5. Chunked Encryption & Streaming em Memória Constante ($O(1)$ RAM)
Se 50 usuários enviarem arquivos de `2 GB` ao mesmo tempo e o servidor tentar carregar o arquivo inteiro na memória RAM (`2 GB x 50 = 100 GB`), o servidor vai cair por falta de memória (*Out Of Memory - OOM*).

Por isso, o Arkhos opera em **Streaming de Memória Constante ($O(1)$ RAM)**:
- O Arkhos lê o arquivo da rede em **pedacinhos fixos (Chunks) de `4 MB`**.
- Ele criptografa o chunk `#0`, envia para a nuvem e libera a memória; depois lê o chunk `#1`, criptografa, envia e assim por diante.
- Assim, fazer upload de um arquivo de `10 MB` ou de `50 GB` consome exatamente a mesma quantidade minúscula de memória RAM no servidor!

**Como evitamos que alguém embaralhe ou corte pedaços do arquivo criptografado?**
- Cada chunk de `4 MB` é numerado sequencialmente (`0, 1, 2...`).
- O último chunk do arquivo recebe uma bandeira especial (`final_flag = 0x01`, enquanto os anteriores têm `0x00`).
- Se alguém tentar trocar a ordem do chunk `#1` com o `#2` no bucket, ou apagar o último chunk do arquivo, a verificação matemática do algoritmo `AES-256-GCM` detecta a fraude na hora e aborta o download.

---

### 1.6. Crypto-Shredding (Trituração Criptográfica)
Quando um usuário pede a exclusão definitiva de um dado (ex: Direito ao Esquecimento na LGPD/GDPR), apenas deletar o arquivo do bucket às vezes não basta, pois restos do arquivo podem continuar existindo em snapshots ou backups frios da nuvem.

O **Crypto-Shredding** (`DELETE /v1/files/{id}?shred=true`) faz duas coisas simultaneamente:
1. Apaga o arquivo físico do bucket na nuvem;
2. **Destrói permanentemente a chave `DEK` exclusiva daquele arquivo** no banco de dados (`encrypted_dek = NULL`).
Sem a `DEK`, qualquer cópia residual daquele arquivo em qualquer backup do mundo torna-se matematicamente impossível de ser recuperada.

---

### 1.7. Auditoria Encadeada por Hash (*Hash-Chained Audit Log*)
Como provar para um auditor que ninguém com acesso ao banco de dados PostgreSQL alterou ou apagou uma linha da tabela `audit_logs` para esconder um acesso indevido?

Funciona com o mesmo princípio matemático de um *Blockchain*:
- O evento `#1` do cliente calcula um resumo criptográfico (`entry_hash`) de seus próprios dados.
- O evento `#2` inclui o `entry_hash` do evento `#1` (`prev_hash`) dentro do cálculo do seu próprio hash.
- O evento `#3` inclui o hash do `#2`, formando uma **corrente inquebrável**.
- Se alguém alterar uma única letra do evento `#2` ou deletar a linha `#2` no banco, a verificação (`GET /v1/audit-logs?verify=true`) recalcula a corrente e aponta exatamente em qual número sequencial (`seq_num`) a corrente foi violada.

---

## 2. Dicionário Completo de Siglas (De A a Z)

Abaixo estão todas as siglas discutidas na arquitetura do **Arkhos**, traduzidas e explicadas de forma direta:

| Sigla | Nome Completo | O que significa na prática dentro do Arkhos? |
| :--- | :--- | :--- |
| **AAD** | *Additional Authenticated Data* (Dados Autenticados Adicionais) | Informação extra (como o `file_id`, o número do chunk e a flag de fim de arquivo) que passamos ao algoritmo `AES-256-GCM`. O AAD não é secreto, mas fica "colado" matematicamente ao bloco criptografado: se alguém tentar copiar um chunk criptografado do Arquivo A para o Arquivo B, o AAD não vai bater e a descriptografia será bloqueada. |
| **ABAC / RBAC** | *Attribute-Based / Role-Based Access Control* | Controle de acesso baseado em papéis (*Roles*, como `files:write`, `files:read`) e atributos (como quais prefixos de pastas `allowed_path_prefixes` uma chave de API pode acessar dentro do Big Bucket). |
| **AEAD** | *Authenticated Encryption with Associated Data* | Uma família moderna de algoritmos de criptografia (como o `AES-256-GCM`) que faz duas coisas ao mesmo tempo: **esconde** o conteúdo (confidencialidade) e gera um **selo de autenticidade** (integridade) que impede qualquer alteração nos bytes criptografados. |
| **AES-256-GCM** | *Advanced Encryption Standard (256-bit) in Galois/Counter Mode* | O algoritmo padrão ouro da indústria usado pelo Arkhos. Usa chaves de 256 bits e gera uma etiqueta de autenticação (*Auth Tag*) de 16 bytes ao final de cada chunk para garantir que nenhum bit foi alterado. |
| **API** | *Application Programming Interface* | O conjunto de rotas HTTP REST (`/v1/files/upload`, `/v1/admin/clients`, etc.) através das quais outros sistemas conversam com o Arkhos. |
| **ARN** | *Amazon Resource Name* | O formato de identificador único que a AWS usa para nomear recursos, como uma chave dentro do AWS KMS (ex: `arn:aws:kms:sa-east-1:123456789:key/...`). |
| **BE** | *Big-Endian* | Uma forma padronizada de ordenar bytes de um número na memória (do byte mais significativo para o menos significativo). Usamos `uint32` em Big-Endian para gravar o número do chunk (`0, 1, 2...`) dentro do `Nonce` e do `AAD`. |
| **BYOK / CMK / CMEK** | *Bring Your Own Key / Customer-Managed Encryption Key* | Quando um cliente corporativo exige que a chave mestra que protege seus dados fique guardada na própria conta de KMS dele na nuvem (AWS KMS, GCP KMS ou Azure Key Vault). |
| **CLI** | *Command-Line Interface* | Ferramenta de terminal. No projeto, o binário **`arkhosctl`** é a nossa CLI administrativa para operadores gerenciarem clientes, chaves e auditoria. |
| **DEK** | *Data Encryption Key* (Chave de Criptografia de Dados) | Chave exclusiva de 32 bytes (256 bits) gerada aleatoriamente para criptografar **um único arquivo** (ou versão de arquivo). |
| **DoD** | *Definition of Done* (Definição de Pronto) | A lista de verificações obrigatórias (testes unitários, testes de integração, `go vet`, build em `dist/` e coleção Postman) que precisa estar 100% cumprida para considerarmos uma Jornada concluída. |
| **E2EE** | *End-to-End Encryption* (Criptografia Ponta a Ponta) | Modelo onde o arquivo já chega criptografado do dispositivo do usuário final. |
| **ETag** | *Entity Tag* | Um identificador (geralmente um hash) retornado pelo servidor HTTP ou pela Cloud (S3/GCS/Azure) que funciona como a "impressão digital" daquela versão exata do arquivo armazenado. |
| **FK / PK** | *Foreign Key / Primary Key* | Chave Primária (`PK`, o `id` único de uma linha na tabela do PostgreSQL) e Chave Estrangeira (`FK`, coluna que aponta para o `id` de outra tabela, como `client_id` apontando para `clients.id`). |
| **GCS** | *Google Cloud Storage* | O serviço de armazenamento de objetos (buckets) da plataforma Google Cloud (GCP). |
| **GIN** | *Generalized Inverted Index* | Tipo especial de índice do PostgreSQL ideal para buscar dados rapidamente dentro de colunas `JSONB` (usado na coluna `custom_metadata` da tabela `files`). |
| **HKDF** | *HMAC-based Key Derivation Function* | Algoritmo criptográfico que pega uma chave mestra única (`ARKHOS_MASTER_KEY`) e deriva subchaves matematicamente isoladas para cada cliente usando o `client_id` como contexto. |
| **HMAC** | *Hash-based Message Authentication Code* | Uma assinatura digital rápida baseada em hash (`HMAC-SHA256`) combinada com uma chave secreta. O Arkhos usa HMAC para assinar os **links temporários de download** (`?token=...`) sem precisar salvar o token no banco de dados. |
| **HSM** | *Hardware Security Module* | Equipamento físico dedicado e blindado (usado por bancos e pelos serviços AWS KMS, GCP KMS e Azure Key Vault) projetado para guardar chaves criptográficas sem nunca permitir que elas sejam extraídas. |
| **HTTP Range** | *HTTP Byte Serving / Range Requests* | Recurso do protocolo HTTP (`Header Range: bytes=5000000-6000000`) que permite baixar apenas um trecho de um arquivo (essencial para avançar um vídeo ou carregar páginas de um PDF grande). O Arkhos calcula quais chunks de 4 MB cobrem esse intervalo e descriptografa apenas eles! |
| **IaC** | *Infrastructure as Code* (Infraestrutura como Código) | Prática de definir e criar servidores, bancos e buckets através de arquivos de código versionados no Git (no nosso caso, usando **Docker Compose** para ambiente local e **OpenTofu** na pasta `iac/` para nuvem). |
| **IAM** | *Identity and Access Management* | O sistema nativo de controle de permissões e credenciais de cada provedor de nuvem (AWS IAM, GCP IAM, Azure RBAC/Entra ID). |
| **IV / Nonce** | *Initialization Vector / Number Used Once* | Um número de `12 bytes` usado junto com a chave `DEK` no `AES-256-GCM`. **Regra de ouro da criptografia:** um Nonce **nunca** pode se repetir para a mesma chave. No Arkhos, garantimos isso compondo o Nonce com `7 bytes aleatórios + 4 bytes do número sequencial do chunk + 1 byte de flag final`. |
| **JWKS** | *JSON Web Key Set* | Um endereço público (`jwks_uri`) disponibilizado por servidores de login (como Keycloak, Auth0, Cognito) contendo as chaves públicas que o Arkhos usa para verificar se um token **JWT** é autêntico. |
| **JWT** | *JSON Web Token* | Padrão de token de autenticação (`Authorization: Bearer eyJ...`) assinado digitalmente que carrega informações verificáveis (*claims*) sobre quem é o cliente e quais permissões ele tem. |
| **KEK** | *Key Encryption Key* (Chave de Criptografia de Chave) | Chave exclusiva de 32 bytes de um **Cliente (Tenant)** no Arkhos. Ela nunca criptografa arquivos diretamente; sua única função é criptografar as chaves `DEK` dos arquivos daquele cliente. |
| **KISS** | *Keep It Simple, Stupid* | Princípio de engenharia de software: escolha sempre a solução mais simples, limpa e direta que resolve o problema real, evitando abstrações desnecessárias. |
| **KMS** | *Key Management Service* (Serviço de Gerenciamento de Chaves) | Camada responsável por proteger as chaves `KEK` dos clientes. No Arkhos, é representada pela interface `kms.KMSProvider` (que roda nativamente com `INTERNAL_MASTER_KEY` e pode plugar em `AWS_KMS`, `GCP_KMS` ou `AZURE_KEYVAULT`). |
| **LGPD / GDPR** | *Lei Geral de Proteção de Dados / General Data Protection Regulation* | Leis de privacidade do Brasil e da União Europeia que exigem proteção criptográfica de dados pessoais, trilha de auditoria e capacidade de exclusão definitiva (*Crypto-Shredding*). |
| **Magic Bytes** | *File Signature / Magic Numbers* | Os primeiros bytes ocultos no início de qualquer arquivo que revelam seu formato verdadeiro (por exemplo, todo arquivo PDF real começa com os bytes `%PDF-`). O Arkhos lê os primeiros `512 bytes` do stream para descobrir o **MIME Type** real e impedir que alguém envie um programa malicioso `.exe` renomeado como `fatura.pdf`. |
| **MIME Type** | *Multipurpose Internet Mail Extensions* | O identificador padrão do formato de um arquivo na internet (ex: `application/pdf`, `image/png`, `video/mp4`). |
| **O(1) RAM** | *Constant Memory Complexity* (Complexidade de Memória Constante) | Significa que o consumo de memória RAM do Arkhos **não cresce** conforme o tamanho do arquivo aumenta. Um upload de 100 GB usa a mesma memória de um upload de 10 MB porque processamos tudo em chunks de 4 MB. |
| **OIDC** | *OpenID Connect* | Camada de identidade moderna sobre o protocolo OAuth 2.0 que emite tokens **JWT** padronizados. |
| **PRD** | *Product Requirements Document* | Documento de Requisitos de Produto ([docs/PRD.md](file:///Users/zarathon/Devel/arkhos/docs/PRD.md)), que define o que o sistema faz, seus contratos de API, modelo de dados e jornadas de evolução. |
| **S3** | *Simple Storage Service* | O serviço de Object Storage da AWS (cujo protocolo também é utilizado por ferramentas compatíveis como **MinIO** e **Cloudflare R2**). |
| **SAS** | *Shared Access Signature* | O nome que o **Azure Blob Storage** dá para suas URLs Assinadas temporárias de upload e download. |
| **SDK** | *Software Development Kit* | Biblioteca de código que facilita a comunicação com um serviço (como os SDKs oficiais da AWS, GCP e Azure que usamos dentro do Arkhos, ou o futuro pacote `pkg/arkhos` para consumidores em Go). |
| **SHA-256** | *Secure Hash Algorithm 256-bit* | Função matemática de mão única que transforma qualquer arquivo ou texto em uma "impressão digital" única de 64 caracteres hexadecimais (32 bytes). Se 1 único bit do arquivo mudar, o `SHA-256` muda completamente. Usamos para verificar integridade de arquivos, guardar hashes de API Keys e encadear o `audit_logs`. |
| **SigV4** | *AWS Signature Version 4* | O protocolo criptográfico usado pelo AWS S3 (e Google Cloud Storage no modo V4) para gerar URLs Assinadas (*Presigned URLs*). |
| **SSE** | *Server-Side Encryption* | Criptografia aplicada no lado do servidor. No modo `STREAM_ENVELOPE`, o próprio Arkhos aplica SSE com Envelope Encryption antes de enviar à nuvem; no modo `PRESIGNED_CLOUD`, a própria nuvem aplica seu SSE nativo (`SSE-S3`, `SSE-KMS`). |
| **TDD** | *Test-Driven Development* (Desenvolvimento Orientado a Testes) | Prática onde primeiro escrevemos o teste automatizado (vendo-o falhar), depois escrevemos o código simples para fazê-lo passar e, por fim, refatoramos com segurança. |
| **TLS / mTLS** | *Transport Layer Security / Mutual TLS* | Criptografia do canal de rede (o cadeado do `HTTPS`) que protege os dados enquanto viajam entre o cliente, o Arkhos e as nuvens. |
| **TTL** | *Time To Live* (Tempo de Vida / Prazo de Validade) | Tempo em segundos pelo qual um recurso é válido antes de expirar automaticamente (usado na validade de uma URL assinada de upload/download, no cache de chaves em memória ou na data de expiração de um arquivo). |
| **ULID / UUIDv7** | *Universally Unique Identifier version 7* | O padrão moderno de identificador único de 128 bits (`16 bytes`, ex: `019345a8-7c20-7000-8000-1a2b3c4d5e6f`) adotado em todas as tabelas do Arkhos. Diferente do antigo `UUIDv4` (que era 100% aleatório e fragmentava os índices do banco de dados), o **`UUIDv7`** traz o timestamp em milissegundos nos primeiros 48 bits — ou seja, os IDs já nascem **ordenados cronologicamente**! |
| **WORM** | *Write-Once-Read-Many* (Grave Uma Vez, Leia Muitas) | Política de retenção legal e conformidade (`retain_until` na tabela `files`). Quando um arquivo recebe uma data de retenção WORM (ex: guardar contratos por 5 anos), ele pode ser lido normalmente, mas **ninguém** — nem mesmo com permissão de delete ou shred — consegue apagá-lo ou alterá-lo antes daquela data passar (o Arkhos bloqueia com `HTTP 423 Locked`). |
