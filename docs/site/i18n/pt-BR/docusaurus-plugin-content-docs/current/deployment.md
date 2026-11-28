---
id: deployment
title: Instalação, Modo Standalone & Deploy em Cloud / Kubernetes
sidebar_label: Instalação & Deploy K8s
sidebar_position: 6
---

# Instalação, Modo Standalone & Deploy em Cloud / Kubernetes

Este guia detalha como instalar e operar o **Arkhos File Vault** na sua própria infraestrutura — desde a execução em **Modo Standalone (binário único, `systemd` ou Docker)** até um deploy de alta disponibilidade em **Kubernetes (EKS / GKE / AKS)** conectado a um PostgreSQL gerenciado e buckets multi-cloud.

---

## 1. Referência de Variáveis de Ambiente

O Arkhos segue a metodologia **12-Factor App** e é configurado integralmente por variáveis de ambiente:

| Variável de Ambiente | Obrigatória | Padrão | Descrição |
| :--- | :---: | :--- | :--- |
| `ARKHOS_DATABASE_URL` | **Sim** | — | String de conexão do PostgreSQL 16+ (`postgres://user:pass@host:5432/arkhos?sslmode=require`). |
| `ARKHOS_MASTER_KEY` | **Sim** | — | Chave raiz de 32 bytes (256 bits) em hexadecimal (64 caracteres) ou Base64, usada pelo `INTERNAL_MASTER_KEY` (`HKDF-SHA256` + `AES-256-GCM`) para envelopar as `KEK`s dos clientes e assinar tokens stateless de download. |
| `ARKHOS_ADMIN_TOKEN` | **Sim** | — | Token Bearer exigido pelos endpoints `/v1/admin/*` e pelo CLI `arkhosctl`. |
| `ARKHOS_PORT` | Não | `8080` | Porta TCP do servidor HTTP (`1..65535`). |
| `ARKHOS_LOCAL_STORAGE_DIR` | Não | `./data/storage` | Diretório base no disco para Big Buckets do tipo `LOCAL_DISK`. |
| `ARKHOS_KMS_CACHE_TTL` | Não | `5m` | Tempo de cache em memória (TTL) para `KEK`s descriptografadas (ex: `5m`, `15m`, `0s` para desativar). |
| `ARKHOS_AUTO_MIGRATE` | Não | `true` | Executa automaticamente as migrations SQL embarcadas (`000001..000004`) na inicialização. |
| `ARKHOS_LOG_LEVEL` | Não | `INFO` | Nível do log estruturado JSON (`log/slog`): `DEBUG`, `INFO`, `WARN` ou `ERROR`. |

:::tip Gerando Segredos Criptograficamente Seguros
Antes de subir em produção, gere uma `ARKHOS_MASTER_KEY` de 256 bits e um `ARKHOS_ADMIN_TOKEN` de alta entropia:
```bash
export ARKHOS_MASTER_KEY=$(openssl rand -hex 32)
export ARKHOS_ADMIN_TOKEN="arkhos_adm_$(openssl rand -hex 24)"
```
:::

---

## 2. Modo A: Execução Standalone (Binário Nativo, `systemd` & Docker)

O modo Standalone é ideal para servidores bare-metal, VMs Linux (EC2, Compute Engine, Azure VMs), ambientes on-premises ou edge computing.

### Opção 1: Binário Estático Go + Serviço `systemd`

Como o Arkhos compila para um único binário estático (`CGO_ENABLED=0`) com as migrations SQL embarcadas no executável, ele roda em qualquer servidor Linux sem depender de bibliotecas externas:

```bash
# 1. Compile os binários estáticos de produção
cd src
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o ../dist/arkhos ./cmd/arkhos
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o ../dist/arkhosctl ./cmd/arkhosctl

# 2. Instale os binários e crie o diretório de armazenamento no servidor
sudo install -m 0755 ../dist/arkhos /usr/local/bin/arkhos
sudo install -m 0755 ../dist/arkhosctl /usr/local/bin/arkhosctl
sudo useradd --system --home-dir /var/lib/arkhos --create-home --shell /sbin/nologin arkhos
sudo mkdir -p /var/lib/arkhos/storage /etc/arkhos
sudo chown -R arkhos:arkhos /var/lib/arkhos
```

Crie o arquivo `/etc/arkhos/arkhos.env` (`chmod 0600`):

```ini
ARKHOS_PORT=8080
ARKHOS_DATABASE_URL=postgres://arkhos:SENHA_FORTE_DB@127.0.0.1:5432/arkhos?sslmode=disable
ARKHOS_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
ARKHOS_ADMIN_TOKEN=arkhos_adm_substitua_por_segredo_forte
ARKHOS_LOCAL_STORAGE_DIR=/var/lib/arkhos/storage
ARKHOS_LOG_LEVEL=INFO
```

Crie a unit `/etc/systemd/system/arkhos.service`:

```ini
[Unit]
Description=Arkhos Multi-Cloud File Vault Server
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
Type=simple
User=arkhos
Group=arkhos
EnvironmentFile=/etc/arkhos/arkhos.env
ExecStart=/usr/local/bin/arkhos
Restart=on-failure
RestartSec=5s
LimitNOFILE=65536
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/arkhos

[Install]
WantedBy=multi-user.target
```

Ative e valide o serviço:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now arkhos
curl -fsS http://127.0.0.1:8080/readyz
```

### Opção 2: Container Standalone (`iac/Dockerfile`)

O repositório inclui um `iac/Dockerfile` multi-stage enxuto baseado em Alpine (rodando com usuário não-root `arkhos` e contendo tanto o servidor `arkhos` quanto o CLI `arkhosctl`):

```bash
# 1. Construa a imagem Docker a partir da raiz do repositório
docker build -f iac/Dockerfile -t arkhos:latest .

# 2. Execute o Arkhos em modo container standalone
docker run -d \
  --name arkhos-vault \
  --restart unless-stopped \
  -p 8080:8080 \
  -e ARKHOS_DATABASE_URL="postgres://arkhos:arkhos@host.docker.internal:5432/arkhos?sslmode=disable" \
  -e ARKHOS_MASTER_KEY="$(openssl rand -hex 32)" \
  -e ARKHOS_ADMIN_TOKEN="arkhos-prod-admin-token" \
  -v arkhos_local_data:/var/lib/arkhos/storage \
  arkhos:latest
```

---

## 3. Modo B: Deploy em Cloud & Kubernetes (EKS / GKE / AKS)

Como o Arkhos processa uploads e downloads em **stream com memória constante $O(1)$ RAM (`chunks de 4 MB`)** e persiste todo o estado no **PostgreSQL 16** e no **Object Storage da Cloud (S3 / GCS / Azure Blob)**, os pods do `arkhos` são **100% stateless e escaláveis horizontalmente**.

```mermaid
flowchart TB
    subgraph Cloud["Infraestrutura de Cloud (AWS / GCP / Azure)"]
        Ingress["Ingress Controller / Cloud Load Balancer (TLS 1.3)"]

        subgraph K8s["Cluster Kubernetes (Namespace: arkhos-system)"]
            HPA["HorizontalPodAutoscaler (2..10 Réplicas)"]
            Pod1["Pod arkhos #1 (Stream O(1) RAM + Reconciler)"]
            Pod2["Pod arkhos #2 (Stream O(1) RAM + Reconciler)"]
            Secret["K8s Secret / ExternalSecret (MASTER_KEY, DB_URL, ADMIN_TOKEN)"]
        end

        PG[("PostgreSQL 16 Gerenciado\n(RDS / Cloud SQL / Azure Flexible Server)")]
        Buckets[("Big Buckets dos Clientes\n(AWS S3 / GCP GCS / Azure Blob / PVC RWX)")]
    end

    Ingress --> Pod1
    Ingress --> Pod2
    HPA -.-> Pod1
    HPA -.-> Pod2
    Secret -.-> Pod1
    Secret -.-> Pod2
    Pod1 --> PG
    Pod2 --> PG
    Pod1 --> Buckets
    Pod2 --> Buckets
```

### Passo 1: Provisione os Big Buckets na Cloud com OpenTofu (`iac/tofu/`)

O repositório inclui um módulo **OpenTofu / Terraform** pronto em `iac/tofu/` que provisiona Big Buckets privados, criptografados e com versionamento ativado na **AWS S3**, **Google Cloud Storage** e **Azure Blob Storage**:

```bash
cd iac/tofu
tofu init

# Exemplo: Provisionar um Big Bucket AWS S3 e um Big Bucket GCP GCS para o cliente 'acme-corp'
tofu apply \
  -var="client_slug=acme-corp" \
  -var="environment=prod" \
  -var="enable_aws_s3=true" \
  -var="aws_region=us-east-1" \
  -var="enable_gcp_gcs=true" \
  -var="gcp_project_id=meu-projeto-gcp"
```

### Passo 2: Manifestos Kubernetes (`Namespace`, `Secret`, `ConfigMap`)

Salve como `k8s-arkhos-config.yaml`:

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: arkhos-system
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: arkhos-config
  namespace: arkhos-system
data:
  ARKHOS_PORT: "8080"
  ARKHOS_LOCAL_STORAGE_DIR: "/var/lib/arkhos/storage"
  ARKHOS_KMS_CACHE_TTL: "5m"
  ARKHOS_AUTO_MIGRATE: "true"
  ARKHOS_LOG_LEVEL: "INFO"
---
apiVersion: v1
kind: Secret
metadata:
  name: arkhos-secrets
  namespace: arkhos-system
type: Opaque
stringData:
  # Substitua pela URL do seu PostgreSQL Gerenciado (RDS / Cloud SQL / Azure PostgreSQL)
  ARKHOS_DATABASE_URL: "postgres://arkhos_user:ALTERE_AQUI@postgres.internal.cloud:5432/arkhos?sslmode=require"
  # Chave hex de 64 caracteres (32 bytes) gerada via: openssl rand -hex 32
  ARKHOS_MASTER_KEY: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  # Token Bearer Admin usado pelo arkhosctl para cadastrar clientes
  ARKHOS_ADMIN_TOKEN: "arkhos_adm_ALTERE_EM_PRODUCAO"
```

### Passo 3: `Deployment` Kubernetes (com `/healthz`, `/readyz` e Limite Constante de RAM)

Graças ao motor de streaming em chunks de `4 MB`, o consumo de RAM por requisição é constante ($O(1)$). Isso permite rodar múltiplos pods de alta vazão com limites enxutos e previsíveis de memória (`128Mi` request / `512Mi` limit).

Salve como `k8s-arkhos-deployment.yaml`:

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: arkhos
  namespace: arkhos-system
  labels:
    app.kubernetes.io/name: arkhos
spec:
  replicas: 3
  selector:
    matchLabels:
      app.kubernetes.io/name: arkhos
  template:
    metadata:
      labels:
        app.kubernetes.io/name: arkhos
    spec:
      serviceAccountName: default
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
        runAsGroup: 1000
        fsGroup: 1000
      containers:
        - name: arkhos
          image: ghcr.io/zarathon/arkhos:latest
          imagePullPolicy: IfNotPresent
          ports:
            - name: http
              containerPort: 8080
              protocol: TCP
          envFrom:
            - configMapRef:
                name: arkhos-config
            - secretRef:
                name: arkhos-secrets
          resources:
            requests:
              cpu: "250m"
              memory: "128Mi"
            limits:
              cpu: "1000m"
              memory: "512Mi"
          livenessProbe:
            httpGet:
              path: /healthz
              port: http
            initialDelaySeconds: 5
            periodSeconds: 10
            timeoutSeconds: 3
            failureThreshold: 3
          readinessProbe:
            httpGet:
              path: /readyz
              port: http
            initialDelaySeconds: 5
            periodSeconds: 5
            timeoutSeconds: 3
            failureThreshold: 3
          volumeMounts:
            - name: local-storage
              mountPath: /var/lib/arkhos/storage
      volumes:
        # Use emptyDir quando os clientes utilizarem AWS_S3 / GCP_GCS / AZURE_BLOB,
        # ou substitua por um PersistentVolumeClaim ReadWriteMany (RWX) para clientes LOCAL_DISK.
        - name: local-storage
          emptyDir: {}
```

### Passo 4: `Service`, `Ingress` (Suporte a Streaming de Grandes Arquivos) & `HorizontalPodAutoscaler`

Ao expor o Arkhos via NGINX Ingress Controller ou Load Balancer da Cloud, desative o buffer de request (`proxy-request-buffering: "off"`) e configure `proxy-body-size: "0"` para que uploads de múltiplos gigabytes fluam diretamente em stream para os pods do `arkhos`.

Salve como `k8s-arkhos-network-hpa.yaml`:

```yaml
apiVersion: v1
kind: Service
metadata:
  name: arkhos
  namespace: arkhos-system
spec:
  type: ClusterIP
  selector:
    app.kubernetes.io/name: arkhos
  ports:
    - name: http
      port: 80
      targetPort: http
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: arkhos-ingress
  namespace: arkhos-system
  annotations:
    nginx.ingress.kubernetes.io/proxy-body-size: "0"
    nginx.ingress.kubernetes.io/proxy-request-buffering: "off"
    nginx.ingress.kubernetes.io/proxy-buffering: "off"
    nginx.ingress.kubernetes.io/proxy-read-timeout: "3600"
    nginx.ingress.kubernetes.io/proxy-send-timeout: "3600"
spec:
  ingressClassName: nginx
  tls:
    - hosts:
        - vault.exemplo.com.br
      secretName: arkhos-tls-cert
  rules:
    - host: vault.exemplo.com.br
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: arkhos
                port:
                  name: http
---
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: arkhos-hpa
  namespace: arkhos-system
spec:
  scaleTargetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: arkhos
  minReplicas: 2
  maxReplicas: 10
  metrics:
    - type: Resource
      resource:
        name: cpu
        target:
          type: Utilization
          averageUtilization: 70
```

### Passo 5: Aplique os Manifestos e Cadastre seu Primeiro Cliente Cloud via `arkhosctl`

```bash
# 1. Aplique os manifestos no cluster Kubernetes
kubectl apply -f k8s-arkhos-config.yaml
kubectl apply -f k8s-arkhos-deployment.yaml
kubectl apply -f k8s-arkhos-network-hpa.yaml

# 2. Verifique o status do rollout e os probes /readyz
kubectl -n arkhos-system rollout status deployment/arkhos
kubectl -n arkhos-system get pods

# 3. Execute o arkhosctl dentro do cluster (ou via port-forward) para cadastrar um cliente AWS S3
kubectl -n arkhos-system exec -it deploy/arkhos -- \
  /usr/local/bin/arkhosctl \
  --server http://127.0.0.1:8080 \
  --admin-token "arkhos_adm_ALTERE_EM_PRODUCAO" \
  client create \
  --slug acme-corp \
  --name "Acme Corp Production" \
  --provider AWS_S3 \
  --bucket arkhos-acme-corp-prod \
  --provider-config '{"region":"us-east-1"}'
```
