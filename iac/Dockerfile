# syntax=docker/dockerfile:1

# Stage 1: Build Arkhos server and CLI binaries
FROM golang:1.26-alpine AS builder

WORKDIR /workspace/src

COPY src/go.mod src/go.sum ./
RUN go mod download

COPY src/ ./

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /workspace/dist/arkhos ./cmd/arkhos && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /workspace/dist/arkhosctl ./cmd/arkhosctl

# Stage 2: Minimal runtime image
FROM alpine:3.21

RUN apk --no-cache add ca-certificates tzdata && \
    addgroup -S arkhos && adduser -S -G arkhos arkhos && \
    mkdir -p /var/lib/arkhos/storage && \
    chown -R arkhos:arkhos /var/lib/arkhos

COPY --from=builder /workspace/dist/arkhos /usr/local/bin/arkhos
COPY --from=builder /workspace/dist/arkhosctl /usr/local/bin/arkhosctl

USER arkhos
WORKDIR /var/lib/arkhos

ENV ARKHOS_PORT=8080 \
    ARKHOS_LOCAL_STORAGE_DIR=/var/lib/arkhos/storage

EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/arkhos"]
