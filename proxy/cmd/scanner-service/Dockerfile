# Stage 1 — build the binary.
FROM golang:1.27-alpine@sha256:5f45016684b61f62471a0fb44e9f5db16a4583df2cd2897c8e601123415c124d AS builder
WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o scanner-service ./cmd/scanner-service

# Stage 2 — minimal runtime.
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

LABEL org.opencontainers.image.title="Tamga scanner service" \
      org.opencontainers.image.description="Standalone gRPC scanner service of the Tamga LLM security proxy" \
      org.opencontainers.image.source="https://github.com/yatuk/tamga" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
RUN apk add --no-cache ca-certificates tzdata wget
RUN adduser -D -u 1001 tamga
COPY --from=builder /build/scanner-service /usr/local/bin/scanner-service
RUN GRPC_HEALTH_PROBE_VERSION=v0.4.24 && \
    wget -q -O /bin/grpc_health_probe https://github.com/grpc-ecosystem/grpc-health-probe/releases/download/${GRPC_HEALTH_PROBE_VERSION}/grpc_health_probe-linux-amd64 && \
    echo "7e564681110ee4563637457b91e42f62f96b79618a835bb05ae2305acdcc3db0  /bin/grpc_health_probe" | sha256sum -c - && \
    chmod +x /bin/grpc_health_probe
WORKDIR /app
USER tamga
EXPOSE 50052
HEALTHCHECK --interval=15s --timeout=5s --start-period=5s --retries=3 \
    CMD ["grpc_health_probe", "-addr=localhost:50052"]
ENTRYPOINT ["scanner-service"]
