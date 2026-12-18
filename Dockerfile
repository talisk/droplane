# syntax=docker/dockerfile:1

FROM golang:alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=0.1.0
ARG COMMIT=docker
RUN CGO_ENABLED=0 go build \
    -ldflags="-s -w -X github.com/talisk/droplane/internal/cli.Version=${VERSION} -X github.com/talisk/droplane/internal/cli.Commit=${COMMIT}" \
    -o /out/droplane ./cmd/droplane

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -S droplane \
    && adduser -S -G droplane -h /data droplane \
    && mkdir -p /data \
    && chown -R droplane:droplane /data

COPY --from=builder /out/droplane /usr/local/bin/droplane

USER droplane
WORKDIR /data
ENV DROPLANE_LISTEN=0.0.0.0:8090 \
    DROPLANE_DATA_DIR=/data

EXPOSE 8090
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8090/healthz >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/droplane"]
CMD ["serve"]
