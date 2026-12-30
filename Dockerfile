# syntax=docker/dockerfile:1

# Pinned multi-arch digests (refresh digests deliberately when updating base images).
FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal
COPY skill ./skill
ARG VERSION=0.2.0-dev
ARG COMMIT=docker
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags="-s -w -X github.com/talisk/droplane/internal/cli.Version=${VERSION} -X github.com/talisk/droplane/internal/cli.Commit=${COMMIT}" \
    -o /out/droplane ./cmd/droplane

FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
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
