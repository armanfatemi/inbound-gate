# syntax=docker/dockerfile:1
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X github.com/armanfatemi/inbound-gate/internal/version.Version=${VERSION}" \
    -o /out/gate ./cmd/gate
# Empty data directory owned by the nonroot user, so a fresh volume is writable.
RUN mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/gate /usr/local/bin/gate
COPY --from=build --chown=65532:65532 /out/data /var/lib/gate
WORKDIR /var/lib/gate
# Webhook listener and admin listener (metrics, health, quarantine API).
EXPOSE 8080 9090
VOLUME ["/var/lib/gate"]
ENTRYPOINT ["/usr/local/bin/gate"]
CMD ["serve", "--config", "/etc/gate/gate.yaml"]
