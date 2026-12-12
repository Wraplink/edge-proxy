FROM golang:1.26-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/edge-proxy ./cmd/edge-proxy
RUN install -d -o 10001 -g 10001 -m 0700 /out/usage && touch /out/usage/.keep

FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder --chown=10001:10001 /out/usage/ /var/lib/wraplink/
COPY --from=builder /out/edge-proxy /edge-proxy
COPY --from=builder --chown=10001:10001 /out/usage /var/lib/content-protection
USER 10001:10001
HEALTHCHECK --interval=10s --timeout=3s CMD ["/edge-proxy", "healthcheck"]
ENTRYPOINT ["/edge-proxy"]
