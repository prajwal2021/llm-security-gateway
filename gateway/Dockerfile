# --- build -----------------------------------------------------------------
FROM golang:1.27-alpine AS build
WORKDIR /src

# Dependencies first: this layer is rebuilt only when go.mod/go.sum change,
# not on every source edit.
COPY go.mod go.sum ./
RUN go mod download

COPY . .
# CGO off -> fully static binaries that run on a base image with no libc.
# -trimpath and -s -w drop local paths and debug tables from the binary.
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ ./cmd/...

# --- runtime ---------------------------------------------------------------
# Distroless static: no shell, no package manager, CA certificates included.
# The attack surface of the container is the Go binary and nothing else.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/gateway /out/mockllm /out/auditctl /out/loadgen /usr/local/bin/
COPY config/gateway.json /etc/llmsec/gateway.json
ENV GATEWAY_CONFIG=/etc/llmsec/gateway.json
USER nonroot:nonroot
EXPOSE 8080 9100
ENTRYPOINT ["/usr/local/bin/gateway"]
