# Mock upstream LLM as its own image. Build context: repository root.
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY gateway/go.mod gateway/go.sum ./
RUN go mod download
COPY gateway/ .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/mockllm ./cmd/mockllm

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/mockllm /usr/local/bin/mockllm
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/mockllm"]
