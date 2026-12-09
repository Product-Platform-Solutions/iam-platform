# Build (from the repo root):
#   docker build -t identity-core apps/identity-core
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/identity-core ./cmd/identity-core

FROM scratch
COPY --from=build /out/identity-core /identity-core
USER 65532:65532
EXPOSE 8081
HEALTHCHECK --interval=5s --timeout=3s --retries=10 CMD ["/identity-core", "-healthcheck"]
ENTRYPOINT ["/identity-core"]
