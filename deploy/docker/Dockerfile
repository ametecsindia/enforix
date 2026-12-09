# ENFORIX server image: licence-manager (Licence API + Central + Customer Portal).
# Build from the repository root:  docker build -f deploy/docker/Dockerfile -t enforix/licence-manager:<version> .
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.Version=${VERSION}" -o /out/licence-manager ./cmd/licence-manager

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/licence-manager /licence-manager
USER nonroot:nonroot
EXPOSE 8081 8082 8083
HEALTHCHECK NONE
ENTRYPOINT ["/licence-manager"]
