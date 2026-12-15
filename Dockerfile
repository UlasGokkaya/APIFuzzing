# syntax=docker/dockerfile:1

# ---- build stage -----------------------------------------------------------
FROM golang:1.27-alpine AS build

WORKDIR /src

# Cache module downloads in their own layer.
COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -ldflags "-s -w -X main.version=${VERSION}" \
    -o /out/apifuzz ./cmd/apifuzz

# ---- runtime stage ---------------------------------------------------------
FROM gcr.io/distroless/static-debian12:nonroot

ARG VERSION=dev
LABEL org.opencontainers.image.title="apifuzz" \
      org.opencontainers.image.description="OpenAPI-driven HTTP fuzzer with JSON and HTML reports" \
      org.opencontainers.image.source="https://github.com/example/apifuzz" \
      org.opencontainers.image.version="${VERSION}"

COPY --from=build /out/apifuzz /apifuzz
COPY target/openapi.yaml /specs/target.yaml

ENTRYPOINT ["/apifuzz"]
CMD ["--help"]
