# syntax=docker/dockerfile:1

# The build context is the repository root:
#   docker build -f target/Dockerfile .
FROM golang:1.27-alpine AS build

WORKDIR /src

# Cache module downloads in their own layer.
COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -ldflags "-s -w" \
    -o /out/target ./target

# ---- runtime stage ---------------------------------------------------------
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=build /out/target /target

EXPOSE 8080
EXPOSE 9090
ENV ADDR=:8080

ENTRYPOINT ["/target"]
