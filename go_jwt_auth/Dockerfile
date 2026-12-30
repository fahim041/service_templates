FROM golang:1.27-alpine AS build

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/api ./cmd/api

FROM alpine:3.21

RUN addgroup -S app && adduser -S -G app app && mkdir -p /app && chown app:app /app

COPY --from=build --chown=app:app /out/api /app/api

WORKDIR /app
USER app
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
	CMD wget -q -O - http://127.0.0.1:8080/livez >/dev/null || exit 1

ENTRYPOINT ["/app/api"]
