FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /autodetect ./cmd/autodetect
FROM alpine:3.22
RUN apk add --no-cache postgresql17-client openssh-client && addgroup -S app && adduser -S -G app app && mkdir -p /app/data/rules /app/backups && chown -R app:app /app
COPY --from=build /autodetect /usr/local/bin/autodetect
COPY --chmod=755 deploy/container-entrypoint.sh /usr/local/bin/autodetect-entrypoint
USER app
WORKDIR /app
ENTRYPOINT ["autodetect-entrypoint"]
