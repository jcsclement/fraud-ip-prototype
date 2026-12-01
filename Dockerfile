# One image, three binaries: fraudsvc, detector, generator.
FROM golang:1.26.11-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ ./cmd/...

FROM alpine:3.24
RUN adduser -D -u 10001 app
COPY --from=build /out/ /usr/local/bin/
USER app
