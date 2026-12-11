
# Build stage
FROM golang:1.26-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /app/server .

# Runtime stage
FROM alpine:3.21

RUN apk --no-cache add ca-certificates

WORKDIR /app

COPY --from=builder /app/server /app/server

# Static files
COPY --from=builder /src/a.txt /app/a.txt
COPY --from=builder /src/test.png /app/test.png

EXPOSE 8080

ENTRYPOINT ["/app/server"]