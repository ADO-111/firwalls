# --- panel UI ---
FROM node:22-alpine AS ui
WORKDIR /ui
COPY frontend/package*.json ./
RUN npm install --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# --- Go binary ---
FROM golang:1.25-alpine AS go
WORKDIR /src
COPY backend/ ./
# go.sum is generated on the first build if it is not committed yet.
RUN go mod tidy && go vet ./... && go test ./... && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/separ ./cmd/separ

# --- runtime ---
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=go /out/separ /separ
COPY --from=ui /ui/dist /panel
ENV STATIC_DIR=/panel
EXPOSE 8080 8000
ENTRYPOINT ["/separ"]
