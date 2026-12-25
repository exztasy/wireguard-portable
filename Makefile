.PHONY: test windows windows-arm64 preview clean

test:
	go test -v -race ./...

windows:
	bash scripts/build-windows.sh amd64

windows-arm64:
	bash scripts/build-windows.sh arm64

preview:
	go run ./cmd/wireguard-portable --listen 127.0.0.1:18420 --portable-dir ./data

clean:
	rm -rf dist internal/tunnel/wintun_embed
