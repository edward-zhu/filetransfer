.PHONY: build test clean

build:
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/lansend-darwin-arm64 ./cmd/lansend
	CGO_ENABLED=0 GOOS=linux  GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/lansend-linux-amd64 ./cmd/lansend
	cp dist/lansend-darwin-arm64 ./lansend
	@ls -lh dist/lansend-darwin-arm64 dist/lansend-linux-amd64

test:
	go test -v -race ./...

clean:
	rm -rf dist lansend
