all:
	make build_init
	make build_backend

build_init:
	go get ./...
	go generate -x ./server/...

export TZ='America/New_York'
BUILD_DATE=$(shell date +%Y-%m-%d@%H:%M:%S%z)
GO_LDFLAGS=-X github.com/mickael-kerjean/filestash/server/build.Date=$(BUILD_DATE)

build_backend:
	CGO_ENABLED=1 go build --tags "fts5" -ldflags="$(GO_LDFLAGS)" -o dist/filestash cmd/main.go
build_backend_arm64:
	CGO_ENABLED=1 GOOS=linux GOARCH=arm GOARM=7 CC=arm-linux-gnueabihf-gcc go build -ldflags="$(GO_LDFLAGS)" -o dist/filestash cmd/main.go

build_backend_amd64:
	GOOS=linux CGO_ENABLED=1 GOARCH=amd64 CC=gcc go build -ldflags="$(GO_LDFLAGS)" -o dist/filestash cmd/main.go