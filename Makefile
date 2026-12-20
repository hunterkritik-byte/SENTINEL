.PHONY: run test build build-cli fmt
run:
	go run ./cmd/sentinel
build:
	mkdir -p bin
	go build -trimpath -o bin/sentinel ./cmd/sentinel
build-cli:
	mkdir -p bin
	go build -trimpath -o bin/sentinelctl ./cmd/sentinelctl
test:
	go test -race -cover ./...
fmt:
	gofmt -w $$(find . -name '*.go' -type f)
