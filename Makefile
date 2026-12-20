.PHONY: run test build fmt
run:
	go run ./cmd/sentinel
build:
	go build -o bin/sentinel ./cmd/sentinel
test:
	go test ./...
fmt:
	gofmt -w ./cmd ./internal
