.PHONY: build test lint fmt tidy run
build:
	go build -o ./bin/step-ocsp ./cmd/step-ocsp
test:
	go test ./...
lint:
	golangci-lint run
fmt:
	golangci-lint fmt
tidy:
	go mod tidy
run: build
	./bin/step-ocsp run --config config.example.yaml
