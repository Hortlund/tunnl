.PHONY: build test test-race lint smoke clean

build:
	go build -trimpath -o bin/tunnl ./cmd/tunnl
	go build -trimpath -o bin/tunnld ./cmd/tunnld

test:
	go test ./...

test-race:
	go test -race ./...

lint:
	go vet ./...

smoke:
	docker build -t tunnl-server:smoke .
	sh deploy/smoke.sh tunnl-server:smoke

clean:
	rm -rf bin dist
