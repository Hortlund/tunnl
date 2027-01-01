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

.PHONY: docs
docs:
	python3 -m venv .data/docs-env
	.data/docs-env/bin/python -m pip install -r site/requirements.txt
	.data/docs-env/bin/python site/build.py

.PHONY: validate deploy stability stability-24h compatibility
validate deploy:
	cd deploy && python3 ops/launch.py $@

stability:
	python3 scripts/stability.py

stability-24h:
	python3 scripts/stability.py --seconds 86400

compatibility: build
	docker build -t tunnl-server:compatibility .
	python3 scripts/compatibility.py self-update
	python3 scripts/compatibility.py relay tunnl-server:compatibility bin/tunnl
