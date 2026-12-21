ifeq ($(OS),Windows_NT)
SHELL := C:/PROGRA~1/Git/bin/bash.exe
.SHELLFLAGS := -eu -o pipefail -c
endif

export RATE DURATION CONCURRENCY URL PROXY

.PHONY: setup keys lab-up lab-down lab-status build test vet e2e token \
        load-rsa load-ecc load-mldsa44 load-mldsa65 load-mldsa87 load-eddsa load-mixed mixed benchmark

setup:
	go mod download

keys:
	go run ./keys

lab-up:
	bash scripts/start-local.sh

lab-down:
	bash scripts/stop-local.sh

lab-status:
	bash scripts/status-local.sh

build:
	bash scripts/build.sh

test:
	go test ./...

vet:
	go vet ./...

e2e:
	bash scripts/e2e.sh

token:
	go run ./token-gen $(ARGS)

load-rsa:
	bash load.sh PS256

load-ecc:
	bash load.sh ES256

load-mldsa44:
	bash load.sh ML-DSA-44

load-mldsa65:
	bash load.sh ML-DSA-65

load-mldsa87:
	bash load.sh ML-DSA-87

load-eddsa:
	bash load.sh EdDSA

load-mixed:
	bash load-mixed.sh

mixed: load-mixed

benchmark:
	bash scripts/benchmark.sh
