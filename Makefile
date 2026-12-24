# Tamga — top-level Makefile
# Wraps the common Go + JS workflows so contributors have a single
# entry point for dev, test, load and supply-chain audit tasks.

PROXY_DIR     := proxy
DASHBOARD_DIR := dashboard
K6_IMAGE      := grafana/k6:latest
LOADTEST_URL  ?= http://localhost:8443
LOADTEST_VUS  ?= 25
LOADTEST_DUR  ?= 30s

.PHONY: help build test redteam redteam-report redteam-classifier-report dashboard-build dashboard-test \
        test-load vuln lint clean tidy classifier-test analyzer-test extension-test sdk-test

help:
	@echo "Tamga Makefile targets:"
	@echo "  build             Build the Go proxy binary (./bin/tamga)"
	@echo "  test              Run all Go unit tests with race detector"
	@echo "  redteam           Run the red-team prompt runner"
	@echo "  dashboard-build   Build the Next.js dashboard"
	@echo "  dashboard-test    Lint, typecheck and unit-test the dashboard"
	@echo "  classifier-test   Run the classifier service's tests (stand-in model)"
	@echo "  analyzer-test     Run the analyzer tests"
	@echo "  extension-test    Run the browser extension tests"
	@echo "  sdk-test          Run the Python and TypeScript SDK tests"
	@echo "  test-load         Run k6 load test against LOADTEST_URL"
	@echo "  vuln              govulncheck + npm audit (production deps)"
	@echo "  lint              go vet + eslint"
	@echo "  tidy              go mod tidy + npm install"
	@echo "  clean             Remove build artefacts"

# What the binary reports as its version. Empty here: a local build says
# "dev+<commit>" (the Go tool reads the commit from the checkout). A release
# names itself: make build VERSION=v0.9.0
VERSION   ?=
BUILDINFO := github.com/yatuk/tamga/internal/buildinfo

build:
	cd $(PROXY_DIR) && go build -ldflags "-X $(BUILDINFO).Version=$(VERSION)" -o ../bin/tamga ./cmd/tamga

test:
	cd $(PROXY_DIR) && go test -race ./...

redteam:
	cd $(PROXY_DIR) && go run ./cmd/redteam
	# Evasion corpus: whole request bodies per evasion class (testdata/redteam/evasion_corpus.jsonl).
	cd $(PROXY_DIR) && go test -count=1 -v -run TestEvasionCorpus ./cmd/redteam/ | grep -v '"level"'

# Regenerate the public benchmark artefact shipped under docs/benchmarks/.
# Run this before releasing a new scanner change so the published numbers
# track what CI enforces.
redteam-report:
	cd $(PROXY_DIR) && go run ./cmd/redteam \
		-in ./testdata/redteam/prompts.csv \
		-json ../docs/benchmarks/redteam_latest.json \
		-min-precision 0 -min-recall 0
	cd $(PROXY_DIR) && go run ./cmd/redteam \
		-in ./testdata/redteam/holdout.csv \
		-json ../docs/benchmarks/redteam_holdout.json \
		-min-precision 0 -min-recall 0

# Measure-only evasion benchmark from the 2026-12 red-team (not a CI gate):
# many obfuscation / paraphrase / non-EN-TR-DE-RU injection families the rules
# currently miss. Tracks recall over time; thresholds stay 0 so it never fails.
redteam-evasion-report:
	cd $(PROXY_DIR) && go run ./cmd/redteam \
		-in ./testdata/redteam/injection_evasion_2026-12.csv \
		-json ../docs/benchmarks/redteam_evasion_2026-12.json \
		-min-precision 0 -min-recall 0

# Rules plus the inline classifier. Needs the classifier service reachable at
# CLASSIFIER_ADDR (default localhost:50052) with a model loaded.
CLASSIFIER_ADDR ?= localhost:50052
redteam-classifier-report:
	cd $(PROXY_DIR) && go run ./cmd/redteam \
		-in ./testdata/redteam/prompts.csv -classifier $(CLASSIFIER_ADDR) \
		-json ../docs/benchmarks/redteam_classifier_latest.json
	cd $(PROXY_DIR) && go run ./cmd/redteam \
		-in ./testdata/redteam/holdout.csv -classifier $(CLASSIFIER_ADDR) \
		-json ../docs/benchmarks/redteam_classifier_holdout.json

# The classifier service's tests. They use a stand-in for the model, so no
# model is downloaded. Mirrors .github/workflows/classifier-ci.yml; needs
# classifier/requirements.txt and pytest installed.
classifier-test:
	cd classifier && python -m pytest -q tests

# Needs analyzer/requirements.txt and pytest installed.
analyzer-test:
	cd analyzer && python -m pytest -q tests

# Uses the Node.js built-in test runner. Needs Node.js 24.
extension-test:
	cd extension && node --test

# Needs the Python SDK installed with its dev extras and npm ci run
# in sdk/typescript/tamga-client.
sdk-test:
	cd sdk/python && python -m pytest -q tests
	cd sdk/typescript/tamga-client && npm test

dashboard-build:
	cd $(DASHBOARD_DIR) && npm run build

# The checks of the unit-tests job in .github/workflows/dashboard-tests.yml,
# short of the build.
dashboard-test:
	cd $(DASHBOARD_DIR) && npm run lint
	cd $(DASHBOARD_DIR) && npm run type-check
	cd $(DASHBOARD_DIR) && npm run test:run

test-load:
	@echo "Running k6 against $(LOADTEST_URL) ($(LOADTEST_VUS) VUs for $(LOADTEST_DUR))"
	k6 run -e URL=$(LOADTEST_URL) -e VUS=$(LOADTEST_VUS) -e DURATION=$(LOADTEST_DUR) \
		scripts/loadtest.js

vuln:
	@echo "→ go govulncheck"
	cd $(PROXY_DIR) && go install golang.org/x/vuln/cmd/govulncheck@v1.7.0
	GOVULNCHECK="$$(go env GOPATH)/bin/govulncheck" scripts/govulncheck.sh
	@echo "→ npm audit (production)"
	cd $(DASHBOARD_DIR) && npm audit --production || true

lint:
	cd $(PROXY_DIR) && go vet ./...
	cd $(DASHBOARD_DIR) && npm run lint

tidy:
	cd $(PROXY_DIR) && go mod tidy
	cd $(DASHBOARD_DIR) && npm install

clean:
	rm -rf bin $(PROXY_DIR)/bin $(DASHBOARD_DIR)/.next
