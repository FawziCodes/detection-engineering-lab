# make setup once, then: make lint convert test coverage dashboards
PYTHON ?= python3
SIGMA  := $(shell find rules/sigma -name '*.yml' 2>/dev/null)

.PHONY: all setup lint convert check test coverage dashboards site

all: convert dashboards coverage lint test

setup:
	$(PYTHON) -m pip install -r requirements.txt
	cd tools/kql && npm ci --no-audit --no-fund
	cd tools/splunk && npm ci --ignore-scripts --no-audit --no-fund

lint:
	yamllint -s .
	ruff check scripts tests
	ruff format --check scripts tests
ifneq ($(SIGMA),)
	sigma check --fail-on-error --fail-on-issues -x d3_fendtag -x number_as_string rules/sigma
	node tools/kql/check.js
	node tools/splunk/check.js
	$(PYTHON) scripts/check_spl.py
endif

convert:
	./scripts/convert.sh

test:
	$(PYTHON) -m pytest -q tests

coverage:
	$(PYTHON) scripts/gen_coverage.py

dashboards:
	$(PYTHON) scripts/build_dashboards.py
	$(PYTHON) scripts/build_splunk_demo.py

site:
	$(PYTHON) scripts/build_site.py

# What CI runs: everything above, but nothing is rewritten.
check: lint test
	./scripts/convert.sh --check
	$(PYTHON) scripts/build_dashboards.py --check
	$(PYTHON) scripts/build_splunk_demo.py --check
	$(PYTHON) scripts/gen_coverage.py --check
