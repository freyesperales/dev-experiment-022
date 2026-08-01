# throughline — cross-channel MCP taint auditor
# Pure stdlib; pytest is the only dev dependency.

PY ?= python

.PHONY: run clean trojan test audit help

help:
	@echo "make run     - audit the trojan capture (the interesting one)"
	@echo "make clean   - audit the benign reference capture (scores 100/A)"
	@echo "make test    - run the test suite"
	@echo "make audit F=path/to/capture.json - audit an arbitrary capture"

run trojan:
	$(PY) -m throughline captures/trojan_session.json || true

clean:
	$(PY) -m throughline captures/reference_clean.json

test:
	$(PY) -m pytest -q

audit:
	$(PY) -m throughline $(F)
