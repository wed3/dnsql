PYTHON ?= python3

.PHONY: run test bench
run:
	$(PYTHON) dnsql.py
test:
	$(PYTHON) -m unittest discover -s tests -v
bench:
	$(PYTHON) benchmark.py
