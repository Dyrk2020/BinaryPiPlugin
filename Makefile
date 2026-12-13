PYTHON ?= .venv/bin/python
IDADIR ?= /opt/ida-pro-9.4
ENV := IDADIR=$(IDADIR) PYTHONPATH=$(CURDIR)/server:$(IDADIR)/idalib/python

.PHONY: all build-native selftest test qa-bundle pilot clean

all: build-native test qa-bundle pilot

build-native:
	gcc -shared -fPIC -O2 -Wall -Wextra -Werror -o native/cmp.so native/cmp_interpose.c -ldl -lpthread
	gcc -O2 -Wall -Wextra -Werror -o native/insn_cmp_tracer native/insn_cmp_tracer.c

selftest:
	$(ENV) $(PYTHON) -m pi_ida.cli selftest
	$(PYTHON) eval/score.py --selftest

test: build-native
	$(ENV) $(PYTHON) -m pytest -v tests/

qa-bundle: build-native
	$(ENV) $(PYTHON) fixtures/retained_state_qa/build_qa_bundle.py
	./fixtures/retained_state_qa/verify_no_ida.sh

pilot: build-native
	$(ENV) $(PYTHON) -m pi_ida.cli audit-pilot --out var/pilot_report.json

clean:
	rm -rf .pytest_cache build dist server/*.egg-info
	find server tests -name "__pycache__" -type d -exec rm -rf {} +
