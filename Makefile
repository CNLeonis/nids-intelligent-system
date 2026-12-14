PYTHON ?= python

.PHONY: check test typecheck lint lint-errors pytype

check: test typecheck lint-errors

test:
	$(PYTHON) -m unittest discover -s tests -v

typecheck:
	$(PYTHON) -m mypy --strict backend

lint:
	$(PYTHON) -m pylint backend

lint-errors:
	$(PYTHON) -m pylint backend --errors-only

pytype:
	$(PYTHON) -m pytype backend
