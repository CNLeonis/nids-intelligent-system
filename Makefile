PYTHON ?= python

.PHONY: check typecheck lint lint-errors pytype

check: typecheck lint-errors

typecheck:
	$(PYTHON) -m mypy --strict backend

lint:
	$(PYTHON) -m pylint backend

lint-errors:
	$(PYTHON) -m pylint backend --errors-only

pytype:
	$(PYTHON) -m pytype backend
