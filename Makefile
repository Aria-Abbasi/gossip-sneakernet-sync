PYTHON ?= python3
PIP ?= $(PYTHON) -m pip

.PHONY: install test lint run clean

install:
	$(PIP) install -e ".[test,lan]"

test:
	$(PYTHON) -m pytest -q

lint:
	$(PYTHON) -m compileall -q mesh tests

run:
	$(PYTHON) -m mesh.cli serve --host $(or $(MESH_HOST),127.0.0.1) --port $(or $(MESH_PORT),8422)

clean:
	rm -rf build dist .pytest_cache __pycache__ mesh/__pycache__ tests/__pycache__
