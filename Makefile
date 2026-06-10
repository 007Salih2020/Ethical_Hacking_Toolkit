PYTHON ?= python3
PORT ?= 8501

.PHONY: install lint security test run-cli run-ui run-demo clean

install:
	$(PYTHON) -m venv venv
	venv/bin/pip install -r requirements.txt

lint:
	venv/bin/ruff check .

security:
	venv/bin/bandit -r app cli.py ui.py

test:
	venv/bin/pytest -q

run-cli:
	venv/bin/python cli.py --help

run-ui:
	./start.sh $(PORT)

run-demo:
	venv/bin/python cli.py pipeline --target demo.internal --type full

clean:
	find . -type d -name "__pycache__" -prune -exec rm -rf {} +
	find . -type d -name ".pytest_cache" -prune -exec rm -rf {} +
	rm -rf .cache .streamlit-cache outputs/*.json outputs/*.md outputs/*.html outputs/*.pdf
