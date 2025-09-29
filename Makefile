.PHONY: install run run-enhanced build-cpp clean

install:
	uv venv
	uv pip install -e .

run:
	sudo uv run python backend/app.py

run-enhanced:
	sudo uv run python backend/enhanced_app.py

build-cpp:
	./build.sh

clean:
	rm -rf __pycache__ .venv *.egg-info cpp/build