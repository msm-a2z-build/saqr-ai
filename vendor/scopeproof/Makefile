.PHONY: demo test serve plan clean
demo:
	python3 -m scopeproof demo --out out
test:
	python3 -m unittest discover -s tests -v
serve:
	python3 -m scopeproof serve --port 8787
plan:
	python3 -m scopeproof plan --engagement engagement.json

skills:
	python3 -m scopeproof skills verify
	python3 -m scopeproof skills list
clean:
	rm -rf out data __pycache__ scopeproof/__pycache__ tests/__pycache__
