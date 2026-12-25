.PHONY: verify

# Recompute and check every published benchmark number.
verify:
	python3 benchmarks/verify.py
