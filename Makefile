# soc-alert-triage — Makefile
#
# The Assembly fast core is OPTIONAL: `make test` and `make demo` work
# without it (fastcore.py falls back to pure Python). `make asm` builds
# libsocfast.so from asm/socfast.asm with NASM + gcc.

PYTHON ?= python3
LIB    := soc_triage/libsocfast.so

.PHONY: all asm test demo clean

all: asm test

# Assemble the NASM module and link the shared library.
asm: $(LIB)

$(LIB): asm/socfast.asm build_asm.sh
	./build_asm.sh

# Full test suite (old tests + fastcore tests).
test:
	$(PYTHON) -m unittest discover -s tests -v

# End-to-end demo on the example alerts.
demo:
	$(PYTHON) examples/demo.py

clean:
	rm -rf build $(LIB) soc_triage/__pycache__ tests/__pycache__ \
		examples/__pycache__ __pycache__ .pytest_cache
	find . -name '*.pyc' -delete
