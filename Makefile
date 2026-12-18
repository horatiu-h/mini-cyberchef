# mini-cyberchef (mcc) - static, dependency-free CyberChef-like CLI
#
#   make            Linux: static binary using musl-gcc if available, else gcc -static (glibc)
#                   macOS: Apple clang, linked only against libSystem (Apple has no static executables)
#   make dynamic    regular dynamically linked build (for development)
#   make debug      ASan + UBSan build (bin/mcc-debug)
#   make test       run the test suite against bin/mcc
#   make docs       regenerate docs/OPERATIONS.md from the binary
#   make install    copy bin/mcc to $(PREFIX)/bin (default /usr/local)

PREFIX  ?= /usr/local
SRC     := $(wildcard src/*.c)
HDR     := $(wildcard src/*.h)

UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
  # macOS supports no fully static executables; libSystem is present on every Mac
  ifeq ($(origin CC),default)
    CC := cc
  endif
  STATIC   :=
  STRIP    := strip -x
  LINKDESC := dynamic, libSystem only
  SANCC    := cc
else
  MUSL_CC := $(shell command -v musl-gcc 2>/dev/null)
  ifeq ($(origin CC),default)
    ifneq ($(MUSL_CC),)
      CC := musl-gcc
    else
      CC := gcc
    endif
  endif
  STATIC   := -static
  STRIP    := strip
  LINKDESC := static
  SANCC    := gcc
endif

CSTD    := -std=gnu11
WARN    := -Wall -Wextra -Wformat=2 -Wshadow -Wundef -Wpointer-arith -Wstrict-prototypes \
           -Wmissing-prototypes -Wold-style-definition -Wimplicit-fallthrough \
           -Wno-format-nonliteral -Wno-missing-field-initializers
WERR    := -Werror=format-security -Werror=implicit-function-declaration -Werror=return-type \
           -Werror=incompatible-pointer-types
CFLAGS  ?= -O2
CFLAGS  += $(CSTD) $(WARN) $(WERR) -D_FORTIFY_SOURCE=2 -fstack-protector-strong
LDLIBS  := -lm

all: bin/mcc

bin/mcc: $(SRC) $(HDR)
	@mkdir -p bin
	$(CC) $(CFLAGS) $(STATIC) -o $@ $(SRC) $(LDFLAGS) $(LDLIBS)
	@$(STRIP) $@ 2>/dev/null || true
	@echo "built $@ with $(CC) ($(LINKDESC))"

dynamic: $(SRC) $(HDR)
	@mkdir -p bin
	$(CC) $(CFLAGS) -o bin/mcc $(SRC) $(LDFLAGS) $(LDLIBS)

debug: $(SRC) $(HDR)
	@mkdir -p bin
	$(SANCC) $(CSTD) $(WARN) -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
	    -o bin/mcc-debug $(SRC) $(LDLIBS)

test: bin/mcc
	@bash tests/run_tests.sh bin/mcc

docs: bin/mcc
	@bash tools/gen-docs.sh bin/mcc

install: bin/mcc
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 755 bin/mcc $(DESTDIR)$(PREFIX)/bin/mcc

clean:
	rm -rf bin

.PHONY: all dynamic debug test docs install clean
