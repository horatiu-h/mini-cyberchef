# mini-cyberchef (mcc) - static, dependency-free CyberChef-like CLI
#
#   make            Linux: static binary using musl-gcc if available, else gcc -static (glibc)
#                   macOS: Apple clang, linked only against libSystem (Apple has no static executables)
#                   Windows: MinGW-w64 gcc (MSYS2 UCRT64), static bin/mcc.exe; cross: make CC=x86_64-w64-mingw32-gcc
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

# Windows target (native MSYS2/MinGW or a cross compiler): .exe, bcrypt for randomness, UTF-8 manifest
MACHINE := $(shell $(CC) -dumpmachine 2>/dev/null)
ifneq ($(findstring mingw,$(MACHINE)),)
  EXE      := .exe
  STATIC   := -static
  LINKDESC := static, Windows
  WINDRES  ?= $(firstword $(shell command -v $(MACHINE)-windres windres 2>/dev/null))
  RES      := bin/mcc-res.o
  WINLIBS  := -lbcrypt
  WINDEFS  := -D__USE_MINGW_ANSI_STDIO=1
  STRIP    := $(firstword $(shell command -v $(MACHINE)-strip strip 2>/dev/null))
endif
BIN     := bin/mcc$(EXE)

CSTD    := -std=gnu11
WARN    := -Wall -Wextra -Wformat=2 -Wshadow -Wundef -Wpointer-arith -Wstrict-prototypes \
           -Wmissing-prototypes -Wold-style-definition -Wimplicit-fallthrough \
           -Wno-format-nonliteral -Wno-missing-field-initializers
WERR    := -Werror=format-security -Werror=implicit-function-declaration -Werror=return-type \
           -Werror=incompatible-pointer-types
CFLAGS  ?= -O2
CFLAGS  += $(CSTD) $(WARN) $(WERR) $(WINDEFS) -D_FORTIFY_SOURCE=2 -fstack-protector-strong
LDLIBS  := -lm $(WINLIBS)

all: $(BIN)

$(BIN): $(SRC) $(HDR) $(RES)
	@mkdir -p bin
	$(CC) $(CFLAGS) $(STATIC) -o $@ $(SRC) $(RES) $(LDFLAGS) $(LDLIBS)
	@$(STRIP) $@ 2>/dev/null || true
	@echo "built $@ with $(CC) ($(LINKDESC))"

bin/mcc-res.o: src/mcc.rc src/mcc.manifest
	@mkdir -p bin
	$(WINDRES) --preprocessor="$(CC)" --preprocessor-arg=-E --preprocessor-arg=-xc -O coff -o $@ src/mcc.rc

dynamic: $(SRC) $(HDR)
	@mkdir -p bin
	$(CC) $(CFLAGS) -o $(BIN) $(SRC) $(LDFLAGS) $(LDLIBS)

debug: $(SRC) $(HDR)
	@mkdir -p bin
	$(SANCC) $(CSTD) $(WARN) -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
	    -o bin/mcc-debug $(SRC) $(LDLIBS)

test: $(BIN)
	@bash tests/run_tests.sh $(BIN)

docs: $(BIN)
	@bash tools/gen-docs.sh $(BIN)

install: $(BIN)
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 755 $(BIN) $(DESTDIR)$(PREFIX)/bin/mcc$(EXE)

clean:
	rm -rf bin

.PHONY: all dynamic debug test docs install clean
