# mini-cyberchef (`mcc`)

A command-line take on [CyberChef](https://gchq.github.io/CyberChef/) in a **single static Linux
binary**: around 430 KB, written in plain C, with **no runtime, no libraries and no Python**. Copy it to
any x86-64 Linux machine (an old server, a minimal container, a rescue system or an air-gapped host)
and it runs.

It covers **220 operations**: encodings (Base64/32/58/62/85/45, hex, hexdumps, URL, HTML, Punycode…),
compression (gzip, zlib, deflate, bzip2, xz/lzma, lz4, zip, tar), encryption (AES incl. GCM, DES/3DES,
Blowfish, RC4, ChaCha20, Salsa20, openssl-compatible `enc`, Fernet, JWT), hashing (MD5 to SHA-3, BLAKE2,
RIPEMD, SM3, HMAC, ~37 CRCs, PBKDF2, scrypt, bcrypt), text/regex tools, IOC extractors, classical
ciphers, timestamps, JSON/CSV/XML, ASN.1, TOTP, and CyberChef's **Magic** auto-decoder. Operations chain
into **recipes**, as in CyberChef, and it reads CyberChef's own recipe formats.

```console
$ echo -n 'Hello, World!' | mcc to_base64
SGVsbG8sIFdvcmxkIQ==

$ mcc -i blob.b64 from_base64 gunzip -o blob.bin                     # decode + decompress to a file

$ mcc -i blob.b64 "From_Base64('A-Za-z0-9+/=',true)Gunzip()"         # CyberChef recipe, pasted as is

$ mcc -s 'hidden text' gzip to_base64 | mcc 'magic(3, true)'         # let Magic work it out
hidden text
```

---

## Contents

- [Why](#why)
- [Install](#install)
- [Quick start](#quick-start)
- [Command-line options](#command-line-options)
- [Recipes](#recipes)
- [Arguments](#arguments)
- [Input, output and pipes](#input-output-and-pipes)
- [Flow control: fork / merge, magic](#flow-control-fork--merge-magic)
- [Operations overview](#operations-overview)
- [Cookbook](#cookbook)
- [Compatibility notes](#compatibility-notes)
- [Building, testing, project layout](#building-testing-project-layout)
- [Limitations](#limitations)

Full per-operation reference (arguments, defaults, examples): **[docs/OPERATIONS.md](docs/OPERATIONS.md)**.
The same information is built into the binary: `mcc -L`, `mcc -H <op>` and `mcc -E`.

## Why

CyberChef is excellent but lives in a browser. The existing command-line ports are few, and most depend
on a Python or Node runtime that tends to break as library versions move. `mcc` is meant for the places
where you cannot or will not install anything:

- **one file, zero dependencies:** statically linked against musl, so it runs on any x86-64 Linux kernel
  regardless of distribution or libc version;
- **a Unix filter:** reads stdin, writes stdout, binary-safe, fits in pipelines and scripts, sensible exit
  codes;
- **everything implemented in-tree:** crypto, compression and regex code are part of the source, checked
  against known test vectors and against the reference tools (`openssl`, `gzip`, `bzip2`, `xz`, coreutils,
  Python's `hashlib`/`cryptography`/`bcrypt`).

## Install

### Prebuilt binary (x86-64 Linux)

Each [GitHub release](https://github.com/horatiu-h/mini-cyberchef/releases) has static musl binaries for x86-64
(`mcc-linux-x86_64`) and ARM64 (`mcc-linux-aarch64`: Raspberry Pi 4/5 with a 64-bit OS, AWS Graviton, Ampere, ...)
that run on any Linux distribution, with no libraries needed:

```sh
ARCH=$(uname -m)    # x86_64 or aarch64
gh release download --repo horatiu-h/mini-cyberchef --pattern "mcc-linux-$ARCH" --pattern SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
chmod +x mcc-linux-$ARCH && sudo mv mcc-linux-$ARCH /usr/local/bin/mcc
mcc -V
```

On **macOS** (11 Big Sur or later) use `mcc-macos-arm64` (Apple Silicon) or `mcc-macos-x86_64` (Intel). Apple has no
fully static executables, so these link only against `libSystem`, which every Mac has; nothing else is needed:

```sh
ARCH=$(uname -m)    # arm64 or x86_64
gh release download --repo horatiu-h/mini-cyberchef --pattern "mcc-macos-$ARCH" --pattern SHA256SUMS
grep " mcc-macos-$ARCH\$" SHA256SUMS | shasum -a 256 -c
chmod +x mcc-macos-$ARCH && sudo mv mcc-macos-$ARCH /usr/local/bin/mcc
mcc -V
```

The binaries are not signed by Apple. A file downloaded with a web browser is quarantined and Gatekeeper refuses to
run it; clear that with `xattr -d com.apple.quarantine mcc-macos-$ARCH`. Downloads with `gh` or `curl` are not
quarantined.

On **Windows** (10 or 11, x64; also runs on Windows on ARM through x64 emulation) use `mcc-windows-x86_64.exe`: a
static console program that needs no runtime installed. In PowerShell:

```powershell
gh release download --repo horatiu-h/mini-cyberchef --pattern mcc-windows-x86_64.exe --pattern SHA256SUMS
(Get-FileHash mcc-windows-x86_64.exe -Algorithm SHA256).Hash.ToLower()   # compare with SHA256SUMS
Rename-Item mcc-windows-x86_64.exe mcc.exe     # then put it in a folder on your PATH
.\mcc.exe -V
.\mcc.exe -s hello to_base64
```

Input and output are raw bytes (no CRLF translation), arguments and file names are UTF-8. Two Windows caveats:
PowerShell before 7.4 (including Windows PowerShell 5.1) re-encodes a native program's output in `|` pipelines and `>`
redirection, so for binary data there pass files with `-i` / `-o` (or use `cmd.exe` or PowerShell 7.4+); and a browser
download may get a SmartScreen prompt, since the binary is not code-signed.

Every release also has `mcc-<version>-<os>-<arch>.tar.gz` (`.zip` for Windows): the binary plus this README. The binaries are built,
tested and uploaded by `.github/workflows/release.yml` on native GitHub runners (`ubuntu-24.04`, `ubuntu-24.04-arm`,
`macos-15`, `macos-15-intel`, `windows-2025` with MSYS2 UCRT64); to rebuild some for an existing tag:
`gh workflow run release.yml -f tag=v0.1.0 -f target=windows` (targets: `all`, `linux`, `macos`, `windows`,
`linux-x86_64`, `linux-aarch64`, `macos-arm64`, `macos-x86_64`, `windows-x86_64`).

### Build once, copy anywhere

```sh
make                      # -> bin/mcc (static, stripped)
scp bin/mcc server:/usr/local/bin/
```

### Build from source

Requirements: `make` and a C compiler (on macOS: the Xcode Command Line Tools, `xcode-select --install`; `make` then
builds with Apple clang).
On Windows: [MSYS2](https://www.msys2.org/), then in the UCRT64 shell `pacman -S make mingw-w64-ucrt-x86_64-gcc` and
`make` (gives `bin/mcc.exe`). Cross-building from Linux: `make CC=x86_64-w64-mingw32-gcc`. For a truly portable binary, install musl:

```sh
sudo apt install build-essential musl-tools    # Debian/Ubuntu (musl-tools provides musl-gcc)
make                                           # uses musl-gcc when present, otherwise gcc -static (glibc)
sudo make install                              # -> /usr/local/bin/mcc   (PREFIX=... to change)
```

Other targets: `make test` (test suite), `make docs` (regenerate the reference), `make debug`
(ASan/UBSan build in `bin/mcc-debug`), `make dynamic` (normal dynamic build), `make clean`.

Other architectures: build with a musl cross compiler, e.g. `make CC=aarch64-linux-musl-gcc`. The code is
portable C11 with no architecture-specific assumptions.

## Quick start

```sh
mcc -h                    # help
mcc -L                    # list all operations, grouped by category
mcc -L base64             # only operations matching a word
mcc -H aes_encrypt        # arguments, defaults and examples of one operation
mcc -E                    # cookbook of multi-step recipes
```

```console
$ mcc -s hello to_hex
68 65 6c 6c 6f
$ mcc -s hello 'to_hex(None)' | mcc from_hex sha256
2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824
$ mcc -s 'John Smith' 'find_replace("regex:(\w+) (\w+)", "$2, $1")'
Smith, John
$ mcc -s 1700000000 from_unix_timestamp
Tue 14 November 2023 22:13:20 UTC
$ echo 'from 10.1.2.3 to 8.8.8.8' | mcc extract_ips
10.1.2.3
8.8.8.8
```

## Command-line options

```
mcc [options] RECIPE...
command | mcc RECIPE | other-command
```

| Option | Meaning |
|---|---|
| `-i, --input FILE` | read input from FILE (`-` = stdin). Default: stdin when it is a pipe or file |
| `-s, --string TEXT` | use TEXT as the input |
| `-o, --output FILE` | write output to FILE (default: stdout) |
| `-a, --append` | append to the output file instead of overwriting it |
| `-n, --newline` | always end output with a newline |
| `-N, --no-newline` | never add a newline (default: added only when stdout is a terminal) |
| `-l, --lines` | run the recipe on every input line separately (one result per line) |
| `-f, --recipe-file F` | read the recipe from a file (plain, Chef format or CyberChef JSON) |
| `-v, --verbose` | print each step and its input size to stderr |
| `-L, --list [WORD]` | list operations (optionally filtered) |
| `-H, --help-op OP` | show an operation's arguments, aliases and examples |
| `-E, --examples` | print the cookbook |
| `-h, --help`, `-V, --version` | help, version |

**Exit status:** `0` on success, `1` on any error. Errors go to stderr as `mcc: <operation>: <message>`,
and nothing is written to the output in that case, so a failed decode never leaves a half-written file.

## Recipes

A recipe is a list of operations applied in order, with the output of one being the input of the next.
All of these are equivalent:

```sh
mcc from_base64 gunzip to_upper                  # one operation per argument
mcc 'from_base64 | gunzip | to_upper'            # one string; '|', ';' or whitespace separate ops
mcc 'From Base64' 'Gunzip' 'To Upper case'       # CyberChef's display names
mcc "From_Base64('A-Za-z0-9+/=',true)Gunzip()To_Upper_case('All')"   # CyberChef "Chef format"
mcc -f recipe.json                               # CyberChef JSON (Save recipe -> JSON)
mcc -f recipe.txt                                # a text file, one op per line, '#' comments
```

- **Names** are case-insensitive, and space, `-` and `_` are interchangeable: `From Base64` =
  `from-base64` = `FROM_BASE64`. Many ops also have short aliases (`b64`, `upper`, `regex`, `gz`, `unxz`…;
  shown by `mcc -H`).
- **Arguments** go in parentheses, separated by commas: `xor(hex:ff, Standard)`. Quote an argument with
  `'…'` or `"…"` if it contains spaces, commas or parentheses. Arguments are positional, can be left off
  from the right, and fall back to the defaults shown by `mcc -H OP`.
- **Escapes in quoted arguments:** `\n \t \r \0 \xHH \uHHHH \\ \' \"` are translated; any other
  backslash is kept as is, so regular expressions work naturally: `regex("\d+\.\d+")`.
- **CyberChef objects** such as `{'option':'Hex','string':'ff'}` in pasted recipes are understood (they
  become `hex:ff`, see below).

## Arguments

Byte-valued arguments (keys, IVs, salts, XOR keys, passwords) accept a prefix saying how to read them:

| Prefix | Example | Meaning |
|---|---|---|
| `hex:` | `hex:00ff10` | hex bytes (spaces, `:` and `0x` allowed) |
| `b64:` | `b64:AAEC` | Base64 |
| `utf8:` / `str:` | `utf8:my key` | the text itself |
| `latin1:` | `latin1:é` | one byte per character |
| `dec:` | `dec:1,2,255` | decimal byte values |
| `bin:` | `bin:01000001` | binary |

Without a prefix, cipher keys and IVs that are an even-length string of hex digits are read as hex
(`000102…0f`); anything else is read as UTF-8 text. Use `utf8:` to force text (e.g. a passphrase that
happens to look like hex).

For `find_replace` the search argument is a **regex** by default; prefix `str:` for a literal string and
`ext:` for a string with escapes. `regular_expression` also accepts the names of CyberChef's built-in
patterns: `IPv4 address`, `IPv6 address`, `Email address`, `URL`, `Domain`, `MAC address`, `UUID`,
`Hash (MD5/SHA1/SHA256/SHA512)`, `Base64`, `Windows file path`, `UNIX file path`, `Strings`, dates…

Choice arguments (modes, formats) are matched case-insensitively: `aes_encrypt(KEY, IV, gcm, raw, base64)`.

## Input, output and pipes

- Input comes from `-s TEXT`, `-i FILE`, or stdin when stdin is not a terminal. Operations that
  *generate* data (`generate_uuid`, `prng`, `get_time`, `generate_password`, `generate_fernet_key`,
  `generate_totp(SECRET)`) don't wait for stdin.
- Everything is **binary-safe**: NUL bytes, invalid UTF-8 and large files are fine. Data is processed in
  memory, so the practical limit is your RAM.
- Output goes to stdout or `-o FILE` (`-a` to append). A trailing newline is added only when printing to a
  terminal, so `mcc … | other` and `mcc … > file` receive the exact bytes.
- `-l` runs the whole recipe once per input line and joins the results with newlines:

```sh
mcc -i words.txt -l sha256               # one hash per line
printf 'aGk=\nYnll\n' | mcc -l from_base64
```

- Composes with the usual tools:

```sh
curl -s https://example.com/api | mcc json_beautify | less
mcc -i dump.bin to_hexdump | grep -i 'pk'
cat secrets.b64 | mcc from_base64 | grep -a password
find . -name '*.gz' -exec sh -c 'mcc -i "$1" gunzip | grep -q ERROR && echo "$1"' _ {} \;
```

## Flow control: fork / merge, magic

**`fork(SPLIT, JOIN) … merge`** splits the input on `SPLIT` (default newline), runs the operations up to
`merge` (or the end of the recipe) on each piece, and joins the results with `JOIN`:

```console
$ mcc -s 'a,b,c' 'fork(",", "-") to_upper merge'
A-B-C
$ printf 'aGk=\nYnll' | mcc 'fork("\n", " ") from_base64 merge'
hi bye
```

**`magic(DEPTH, APPLY)`** tries the decoders (Base64/32/58/85, hex, binary, decimal, URL, HTML entities,
escapes, Morse, quoted-printable and every supported compression format) recursively up to `DEPTH` steps
deep, and ranks the results by how readable they are:

```console
$ mcc -s 'hello world from magic' to_hex to_base64 | mcc magic
Input: Text, 88 bytes, entropy 3.200

Recipe: from_base64 | from_hex
  Result (Text, 22 bytes): hello world from magic
...
$ mcc -s 'hidden text' gzip to_base64 | mcc 'magic(3, true)'      # apply the best recipe
hidden text
```

## Operations overview

| Category | Operations |
|---|---|
| **Data format** | `to/from_base64` (standard, URL-safe, custom alphabets), `base32`, `base58`, `base62`, `base85` (Ascii85, Z85), `base45`, `hex`, `hexdump` (parses CyberChef, `hexdump -C`, `xxd`, `xxd -p`, `od`), `binary`, `octal`, `decimal`, `charcode`, `to/from_base` (any radix, arbitrary size), `url_encode/decode`, `html_entity`, `quoted_printable`, `punycode` (IDN), `escape/unescape_unicode`, `escape/unescape_string`, `morse_code`, `encode/decode_text` (UTF-8/16/32, Latin-1, CP1252), `uuencode` |
| **Text** | upper/lower/swap/title case, `reverse`, `sort` (alpha, case-insensitive, numeric, hex, IP, length), `unique`, `head`, `tail`, `filter`, `split`, `trim`, `remove_whitespace`, `remove_null_bytes`, `take/drop_bytes`, `pad_lines`, add/remove line numbers, `count_occurrences`, **`find_replace`** and **`regular_expression`** (JS-style regex: groups, backreferences, lookahead, lazy quantifiers, flags), NATO alphabet, `remove_diacritics`, `levenshtein/hamming_distance`, `get_all_casings`, `length` |
| **Extractors** | URLs, e-mail addresses, domains, IPv4/IPv6, MAC addresses, file paths, dates, hashes, `strings` |
| **Networking** | `defang_url`, `fang_url`, `defang_ip_addresses`, `parse_uri`, `parse_ip_range` (CIDR/ranges, enumeration), `change_ip_format` |
| **Bitwise** | `xor` (Standard / input & output differential / cascade schemes, null-preserving), `xor_brute_force` (with crib), `add`, `sub`, `and`, `or`, `not`, bit shifts, rotations, `swap_endianness` |
| **Classical ciphers** | ROT13/ROT47 (+brute force), Caesar, Atbash, Vigenère, Beaufort, affine, rail fence, A1Z26, Bacon, substitution |
| **Encryption** | **AES**-128/192/256 (ECB, CBC, CFB, OFB, CTR, **GCM**), **DES**, **3DES**, **Blowfish**, **RC4** / RC4-drop, **ChaCha20**, **Salsa20**, **`openssl_encrypt/decrypt`** (compatible with `openssl enc`, PBKDF2 or legacy EVP_BytesToKey), **Fernet**, **JWT** sign/verify (HS256/384/512) |
| **Hashing** | MD4, MD5, SHA-1, SHA-2 (224/256/384/512/512-224/512-256), SHA-3, Keccak, SHAKE, RIPEMD-160, SM3, BLAKE2b/2s (keyed), generic `hash(ALG)`, **HMAC** (any of them), NTLM, **CRC** (~37 parameter sets: CRC-32/32C/16 variants/8/64…), Adler-32, Fletcher, `generate_all_hashes`, `analyse_hash`, **PBKDF2**, EVP_BytesToKey, **scrypt**, **bcrypt** (+compare) |
| **Compression** | **gzip/gunzip** (multi-member, CRC verified), **zlib**, **raw deflate/inflate**, **bzip2** compress/decompress, **xz** and **.lzma** decompress, **LZ4** (frame and block), auto-detecting **`decompress`**, **zip/unzip** (deflate, store, bzip2; ZipCrypto passwords; list/cat/extract), **tar/untar** (ustar, GNU long names, pax; list/cat/extract) |
| **Flow control** | `fork`, `merge`, `magic`, `comment` |
| **Date / time** | `from/to_unix_timestamp` (s, ms, µs, ns; parses ISO 8601, RFC 2822, ctime…), `get_time`, `translate_datetime_format` (strptime/strftime) |
| **Data formats** | `json_beautify` (validates, optional key sort), `json_minify`, `json_to_csv`, `csv_to_json`, `xml_beautify`, `xml_minify`, `jwt_decode`, `parse_asn1_hex_string` (DER/PEM/hex, like `openssl asn1parse`, with OID names) |
| **Other** | `generate_uuid` (v4, v7, v1, nil), `pseudo_random_number_generator` (getrandom), `generate_password`, `generate_totp` / `generate_hotp` (RFC 6238 / 4226) |
| **Analysis** | `entropy`, `frequency_distribution`, `index_of_coincidence`, `chi_square`, `detect_file_type` (magic bytes) |
| **Arithmetic** | `sum`, `subtract`, `multiply`, `divide`, `mean`, `median`, `standard_deviation` |

Every operation is documented with at least one example in [docs/OPERATIONS.md](docs/OPERATIONS.md)
and in `mcc -H <op>`.

## Cookbook

```sh
# Base64 that holds gzip data
mcc -i blob.b64 from_base64 gunzip

# Unpack a file without knowing its compression format
mcc -i download.bin decompress -o download.raw

# Encrypt for openssl users, and back (same as: openssl enc -aes-256-cbc -pbkdf2 -iter 10000 -md sha256)
mcc -i report.pdf 'openssl_encrypt(passphrase)' -o report.pdf.enc
mcc -i report.pdf.enc 'openssl_decrypt(passphrase)' -o report.pdf

# AES-256-GCM, explicit key and nonce, base64 output (ciphertext || 16-byte tag)
mcc -i data.bin 'aes_encrypt(hex:<64 hex digits>, hex:<24 hex digits>, GCM, Raw, Base64)'

# AES-128-CBC with a text key and IV
mcc -s 'secret' 'aes_encrypt(utf8:0123456789abcdef, utf8:fedcba9876543210, CBC, Raw, Base64)'

# Hex string -> XOR -> Base64
mcc -s 48656c6c6f 'from_hex | xor(hex:42) | to_base64'

# Inspect archives
mcc -i backup.tgz gunzip untar                              # list
mcc -i backup.tgz gunzip "untar(Cat, 'etc/hosts')"          # print one file (glob patterns work)
mcc -i backup.tgz gunzip 'untar(Extract, ./restore)'        # extract
mcc -i secret.zip "unzip(password, Cat, '*.txt')"

# Threat-intel chores
mcc -i report.txt extract_urls defang_url
mcc -i access.log 'extract_ips(true, false, false, false, true, true)'   # IPv4, sorted, unique
echo "$TOKEN" | mcc jwt_decode
mcc -s 'https://u:p@host:8443/a?x=1&y=a%20b#f' parse_uri

# Certificates and keys
openssl s_client -connect example.com:443 </dev/null 2>/dev/null | mcc parse_asn1 | less

# Hash every line, hash a file several ways
mcc -i passwords.txt -l ntlm
mcc -i firmware.bin generate_all_hashes

# Random material
mcc 'prng(32)'                  # 32 random bytes as hex
mcc 'generate_uuid(v7, 5)'
mcc 'generate_password(24)'
mcc 'generate_totp(JBSWY3DPEHPK3PXP)'

# Timestamps
mcc -s 1700000000123 'from_unix_timestamp(ms)'
mcc -s 'Tue, 14 Nov 2023 23:13:20 +0100' to_unix_timestamp
```

`mcc -E` prints more.

## Compatibility notes

- Operation names, argument order and defaults follow CyberChef wherever possible, so CyberChef recipes
  (Chef format or JSON) usually run unchanged. Operations that CyberChef has and `mcc` lacks produce a
  clear `unknown operation` error.
- `url_decode` turns `+` into a space, and `url_encode` leaves `+` alone, as in CyberChef. Use
  `url_encode(true)` to encode every reserved character.
- Base58 keeps leading zero bytes as `1`s (Bitcoin convention); Base62 has no such convention and drops
  them, as in CyberChef.
- Crypto ops whose input format is `Hex` (CyberChef's default for ChaCha/Salsa20 and for decryption)
  refuse input that is not hex instead of silently decoding it to nothing. Pass `Raw` as the input format
  for binary or text input.
- Extraction (`unzip`/`untar` with `Extract`) refuses absolute paths and `..` components, does not create
  symlinks or device files, and opens output files with `O_NOFOLLOW`.
- The regex engine is a backtracking engine with JavaScript semantics (the dialect CyberChef uses):
  `\d \w \s \b`, classes, groups, non-capturing groups, backreferences, lookahead, lazy quantifiers,
  anchors and the `i`, `m`, `s` flags. Lookbehind is not supported (a clear error says so).

## Building, testing, project layout

```sh
make test        # ~450 checks: every documented example, round trips, interop with system tools
make debug       # sanitizer build for development
make docs        # regenerate docs/OPERATIONS.md from the binary
```

The test suite runs every example from `mcc -H`/`mcc -E` that has a fixed expected output, round-trips
all encoders and compressors on random, text, empty, one-byte and all-zero inputs, and, when the tools
are installed, cross-checks against `base64`, `xxd`, `hexdump`, `gzip`, `bzip2`, `xz`, `unzip`, `tar`,
`openssl enc`, the coreutils `*sum` tools and Python's `hashlib`. Decompressors and parsers have also been
fuzzed with truncated and corrupted input under AddressSanitizer/UBSan.

```
src/main.c          CLI, recipe parsing (plain / Chef / JSON), fork-merge executor, help
src/util.c, mcc.h   buffers, argument helpers, hex/base64, CRC32, UTF-8, file-type detection
src/examples.c      per-operation examples and the cookbook (also used by the tests)
src/regex.c         backtracking regex engine (JavaScript dialect)
src/hash.c          MD4/5, SHA-1/2/3, Keccak, SHAKE, RIPEMD, SM3, BLAKE2, HMAC, PBKDF2, CRC engine
src/deflate.c       DEFLATE compressor and decompressor
src/bzip2.c         bzip2 compressor (BWT) and decompressor
src/lzma.c          LZMA/LZMA2 decoder, .xz and .lzma containers
src/lz4.c           LZ4 block/frame, xxHash32
src/ops_*.c         the operations, one file per area (encoding, text, bitwise, hash, crypto,
                    compress, misc)
tests/run_tests.sh  test suite          tools/gen-docs.sh   generates docs/OPERATIONS.md
```

Adding an operation: write `static void op_x(const buf_t *in, buf_t *out, const args_t *a)` in the right
`ops_*.c`, add a row `{name, aliases, category, args-help, description, fn}` to that file's table, add an
example to `src/examples.c`, then run `make test docs`.

## Limitations

- No Zstandard or Brotli; xz support is decompression only (LZMA2 filter chain without BCJ/delta
  filters); no ZIP64 or WinZip AES; tar creation packs a single input as one file.
- No public-key cryptography (RSA, ECDSA, PGP), no image or audio operations, no network access.
- Base58/Base62/`to_base` use big-number conversion (quadratic): fine for keys and IDs, slow for
  megabytes.
- All data is processed in memory.
- The regex engine uses an explicit backtracking stack: pathological patterns are slow rather than
  crashing.
