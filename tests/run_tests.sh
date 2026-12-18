#!/usr/bin/env bash
# mini-cyberchef test suite: runs every documented example that has an expected output, then
# cross-checks against standard tools (coreutils, gzip, bzip2, xz, openssl, python3) when available.
# Usage: tests/run_tests.sh [path/to/mcc]
set -u
MCC=$(cd "$(dirname "${1:-bin/mcc}")" && pwd)/$(basename "${1:-bin/mcc}")
[ -x "$MCC" ] || { echo "mcc binary not found: $MCC (run make first)" >&2; exit 2; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/bin"
case "$MCC" in
    *.exe) cp "$MCC" "$WORK/bin/mcc.exe"                  # Windows (MSYS2 bash)
           export MSYS2_ARG_CONV_EXCL="*" ;;              # pass /paths and /options to mcc unchanged
    *) ln -s "$MCC" "$WORK/bin/mcc" ;;
esac
export PATH="$WORK/bin:$PATH"
cd "$WORK" || exit 2

pass=0 fail=0 skip=0
ok()   { pass=$((pass + 1)); }
bad()  { fail=$((fail + 1)); printf 'FAIL: %s\n' "$1"; [ $# -gt 1 ] && printf '      %s\n' "${@:2}"; }
have() { command -v "$1" >/dev/null 2>&1; }

# ---------------------------------------------------------------- documented examples
mcc --check-examples || bad "examples reference unknown operations"
while IFS=$'\t' read -r op cmd expected; do
    # skip examples that need a tool that is not installed
    for t in gzip gunzip bzip2 bunzip2 xz openssl xxd paste seq; do
        case " $cmd " in *"$t "*) have "$t" || { skip=$((skip + 1)); continue 2; } ;; esac
    done
    expected=$(printf '%b' "$expected")
    got=$(bash -c "$cmd" 2>&1 </dev/null)
    if [ "$got" = "$expected" ]; then ok; else bad "example [$op] $cmd" "expected: $expected" "got:      $got"; fi
done < <(mcc --dump-examples)

# ---------------------------------------------------------------- data files
head -c 200000 /dev/urandom > rnd.bin
for i in $(seq 1 3000); do echo "line $i: the quick brown fox jumps over the lazy dog $((i % 7))"; done > text.txt
head -c 100000 /dev/zero > zero.bin
printf 'a' > one.bin
: > empty.bin
FILES="rnd.bin text.txt zero.bin one.bin empty.bin"

check() { # name, command producing output that must equal file $3
    if bash -c "$2" 2>/dev/null | cmp -s - "$3"; then ok; else bad "$1 ($3)"; fi
}

# ---------------------------------------------------------------- encodings round trip
for f in $FILES; do
    for e in base64 base32 base85 base45 hex binary octal decimal hexdump; do
        check "to_$e/from_$e" "mcc -i $f to_$e from_$e" "$f"
    done
    # base58/62 are big-number conversions (O(n^2), meant for short data); base62 drops leading zero bytes
    { printf '\001'; head -c 3000 $f; } > small.bin
    for e in base58 base62; do check "to_$e/from_$e" "mcc -i small.bin to_$e from_$e" small.bin; done
    check "url_encode/decode" "mcc -i $f 'url_encode(true)' url_decode" "$f"
done
if have base64; then check "base64 vs coreutils" "base64 -d < <(mcc -i rnd.bin to_base64)" rnd.bin; fi
if have xxd; then check "from_hexdump(xxd)" "xxd rnd.bin | mcc from_hexdump" rnd.bin; fi
if have hexdump; then check "from_hexdump(hexdump -C)" "hexdump -C zero.bin | mcc from_hexdump" zero.bin; fi

# ---------------------------------------------------------------- compression
for f in $FILES; do
    for c in "gzip|gunzip" "gzip(0)|gunzip" "gzip(1)|gunzip" "zlib_deflate|zlib_inflate" "raw_deflate|raw_inflate" \
             "bzip2_compress|bzip2_decompress" "bzip2_compress(1)|bzip2_decompress" "lz4_compress|lz4_decompress" \
             "lz4_compress(Block)|lz4_decompress(Block)" "gzip|decompress" "tar(x)|untar(Cat)" "zip(x)|unzip('',Cat)" \
             "zip(x,Store)|unzip('',Cat)"; do
        check "$c" "mcc -i $f '$c'" "$f"
    done
    have gzip && { check "gzip -> system gunzip" "mcc -i $f 'gzip(9)' | gunzip" "$f"; check "system gzip -> gunzip" "gzip -c $f | mcc gunzip" "$f"; }
    have bzip2 && { check "bzip2 -> system" "mcc -i $f bzip2_compress | bunzip2" "$f"; check "system bzip2 -> mcc" "bzip2 -c $f | mcc bzip2_decompress" "$f"; }
    have xz && { check "system xz -> mcc" "xz -c $f | mcc lzma_decompress" "$f"; check "system lzma -> mcc" "xz --format=lzma -c $f | mcc lzma_decompress" "$f"; }
    have unzip && check "zip -> system unzip" "mcc -i $f 'zip(x)' > a.zip && unzip -p a.zip" "$f"
    have tar && check "tar -> system tar" "mcc -i $f 'tar(x)' > a.tar && tar xOf a.tar" "$f"
done
if have tar; then
    mkdir -p tree/sub && cp text.txt tree/ && cp one.bin tree/sub/ && tar czf tree.tgz tree
    check "untar(Cat) of system tar.gz" "mcc -i tree.tgz gunzip \"untar(Cat, 'tree/sub/one.bin')\"" one.bin
    mcc -i tree.tgz gunzip 'untar(Extract, out)' >/dev/null && cmp -s out/tree/text.txt text.txt && ok || bad "untar(Extract)"
fi
if have python3; then
    python3 - <<'EOF'
import tarfile, io
t = tarfile.open('evil.tar', 'w')
i = tarfile.TarInfo('../evil.txt'); i.size = 3
t.addfile(i, io.BytesIO(b'pwn')); t.close()
EOF
    mkdir -p jail && mcc -i evil.tar 'untar(Extract, jail)' >/dev/null 2>&1
    [ ! -e evil.txt ] && ok || bad "path traversal in untar"
fi

# ---------------------------------------------------------------- hashes vs coreutils
for f in $FILES; do
    for h in md5 sha1 sha224 sha256 sha384 sha512; do
        have ${h}sum || continue
        [ "$(mcc -i $f $h)" = "$(${h}sum < $f | cut -d' ' -f1)" ] && ok || bad "$h ($f)"
    done
done
if have python3; then
    for h in sha3_256 sha3_512 blake2b blake2s sha512_256; do
        case $h in sha3_256) op='sha3(256)';; sha3_512) op='sha3(512)';; blake2b) op='blake2b(512)';; blake2s) op='blake2s(256)';; sha512_256) op='sha2(512/256)';; esac
        exp=$(python3 -c "import hashlib,sys;print(hashlib.new('$h',open('text.txt','rb').read()).hexdigest())" 2>/dev/null) || continue
        [ "$(mcc -i text.txt "$op")" = "$exp" ] && ok || bad "$h"
    done
fi

# ---------------------------------------------------------------- ciphers vs openssl
if have openssl; then
    K128=000102030405060708090a0b0c0d0e0f; K256=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
    IV=0f0e0d0c0b0a09080706050403020100
    for m in cbc ecb ctr cfb ofb; do
        for k in $K128 $K256; do
            bits=$(( ${#k} * 4 )); ivarg=""; [ $m != ecb ] && ivarg="-iv $IV"
            exp=$(openssl enc -aes-$bits-$m -K $k $ivarg < text.txt 2>/dev/null | od -An -v -tx1 | tr -d ' \n')
            [ "$(mcc -i text.txt "aes_encrypt($k, $IV, $m, Raw, Hex)" | tr -d ' ')" = "$exp" ] && ok || bad "aes-$bits-$m vs openssl"
            check "aes-$bits-$m round trip" "mcc -i text.txt 'aes_encrypt($k, $IV, $m, Raw, Raw)' 'aes_decrypt($k, $IV, $m, Raw, Raw)'" text.txt
        done
    done
    check "openssl enc -> openssl_decrypt" "openssl enc -aes-256-cbc -pbkdf2 -iter 10000 -md sha256 -pass pass:pw < text.txt | mcc 'openssl_decrypt(pw)'" text.txt
    check "openssl_encrypt -> openssl enc -d" "mcc -i text.txt 'openssl_encrypt(pw)' | openssl enc -d -aes-256-cbc -pbkdf2 -iter 10000 -md sha256 -pass pass:pw" text.txt
fi

# ---------------------------------------------------------------- CLI behaviour
mcc -s hello md5 -o out.txt && [ "$(cat out.txt)" = "5d41402abc4b2a76b9719d911017c592" ] && ok || bad "-o writes file"
mcc -s x to_hex -a -o out.txt && [ "$(cat out.txt)" = "5d41402abc4b2a76b9719d911017c59278" ] && ok || bad "-a appends"
[ "$(printf 'a\nb\n' | mcc -l to_upper)" = "$(printf 'A\nB')" ] && ok || bad "-l per line"
[ "$(mcc -s hi -n to_hex | od -An -c | tr -d ' ')" = "68 69\n" ] 2>/dev/null; [ "$(mcc -s hi -n to_hex | wc -l | tr -d " ")" = "1" ] && ok || bad "-n newline"
[ "$(mcc -s hello 'To Upper case' 'TO-BASE64')" = "SEVMTE8=" ] && ok || bad "name normalisation"
printf 'from_base64\n# comment\nto_upper\n' > r.txt
[ "$(mcc -s aGk= -f r.txt)" = "HI" ] && ok || bad "-f recipe file"
echo '[{"op":"From Base64","args":["A-Za-z0-9+/=",true]},{"op":"To Upper case","args":["All"]}]' > r.json
[ "$(mcc -s aGk= -f r.json)" = "HI" ] && ok || bad "CyberChef JSON recipe"
mcc no_such_op >/dev/null 2>&1; [ $? = 1 ] && ok || bad "unknown op exits 1"
mcc -s '!!' from_base32 >/dev/null 2>&1; mcc -s 'not gzip' gunzip >/dev/null 2>&1; [ $? = 1 ] && ok || bad "bad data exits 1"
mcc generate_uuid </dev/zero | grep -Eq '^[0-9a-f]{8}-[0-9a-f]{4}-4' && ok || bad "generators ignore stdin"
mcc -L >/dev/null && mcc -E >/dev/null && mcc -h >/dev/null && mcc -H gzip >/dev/null && ok || bad "help options"

echo
echo "passed: $pass  failed: $fail  skipped: $skip"
[ $fail -eq 0 ]
