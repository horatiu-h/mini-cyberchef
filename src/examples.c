/* mini-cyberchef: usage examples shown by `mcc -H <op>` and `mcc --examples`.
 * Every example with an expected output is executed by tests/run_tests.sh (via --dump-examples),
 * so the documentation cannot silently go stale. */
#include "mcc.h"

#include <stdio.h>
#include <string.h>

typedef struct {
    const char *op;  /* operation the example is listed under (NULL = cookbook only) */
    const char *cmd; /* shell command */
    const char *out; /* expected stdout (NULL = varies, not checked) */
} example_t;

static const example_t EXAMPLES[] = {
    /* ---- Data format ---- */
    {"to_base64", "echo -n 'Hello, World!' | mcc to_base64", "SGVsbG8sIFdvcmxkIQ=="},
    {"to_base64", "mcc -s 'hi?>' 'to_base64(URL safe)'", "aGk_Pg"},
    {"from_base64", "echo SGVsbG8sIFdvcmxkIQ== | mcc from_base64", "Hello, World!"},
    {"to_base32", "mcc -s hello to_base32", "NBSWY3DP"},
    {"from_base32", "mcc -s NBSWY3DP from_base32", "hello"},
    {"to_base58", "mcc -s hello to_base58", "Cn8eVZg"},
    {"from_base58", "mcc -s Cn8eVZg from_base58", "hello"},
    {"to_base85", "mcc -s hello to_base85", "BOu!rDZ"},
    {"from_base85", "mcc -s 'BOu!rDZ' from_base85", "hello"},
    {"to_base45", "mcc -s hello to_base45", "+8D VDL2"},
    {"to_hex", "mcc -s hello to_hex", "68 65 6c 6c 6f"},
    {"to_hex", "mcc -s hello 'to_hex(None)'", "68656c6c6f"},
    {"to_hex", "mcc -s hello 'to_hex(Colon)'", "68:65:6c:6c:6f"},
    {"from_hex", "mcc -s '0x68,0x65,0x6c,0x6c,0x6f' from_hex", "hello"},
    {"to_hexdump", "mcc -s 'Hello mcc' to_hexdump",
     "00000000  48 65 6c 6c 6f 20 6d 63 63                       |Hello mcc       |"},
    {"from_hexdump", "xxd /bin/ls | mcc from_hexdump | cmp - /bin/ls && echo same", "same"},
    {"to_binary", "mcc -s Hi to_binary", "01001000 01101001"},
    {"from_binary", "mcc -s '01001000 01101001' from_binary", "Hi"},
    {"to_octal", "mcc -s Hi to_octal", "110 151"},
    {"to_decimal", "mcc -s Hi to_decimal", "72 105"},
    {"from_decimal", "mcc -s '72,105' 'from_decimal(Comma)'", "Hi"},
    {"to_charcode", "mcc -s 'hé' 'to_charcode(Space, 10)'", "104 233"},
    {"to_base", "mcc -s 255 'to_base(2)'", "11111111"},
    {"from_base", "mcc -s ff 'from_base(16)'", "255"},
    {"url_encode", "mcc -s 'a b&c=d' 'url_encode(true)'", "a%20b%26c%3Dd"},
    {"url_decode", "mcc -s 'a%20b%26c' url_decode", "a b&c"},
    {"to_html_entity", "mcc -s '<a href=\"x\">' to_html_entity", "&lt;a href=&quot;x&quot;&gt;"},
    {"from_html_entity", "mcc -s '&lt;&#65;&eacute;&gt;' from_html_entity", "<Aé>"},
    {"to_quoted_printable", "mcc -s 'héllo=' to_quoted_printable", "h=C3=A9llo=3D"},
    {"to_punycode", "mcc -s 'münchen.de' 'to_punycode(true)'", "xn--mnchen-3ya.de"},
    {"from_punycode", "mcc -s 'xn--mnchen-3ya.de' 'from_punycode(true)'", "münchen.de"},
    {"escape_unicode", "mcc -s 'hé' escape_unicode", "h\\u00E9"},
    {"unescape_unicode", "mcc -s 'h\\u00e9' unescape_unicode", "hé"},
    {"escape_string", "printf 'a\\tb\\n' | mcc escape_string", "a\\tb\\n"},
    {"to_morse_code", "mcc -s SOS to_morse_code", "... --- ..."},
    {"from_morse_code", "mcc -s '... --- ...' from_morse_code", "SOS"},
    {"encode_text", "mcc -s hi 'encode_text(UTF-16LE)' to_hex", "68 00 69 00"},
    {"uuencode", "mcc -s hi uuencode uudecode", "hi"},
    /* ---- Text ---- */
    {"to_upper_case", "mcc -s hello to_upper", "HELLO"},
    {"to_lower_case", "mcc -s HeLLo to_lower", "hello"},
    {"reverse", "mcc -s hello reverse", "olleh"},
    {"sort", "printf 'b\\nc\\na' | mcc sort | paste -sd, -", "a,b,c"},
    {"sort", "printf '10\\n9\\n100' | mcc 'sort(\"\\n\", false, Numeric)' | paste -sd, -", "9,10,100"},
    {"unique", "printf 'b\\na\\nb' | mcc unique | paste -sd, -", "b,a"},
    {"head", "seq 10 | mcc 'head(3)' | paste -sd, -", "1,2,3"},
    {"find_replace", "mcc -s 'John Smith' 'find_replace(\"regex:(\\w+) (\\w+)\", \"$2, $1\")'", "Smith, John"},
    {"find_replace", "mcc -s 'a.b.c' 'find_replace(str:., -)'", "a-b-c"},
    {"regular_expression", "printf 'a1 b22 c333' | mcc 'regex(\"[a-z](\\d+)\", \"List capture groups\")' | paste -sd, -",
     "1,22,333"},
    {"regular_expression", "echo 'hosts 10.0.0.1 and 10.0.0.2' | mcc 'regex(IPv4 address)' | paste -sd, -",
     "10.0.0.1,10.0.0.2"},
    {"count_occurrences", "mcc -s 'banana' 'count_occurrences(an)'", "2"},
    {"remove_whitespace", "mcc -s ' a b  c ' remove_whitespace", "abc"},
    {"add_line_numbers", "printf 'a\\nb' | mcc add_line_numbers | paste -sd, -", "1 a,2 b"},
    {"strings", "mcc -i /bin/ls 'strings(8)' | head -1", NULL},
    {"defang_url", "mcc -s 'https://evil.com/a' defang_url", "hxxps[://]evil[.]com/a"},
    {"fang_url", "mcc -s 'hxxps[://]evil[.]com/a' fang_url", "https://evil.com/a"},
    {"extract_ip_addresses", "echo 'from 10.1.2.3 to 8.8.8.8' | mcc extract_ips | paste -sd, -", "10.1.2.3,8.8.8.8"},
    {"extract_email_addresses", "echo 'mail bob@example.com now' | mcc extract_emails", "bob@example.com"},
    {"extract_urls", "echo 'see https://example.com/x?y=1 ok' | mcc extract_urls", "https://example.com/x?y=1"},
    {"extract_hashes", "echo 'md5 d41d8cd98f00b204e9800998ecf8427e' | mcc extract_hashes",
     "d41d8cd98f00b204e9800998ecf8427e"},
    {"remove_diacritics", "mcc -s 'Crème brûlée' remove_diacritics", "Creme brulee"},
    {"levenshtein_distance", "mcc -s 'kitten\nsitting' levenshtein_distance", "3"},
    /* ---- Bitwise / ciphers ---- */
    {"xor", "mcc -s hello 'xor(hex:ff)' to_hex", "97 9a 93 93 90"},
    {"xor", "mcc -s hello 'xor(key)' 'xor(key)'", "hello"},
    {"xor_brute_force", "mcc -s secret 'xor(hex:2a)' | mcc 'xor_brute_force(1, 100, 0, Standard, false, true, false, secret)'",
     "Key = 0a: SECRET\nKey = 2a: secret"},
    {"rot13", "mcc -s Hello rot13", "Uryyb"},
    {"rot47", "mcc -s Hello rot47", "w6==@"},
    {"caesar", "mcc -s abc 'caesar(3)'", "def"},
    {"atbash", "mcc -s Hello atbash", "Svool"},
    {"vigenere_encode", "mcc -s ATTACKATDAWN 'vigenere_encode(LEMON)'", "LXFOPVEFRNHR"},
    {"vigenere_decode", "mcc -s LXFOPVEFRNHR 'vigenere_decode(LEMON)'", "ATTACKATDAWN"},
    {"rail_fence_encode", "mcc -s WEAREDISCOVERED 'rail_fence_encode(3)'", "WECRERDSOEEAIVD"},
    {"bit_shift_left", "mcc -s A 'bit_shift_left(1)' to_hex", "82"},
    /* ---- Hashing ---- */
    {"md5", "echo -n abc | mcc md5", "900150983cd24fb0d6963f7d28e17f72"},
    {"sha1", "echo -n abc | mcc sha1", "a9993e364706816aba3e25717850c26c9cd0d89d"},
    {"sha2", "echo -n abc | mcc 'sha2(256)'", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
    {"sha256", "echo -n abc | mcc sha256", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
    {"sha3", "echo -n abc | mcc 'sha3(256)'", "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"},
    {"blake2b", "echo -n abc | mcc 'blake2b(256)'", "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"},
    {"hash", "echo -n abc | mcc 'hash(RIPEMD-160)'", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"},
    {"hmac", "echo -n data | mcc 'hmac(key, SHA256)'", "5031fe3d989c6d1537a013fa6e739da23463fdaec3b70137d828e36ace221bd0"},
    {"crc32", "echo -n abc | mcc crc32", "352441c2"},
    {"crc_checksum", "echo -n 123456789 | mcc 'crc_checksum(CRC-16/CCITT-FALSE)'", "29b1"},
    {"adler32", "echo -n abc | mcc adler32", "024d0127"},
    {"ntlm", "echo -n password | mcc ntlm", "8846f7eaee8fb117ad06bdd830b7586c"},
    {"generate_all_hashes", "echo -n abc | mcc generate_all_hashes | head -3", NULL},
    {"analyse_hash", "mcc -s d41d8cd98f00b204e9800998ecf8427e analyse_hash", NULL},
    {"derive_pbkdf2_key", "mcc 'derive_pbkdf2_key(password, 128, 1000, SHA256, salt)'",
     "632c2812e46d4604102ba7618e9d6d7d"},
    {"scrypt", "mcc 'scrypt(password, NaCl, 1024, 8, 16, 32)'",
     "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162"},
    {"bcrypt", "mcc -s hunter2 'bcrypt(10)'", NULL},
    {"bcrypt_compare", "mcc -s hunter2 'bcrypt(4)' | xargs -I{} mcc -s hunter2 \"bcrypt_compare('{}')\"", "Match: true"},
    /* ---- Encryption ---- */
    {"aes_encrypt", "mcc -s 'secret message' 'aes_encrypt(000102030405060708090a0b0c0d0e0f, 00000000000000000000000000000000, CBC)'",
     "a1721b078bfe98ebe9157fdc49bdd765"},
    {"aes_decrypt", "mcc -s a1721b078bfe98ebe9157fdc49bdd765 'aes_decrypt(000102030405060708090a0b0c0d0e0f, 00000000000000000000000000000000, CBC)'",
     "secret message"},
    {"aes_encrypt", "mcc -s hi 'aes_encrypt(utf8:my 16 byte key!, utf8:twelve bytes, GCM)'", NULL},
    {"des_encrypt", "printf '\\x01\\x23\\x45\\x67\\x89\\xab\\xcd\\xef' | mcc 'des_encrypt(133457799BBCDFF1, 0000000000000000, ECB, Raw, Hex, false)'",
     "85e813540f0ab405"},
    {"triple_des_encrypt", "mcc -s hi 'triple_des_encrypt(0123456789abcdeffedcba987654321089abcdef01234567, 0001020304050607)'", NULL},
    {"blowfish_encrypt", "printf '\\0\\0\\0\\0\\0\\0\\0\\0' | mcc 'blowfish_encrypt(hex:0000000000000000, 0000000000000000, ECB, Raw, Hex, false)'",
     "4ef997456198dd78"},
    {"rc4", "mcc -s Plaintext 'rc4(Key, Latin1, Hex)'", "bbf316e8d940af0ad3"},
    {"chacha", "mcc -s hi 'chacha(000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f, 000000000000004a00000000)'", NULL},
    {"openssl_encrypt", "mcc -s 'top secret' 'openssl_encrypt(pw)' | openssl enc -d -aes-256-cbc -pbkdf2 -iter 10000 -md sha256 -pass pass:pw",
     "top secret"},
    {"openssl_decrypt", "echo -n hi | openssl enc -aes-256-cbc -pbkdf2 -iter 10000 -md sha256 -pass pass:pw -base64 | mcc 'openssl_decrypt(pw)'",
     "hi"},
    {"fernet_encrypt", "K=$(mcc generate_fernet_key); mcc -s hi \"fernet_encrypt($K)\" | mcc \"fernet_decrypt($K)\"", "hi"},
    {"jwt_sign", "mcc -s '{\"sub\":\"1\"}' 'jwt_sign(secret, HS256)'",
     "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.8qZF8vbN3UpcanXFc-mPXJkOPN01-bRch8XX3rToP1U"},
    {"jwt_verify", "mcc -s '{\"sub\":\"1\"}' 'jwt_sign(secret)' 'jwt_verify(secret)'", "{\"sub\":\"1\"}"},
    {"jwt_decode", "mcc -s '{\"sub\":\"1\"}' 'jwt_sign(secret)' 'jwt_decode' json_minify", "{\"sub\":\"1\"}"},
    /* ---- Compression ---- */
    {"gzip", "mcc -i big.log gzip -o big.log.gz", NULL},
    {"gzip", "echo -n hello | mcc 'gzip(9)' | gunzip", "hello"},
    {"gunzip", "echo -n hello | gzip | mcc gunzip", "hello"},
    {"zlib_deflate", "echo -n hello | mcc zlib_deflate zlib_inflate", "hello"},
    {"raw_deflate", "echo -n hello | mcc raw_deflate raw_inflate", "hello"},
    {"bzip2_compress", "echo -n hello | mcc bzip2_compress | bunzip2", "hello"},
    {"bzip2_decompress", "echo -n hello | bzip2 | mcc bzip2_decompress", "hello"},
    {"lzma_decompress", "echo -n hello | xz | mcc lzma_decompress", "hello"},
    {"lz4_compress", "echo -n hello | mcc lz4_compress lz4_decompress", "hello"},
    {"decompress", "echo -n hello | bzip2 | mcc decompress", "hello"},
    {"zip", "mcc -i notes.txt 'zip(notes.txt)' -o notes.zip", NULL},
    {"unzip", "mcc -i archive.zip unzip", NULL},
    {"unzip", "mcc -i archive.zip \"unzip('', Cat, '*.txt')\"", NULL},
    {"unzip", "mcc -i secret.zip 'unzip(password, Extract, outdir)'", NULL},
    {"tar", "mcc -i notes.txt 'tar(notes.txt)' gzip -o notes.tar.gz", NULL},
    {"untar", "mcc -i backup.tar.gz gunzip untar", NULL},
    {"untar", "mcc -i backup.tar.gz gunzip 'untar(Extract, restored)'", NULL},
    /* ---- Flow control ---- */
    {"fork", "mcc -s 'a,b,c' 'fork(\",\", \"-\") to_upper merge'", "A-B-C"},
    {"fork", "printf 'aGk=\\nYnll' | mcc 'fork(\"\\n\", \" \") from_base64 merge'", "hi bye"},
    {"magic", "mcc -s hello to_hex to_base64 | mcc magic", NULL},
    {"magic", "mcc -s 'hidden text' gzip to_base64 | mcc 'magic(3, true)'", "hidden text"},
    /* ---- Date / time ---- */
    {"from_unix_timestamp", "mcc -s 1700000000 from_unix_timestamp", "Tue 14 November 2023 22:13:20 UTC"},
    {"from_unix_timestamp", "mcc -s 1700000000123 'from_unix_timestamp(ms)'", "Tue 14 November 2023 22:13:20.123 UTC"},
    {"to_unix_timestamp", "mcc -s '2023-11-14T22:13:20Z' to_unix_timestamp", "1700000000"},
    {"to_unix_timestamp", "mcc -s 'Tue, 14 Nov 2023 23:13:20 +0100' to_unix_timestamp", "1700000000"},
    {"translate_datetime_format", "mcc -s '14/11/2023 22:13:20' 'translate_datetime_format(%d/%m/%Y %H:%M:%S, %Y-%m-%d)'",
     "2023-11-14"},
    {"get_time", "mcc 'get_time(ms)'", NULL},
    /* ---- Other ---- */
    {"generate_uuid", "mcc generate_uuid", NULL},
    {"generate_uuid", "mcc 'generate_uuid(v7, 5)'", NULL},
    {"pseudo_random_number_generator", "mcc 'prng(32, Hex)'", NULL},
    {"pseudo_random_number_generator", "mcc 'prng(1048576, Raw)' -o random.bin", NULL},
    {"generate_password", "mcc 'generate_password(24)'", NULL},
    {"generate_totp", "mcc 'generate_totp(JBSWY3DPEHPK3PXP)'", NULL},
    {"generate_totp", "mcc 'generate_totp(GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ, 8, 30, SHA1, 59)'", "94287082"},
    {"generate_hotp", "mcc 'generate_hotp(GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ, 6, 1)'", "287082"},
    /* ---- Data formats ---- */
    {"json_beautify", "mcc -s '{\"b\":1,\"a\":[1,2]}' 'json_beautify(2, true)' json_minify", "{\"a\":[1,2],\"b\":1}"},
    {"json_minify", "mcc -s '{ \"a\" : [ 1 , 2 ] }' json_minify", "{\"a\":[1,2]}"},
    {"json_to_csv", "mcc -s '[{\"n\":\"x\",\"v\":1}]' 'json_to_csv(\",\", \"\\n\")' | paste -sd' ' -", "n,v x,1"},
    {"csv_to_json", "printf 'n,v\\nx,1' | mcc csv_to_json", "[{\"n\":\"x\",\"v\":\"1\"}]"},
    {"xml_beautify", "mcc -s '<a><b>1</b></a>' xml_beautify", "<a>\n\t<b>1</b>\n</a>"},
    {"parse_asn1_hex_string", "openssl x509 -in cert.pem | mcc parse_asn1", NULL},
    /* ---- Networking ---- */
    {"parse_uri", "mcc -s 'https://example.com:8443/p?q=a%20b' parse_uri | grep q", "\tq = a b"},
    {"parse_ip_range", "mcc -s 10.0.0.0/30 'parse_ip_range(false, true)' | paste -sd, -", "10.0.0.0,10.0.0.1,10.0.0.2,10.0.0.3"},
    {"change_ip_format", "mcc -s 192.168.1.1 'change_ip_format(Dotted Decimal, Hex)'", "c0a80101"},
    /* ---- Analysis ---- */
    {"entropy", "head -c 4096 /dev/urandom | mcc entropy", NULL},
    {"frequency_distribution", "mcc -i file.bin frequency_distribution", NULL},
    {"detect_file_type", "echo -n hi | gzip | mcc detect_file_type | head -1", "File type:   Gzip compressed data"},
    {"index_of_coincidence", "mcc -i ciphertext.txt index_of_coincidence", NULL},
    /* ---- Arithmetic ---- */
    {"sum", "mcc -s '1 2 3.5' sum", "6.5"},
    {"mean", "seq 10 | mcc mean", "5.5"},
    {"median", "mcc -s '5,1,3' median", "3"},
    /* ---- more: one example for every remaining operation ---- */
    {"hamming_distance", "printf 'karolin\\n\\nkathrin' | mcc hamming_distance", "3"},
    {"to_base62", "mcc -s hello to_base62", "7tQLFHz"},
    {"from_base62", "mcc -s 7tQLFHz from_base62", "hello"},
    {"from_base45", "mcc -s '+8D VDL2' from_base45", "hello"},
    {"from_octal", "mcc -s '110 151' from_octal", "Hi"},
    {"from_charcode", "mcc -s '68 69' from_charcode", "hi"},
    {"from_quoted_printable", "mcc -s 'h=C3=A9llo=3D' from_quoted_printable", "héllo="},
    {"unescape_string", "mcc -s 'a\\tb\\x41\\u00e9' unescape_string", "a\tbAé"},
    {"decode_text", "printf 'h\\0i\\0' | mcc 'decode_text(UTF-16LE)'", "hi"},
    {"from_uuencode", "mcc -s hi to_uuencode from_uuencode", "hi"},
    {"xml_minify", "printf '<a>\\n  <b>1</b>\\n</a>' | mcc xml_minify", "<a><b>1</b></a>"},
    {"swap_case", "mcc -s 'Hello World' swap_case", "hELLO wORLD"},
    {"title_case", "mcc -s 'hello big world' title_case", "Hello Big World"},
    {"tail", "seq 10 | mcc 'tail(2)' | paste -sd, -", "9,10"},
    {"filter", "printf 'apple\\nbanana\\ncherry' | mcc 'filter(\"\\n\", an)'", "banana"},
    {"split", "mcc -s 'a,b,c' 'split(\",\", \"\\n\")' | paste -sd' ' -", "a b c"},
    {"remove_null_bytes", "printf 'a\\0b\\0' | mcc remove_null_bytes", "ab"},
    {"trim", "mcc -s '   padded   ' trim", "padded"},
    {"take_bytes", "mcc -s 'Hello World' 'take_bytes(0, 5)'", "Hello"},
    {"drop_bytes", "mcc -s 'Hello World' 'drop_bytes(0, 6)'", "World"},
    {"pad_lines", "printf 'a\\nb' | mcc 'pad_lines(Start, 3, \"-\")' | paste -sd, -", "---a,---b"},
    {"remove_line_numbers", "printf '1 a\\n2 b' | mcc remove_line_numbers | paste -sd, -", "a,b"},
    {"convert_to_nato_alphabet", "mcc -s SOS convert_to_nato_alphabet", "Sierra Oscar Sierra"},
    {"expand_alphabet_range", "mcc -s 'a-f0-3' expand_alphabet_range", "abcdef0123"},
    {"get_all_casings", "mcc -s ab get_all_casings | paste -sd, -", "ab,Ab,aB,AB"},
    {"length", "mcc -s hello length", "5"},
    {"extract_domains", "echo 'visit www.example.com and mail.test.org' | mcc extract_domains | paste -sd, -", "www.example.com,mail.test.org"},
    {"extract_mac_addresses", "echo 'nic 00:1a:2b:3c:4d:5e up' | mcc extract_mac_addresses", "00:1a:2b:3c:4d:5e"},
    {"extract_file_paths", "echo 'see /etc/passwd and C:\\Windows\\System32\\cmd.exe' | mcc extract_file_paths | paste -sd, -", "/etc/passwd,C:\\Windows\\System32\\cmd.exe"},
    {"extract_dates", "echo 'on 2024-01-31 and 2023-12-25' | mcc extract_dates | paste -sd, -", "2024-01-31,2023-12-25"},
    {"defang_ip_addresses", "mcc -s 'conn to 10.0.0.1' defang_ip_addresses", "conn to 10[.]0[.]0[.]1"},
    {"add", "mcc -s abc 'add(hex:01)'", "bcd"},
    {"sub", "mcc -s bcd 'sub(hex:01)'", "abc"},
    {"and", "mcc -s abc 'and(hex:df)'", "ABC"},
    {"or", "mcc -s ABC 'or(hex:20)'", "abc"},
    {"not", "mcc -s A not to_hex", "be"},
    {"bit_shift_right", "mcc -s A 'bit_shift_right(1)' to_hex", "20"},
    {"rotate_left", "mcc -s A 'rotate_left(1)' to_hex", "82"},
    {"rotate_right", "mcc -s A 'rotate_right(1)' to_hex", "a0"},
    {"swap_endianness", "mcc -s 01020304 'swap_endianness(Hex, 4)'", "04 03 02 01"},
    {"rot13_brute_force", "mcc -s Uryyb rot13_brute_force | head -3", "Amount =  1: Vszzc\nAmount =  2: Wtaad\nAmount =  3: Xubbe"},
    {"rot47_brute_force", "mcc -s 'w6==@' rot47_brute_force | grep -m1 Hello", "Amount = 47: Hello"},
    {"beaufort_cipher", "mcc -s ATTACK 'beaufort_cipher(LEMON)'", "LLTOLB"},
    {"affine_cipher_encode", "mcc -s affine 'affine_cipher_encode(5, 8)'", "ihhwvc"},
    {"affine_cipher_decode", "mcc -s ihhwvc 'affine_cipher_decode(5, 8)'", "affine"},
    {"rail_fence_cipher_decode", "mcc -s WECRERDSOEEAIVD 'rail_fence_cipher_decode(3)'", "WEAREDISCOVERED"},
    {"a1z26_cipher_encode", "mcc -s abc a1z26_cipher_encode", "1 2 3"},
    {"a1z26_cipher_decode", "mcc -s '1 2 3' a1z26_cipher_decode", "abc"},
    {"substitute", "mcc -s hello 'substitute(abcdefghijklmnopqrstuvwxyz, zyxwvutsrqponmlkjihgfedcba)'", "svool"},
    {"bacon_cipher_encode", "mcc -s ab bacon_cipher_encode", "AAAAA AAAAB"},
    {"bacon_cipher_decode", "mcc -s 'AAAAA AAAAB' bacon_cipher_decode", "AB"},
    {"des_decrypt", "mcc -s 85e813540f0ab405 'des_decrypt(133457799BBCDFF1, 0000000000000000, ECB, Hex, Hex, false)'", "0123456789abcdef"},
    {"triple_des_decrypt", "mcc -s hi 'triple_des_encrypt(0123456789abcdeffedcba987654321089abcdef01234567, 0001020304050607)' 'triple_des_decrypt(0123456789abcdeffedcba987654321089abcdef01234567, 0001020304050607)'", "hi"},
    {"blowfish_decrypt", "mcc -s 4ef997456198dd78 'blowfish_decrypt(hex:0000000000000000, 0000000000000000, ECB, Hex, Hex, false)'", "0000000000000000"},
    {"rc4_drop", "mcc -s hi 'rc4_drop(key, Latin1, Hex, 768)'", "d7b1"},
    {"salsa20", "mcc -s hi 'salsa20(000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f, 0001020304050607, 0, 20, Raw, Hex)'", "46c4"},
    {"fernet_decrypt", "K=$(mcc generate_fernet_key); mcc -s hi \"fernet_encrypt($K)\" | mcc \"fernet_decrypt($K)\"", "hi"},
    {"generate_fernet_key", "mcc generate_fernet_key", NULL},
    {"md4", "echo -n abc | mcc md4", "a448017aaf21d8525fc10ae87aa6729d"},
    {"sha224", "echo -n abc | mcc sha224", "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"},
    {"sha384", "echo -n abc | mcc sha384", "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"},
    {"sha512", "echo -n abc | mcc sha512", "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"},
    {"keccak", "echo -n abc | mcc 'keccak(256)'", "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"},
    {"shake", "echo -n abc | mcc 'shake(128, 32)'", "5881092d"},
    {"ripemd", "echo -n abc | mcc 'ripemd(160)'", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"},
    {"sm3", "echo -n abc | mcc sm3", "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"},
    {"blake2s", "echo -n abc | mcc 'blake2s(256)'", "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"},
    {"crc16_checksum", "echo -n 123456789 | mcc crc16_checksum", "bb3d"},
    {"crc8_checksum", "echo -n 123456789 | mcc crc8_checksum", "f4"},
    {"fletcher8_checksum", "echo -n abcde | mcc fletcher8_checksum", "50"},
    {"fletcher16_checksum", "echo -n abcde | mcc fletcher16_checksum", "c8f0"},
    {"fletcher32_checksum", "echo -n abcde | mcc fletcher32_checksum", "05c301ef"},
    {"fletcher64_checksum", "echo -n abcde | mcc fletcher64_checksum", "000005c3000001ef"},
    {"derive_evp_key", "mcc 'derive_evp_key(password, 128, 1, MD5, hex:0102030405060708)'", "e7b0971e52ca5cc8d0539fb3412f6316"},
    {"zlib_inflate", "printf 'x\\x9c\\xcbH\\xcd\\xc9\\xc9\\x07\\x00\\x06,\\x02\\x15' | mcc zlib_inflate", "hello"},
    {"raw_inflate", "echo -n hello | gzip | mcc 'raw_inflate(10)'", "hello"},
    {"lz4_decompress", "echo -n hello | mcc lz4_compress lz4_decompress", "hello"},
    {"merge", "mcc -s 'x y' 'fork(\" \", \"+\") to_upper merge'", "X+Y"},
    {"comment", "mcc -s hi 'comment(\"this step does nothing\")' to_upper", "HI"},
    {"chi_square", "mcc -s aaaa chi_square", "1020"},
    {"subtract", "mcc -s '10 3 2' subtract", "5"},
    {"multiply", "mcc -s '2 3 4' multiply", "24"},
    {"divide", "mcc -s '100 4 5' divide", "5"},
    {"standard_deviation", "mcc -s '2 4 4 4 5 5 7 9' standard_deviation", "2"},
    {NULL, NULL, NULL},
};

/* Cookbook: multi-step recipes that show how operations combine. */
static const example_t COOKBOOK[] = {
    {"Decode a base64 blob that holds gzip data", "mcc -i blob.b64 from_base64 gunzip", NULL},
    {"Same, as a CyberChef 'Chef format' recipe", "mcc -i blob.b64 \"From_Base64('A-Za-z0-9+/=',true)Gunzip()\"", NULL},
    {"Run a recipe exported from CyberChef (JSON)", "mcc -i blob.b64 -f recipe.json", NULL},
    {"Let magic find the decoding", "mcc -i mystery.txt magic", NULL},
    {"Hex string -> XOR with key -> base64", "mcc -s 48656c6c6f 'from_hex | xor(hex:42) | to_base64'", "CicuLi0="},
    {"Hash every line of a file", "mcc -i words.txt -l sha256", NULL},
    {"Base64-decode every line, one result per line", "printf 'aGk=\\nYnll\\n' | mcc -l from_base64", "hi\nbye"},
    {"Encrypt a file for openssl users", "mcc -i report.pdf 'openssl_encrypt(passphrase)' -o report.pdf.enc", NULL},
    {"Decrypt it again (openssl enc -d -aes-256-cbc -pbkdf2 -iter 10000 -md sha256 also works)",
     "mcc -i report.pdf.enc 'openssl_decrypt(passphrase)' -o report.pdf", NULL},
    {"AES-256-GCM with a hex key; output = ciphertext||tag in base64",
     "mcc -i data.bin 'aes_encrypt(hex:<64 hex digits>, hex:<24 hex digits>, GCM, Raw, Base64)'", NULL},
    {"Compress a log with bzip2 and append it to an archive file", "mcc -i app.log bzip2_compress -o app.log.bz2", NULL},
    {"Unpack any compressed file without knowing its format", "mcc -i download.bin decompress -o download.raw", NULL},
    {"List / print / extract a .tar.gz", "mcc -i backup.tgz gunzip untar\nmcc -i backup.tgz gunzip \"untar(Cat, 'etc/hosts')\"\nmcc -i backup.tgz gunzip 'untar(Extract, ./restore)'", NULL},
    {"Defang IOCs from a report before pasting them into a ticket", "mcc -i report.txt extract_urls defang_url", NULL},
    {"Unique, sorted IPs from a log", "mcc -i access.log 'extract_ips(true, false, false, false, true, true)'", NULL},
    {"Decode a JWT payload", "echo \"$TOKEN\" | mcc jwt_decode", NULL},
    {"Pretty-print JSON from curl", "curl -s https://api.example.com/x | mcc json_beautify", NULL},
    {"Convert a timestamp from a log", "mcc -s 1700000000 from_unix_timestamp", "Tue 14 November 2023 22:13:20 UTC"},
    {"Upper-case each comma-separated field", "mcc -s 'a,b,c' 'fork(\",\", \",\") to_upper merge'", "A,B,C"},
    {"Use as a filter in a pipeline", "cat secrets.b64 | mcc from_base64 | grep -a password", NULL},
    {"Show what each step does", "mcc -v -s hello to_hex to_base64", NULL},
    {NULL, NULL, NULL},
};

void op_examples(const char *op)
{
    int any = 0;
    const op_def *target = op_find(op);
    for (const example_t *e = EXAMPLES; e->cmd; e++) {
        if (!e->op || op_find(e->op) != target) /* examples may be keyed by an alias */
            continue;
        if (!any)
            printf("\n  examples:\n");
        any = 1;
        printf("    $ %s\n", e->cmd);
        if (e->out) {
            const char *p = e->out;
            while (*p) {
                const char *nl = strchr(p, '\n');
                int len = nl ? (int)(nl - p) : (int)strlen(p);
                printf("      %.*s\n", len, p);
                p += len + (nl ? 1 : 0);
            }
        }
    }
}

void print_cookbook(void)
{
    printf("mcc cookbook - common recipes ('mcc -H <op>' shows per-operation examples)\n");
    for (const example_t *e = COOKBOOK; e->cmd; e++) {
        printf("\n# %s\n", e->op);
        const char *p = e->cmd;
        while (*p) {
            const char *nl = strchr(p, '\n');
            int len = nl ? (int)(nl - p) : (int)strlen(p);
            printf("$ %.*s\n", len, p);
            p += len + (nl ? 1 : 0);
        }
        if (e->out)
            printf("%s\n", e->out);
    }
}

/* tab-separated "op<TAB>command<TAB>expected" lines for the test suite (newlines in expected as \n) */
void dump_examples(void)
{
    const example_t *tables[] = {EXAMPLES, COOKBOOK};
    for (int t = 0; t < 2; t++)
        for (const example_t *e = tables[t]; e->cmd; e++) {
            if (!e->out || strchr(e->cmd, '\n'))
                continue;
            printf("%s\t%s\t", t ? "cookbook" : e->op, e->cmd);
            for (const char *p = e->out; *p; p++) {
                if (*p == '\n')
                    fputs("\\n", stdout);
                else if (*p == '\t')
                    fputs("\\t", stdout);
                else if (*p == '\\')
                    fputs("\\\\", stdout);
                else
                    putchar(*p);
            }
            putchar('\n');
        }
}

/* every operation name used in an example must exist (checked by the test suite) */
int examples_check(void)
{
    int bad = 0;
    for (const example_t *e = EXAMPLES; e->cmd; e++)
        if (e->op && !op_find(e->op)) {
            fprintf(stderr, "example for unknown operation '%s'\n", e->op);
            bad = 1;
        }
    return bad;
}
