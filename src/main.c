/* mini-cyberchef: command line driver, recipe parser and executor */
#define _GNU_SOURCE
#include "mcc.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* ======================= operation registry ======================= */
static const op_def *const op_tables[] = {ops_encoding, ops_text, ops_bitwise, ops_hash,
                                          ops_crypto,   ops_compress, ops_misc, NULL};

static void normalize_name(const char *in, char *out, size_t outsz)
{
    size_t j = 0;
    for (size_t i = 0; in[i] && j + 1 < outsz; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == ' ' || c == '-' || c == '_' || c == '.') {
            if (j && out[j - 1] != '_')
                out[j++] = '_';
        } else if (c >= 0x80) {
            /* "Vigenère" -> "vigenere": map common UTF-8 accented letters */
            if (c == 0xC3 && in[i + 1]) {
                unsigned char d = (unsigned char)in[++i];
                const char *map = "aaaaaaaceeeeiiiidnooooo/ouuuuyty";
                if (d >= 0xA0 && d <= 0xBF)
                    out[j++] = map[d - 0xA0];
            }
        } else {
            out[j++] = (char)tolower(c);
        }
    }
    while (j && out[j - 1] == '_')
        j--;
    out[j] = 0;
}

static int alias_match(const char *aliases, const char *name)
{
    if (!aliases)
        return 0;
    size_t nl = strlen(name);
    const char *p = aliases;
    while (*p) {
        while (*p == ' ')
            p++;
        const char *e = p;
        while (*e && *e != ' ')
            e++;
        if ((size_t)(e - p) == nl && !strncmp(p, name, nl))
            return 1;
        p = e;
    }
    return 0;
}

const op_def *op_find(const char *name)
{
    char norm[128];
    normalize_name(name, norm, sizeof norm);
    for (int t = 0; op_tables[t]; t++)
        for (const op_def *op = op_tables[t]; op->name; op++)
            if (!strcmp(op->name, norm))
                return op;
    for (int t = 0; op_tables[t]; t++)
        for (const op_def *op = op_tables[t]; op->name; op++)
            if (alias_match(op->aliases, norm))
                return op;
    return NULL;
}

void op_help(const op_def *op)
{
    printf("%s  [%s]\n", op->name, op->category);
    if (op->aliases && *op->aliases)
        printf("  aliases: %s\n", op->aliases);
    printf("  args:    %s\n", op->args && *op->args ? op->args : "(none)");
    printf("  %s\n", op->desc);
    op_examples(op->name);
}

int op_count(void)
{
    int n = 0;
    for (int t = 0; op_tables[t]; t++)
        for (const op_def *op = op_tables[t]; op->name; op++)
            n++;
    return n;
}

static int op_matches(const op_def *op, const char *filter)
{
    return !filter || strcasestr(op->name, filter) || strcasestr(op->category, filter) ||
           strcasestr(op->desc, filter) || (op->aliases && strcasestr(op->aliases, filter));
}

void op_list(const char *filter)
{
    /* print grouped by category, categories in order of first appearance */
    const char *cats[64];
    int ncat = 0, count = 0;
    for (int t = 0; op_tables[t]; t++)
        for (const op_def *op = op_tables[t]; op->name; op++) {
            int k;
            for (k = 0; k < ncat; k++)
                if (!strcmp(cats[k], op->category))
                    break;
            if (k == ncat && ncat < 64)
                cats[ncat++] = op->category;
        }
    for (int k = 0; k < ncat; k++) {
        int header = 0;
        for (int t = 0; op_tables[t]; t++)
            for (const op_def *op = op_tables[t]; op->name; op++) {
                if (strcmp(op->category, cats[k]) || !op_matches(op, filter))
                    continue;
                if (!header) {
                    printf("%s%s\n", count ? "\n" : "", cats[k]);
                    header = 1;
                }
                printf("  %-26s %s\n", op->name, op->desc);
                count++;
            }
    }
    printf("\n%d operations. 'mcc -H <op>' shows arguments.\n", count);
}

/* ======================= recipe parsing ======================= */
/* A small JSON-like value parser, used for operation arguments in all recipe syntaxes. */
typedef enum { JV_STR, JV_RAW, JV_OBJ, JV_ARR, JV_NULL } jv_type;
typedef struct jv {
    jv_type type;
    char *s;           /* JV_STR / JV_RAW */
    size_t n;          /* items in obj/arr */
    char **keys;       /* JV_OBJ */
    struct jv **items; /* JV_OBJ / JV_ARR */
} jv;

typedef struct {
    const char *s;
    size_t i;
} parser;

NORETURN static void perr(parser *p, const char *msg)
{
    die("recipe syntax error at offset %zu: %s", p->i, msg);
}

static void skip_ws(parser *p)
{
    while (p->s[p->i] && isspace((unsigned char)p->s[p->i]))
        p->i++;
}

static char *parse_quoted(parser *p)
{
    char q = p->s[p->i++];
    buf_t b;
    buf_init(&b);
    for (;;) {
        char c = p->s[p->i];
        if (!c)
            perr(p, "unterminated string");
        p->i++;
        if (c == q)
            break;
        if (c != '\\') {
            buf_putc(&b, c);
            continue;
        }
        c = p->s[p->i++];
        switch (c) {
        case 'n': buf_putc(&b, '\n'); break;
        case 't': buf_putc(&b, '\t'); break;
        case 'r': buf_putc(&b, '\r'); break;
        case '0': buf_putc(&b, 0); break;
        case 'f': buf_putc(&b, '\f'); break;
        case 'v': buf_putc(&b, '\v'); break;
        case 'x': {
            int h1 = hexval(p->s[p->i]), h2 = h1 >= 0 ? hexval(p->s[p->i + 1]) : -1;
            if (h2 < 0)
                perr(p, "bad \\x escape");
            buf_putc(&b, h1 * 16 + h2);
            p->i += 2;
            break;
        }
        case 'u': {
            uint32_t cp = 0;
            for (int k = 0; k < 4; k++) {
                int h = hexval(p->s[p->i++]);
                if (h < 0)
                    perr(p, "bad \\u escape");
                cp = cp * 16 + (uint32_t)h;
            }
            buf_put_utf8(&b, cp);
            break;
        }
        case 0: perr(p, "unterminated string");
        case '\\':
        case '\'':
        case '"':
        case '/': buf_putc(&b, c); break;
        default:
            /* keep unknown escapes (\d \w \. \b ...) so regular expressions work inside quotes */
            buf_putc(&b, '\\');
            buf_putc(&b, c);
            break;
        }
    }
    buf_cstr(&b);
    return (char *)b.p;
}

static jv *jv_new(jv_type t)
{
    jv *v = xcalloc(1, sizeof *v);
    v->type = t;
    return v;
}

static jv *parse_value(parser *p, int bare_stops_at_paren);

static jv *parse_container(parser *p, int is_obj)
{
    jv *v = jv_new(is_obj ? JV_OBJ : JV_ARR);
    char close = is_obj ? '}' : ']';
    p->i++;
    size_t cap = 0;
    for (;;) {
        skip_ws(p);
        if (p->s[p->i] == close) {
            p->i++;
            break;
        }
        if (!p->s[p->i])
            perr(p, "unterminated object/array");
        char *key = NULL;
        if (is_obj) {
            skip_ws(p);
            if (p->s[p->i] == '"' || p->s[p->i] == '\'') {
                key = parse_quoted(p);
            } else {
                size_t st = p->i;
                while (p->s[p->i] && p->s[p->i] != ':' && !isspace((unsigned char)p->s[p->i]))
                    p->i++;
                key = strndup(p->s + st, p->i - st);
            }
            skip_ws(p);
            if (p->s[p->i] != ':')
                perr(p, "expected ':' in object");
            p->i++;
        }
        jv *item = parse_value(p, 0);
        if (v->n == cap) {
            cap = cap ? cap * 2 : 4;
            v->items = xrealloc(v->items, cap * sizeof *v->items);
            v->keys = xrealloc(v->keys, cap * sizeof *v->keys);
        }
        v->keys[v->n] = key;
        v->items[v->n++] = item;
        skip_ws(p);
        if (p->s[p->i] == ',')
            p->i++;
    }
    return v;
}

static jv *parse_value(parser *p, int in_args)
{
    skip_ws(p);
    char c = p->s[p->i];
    if (c == '"' || c == '\'') {
        jv *v = jv_new(JV_STR);
        v->s = parse_quoted(p);
        return v;
    }
    if (c == '{')
        return parse_container(p, 1);
    if (c == '[')
        return parse_container(p, 0);
    /* bare token: up to ',' or closing bracket at depth 0 */
    size_t st = p->i;
    while (p->s[p->i] && p->s[p->i] != ',' && p->s[p->i] != '}' && p->s[p->i] != ']' &&
           !(in_args && p->s[p->i] == ')'))
        p->i++;
    size_t e = p->i;
    while (e > st && isspace((unsigned char)p->s[e - 1]))
        e--;
    jv *v = jv_new(JV_RAW);
    v->s = strndup(p->s + st, e - st);
    if (!strcmp(v->s, "null"))
        v->type = JV_NULL;
    return v;
}

static jv *jv_get(const jv *o, const char *key)
{
    if (!o || o->type != JV_OBJ)
        return NULL;
    for (size_t k = 0; k < o->n; k++)
        if (o->keys[k] && streq_ci(o->keys[k], key))
            return o->items[k];
    return NULL;
}

/* Convert a parsed value into the string form operations understand. */
static char *jv_to_arg(const jv *v)
{
    switch (v->type) {
    case JV_STR:
    case JV_RAW: return xstrdup(v->s);
    case JV_NULL: return xstrdup("");
    case JV_OBJ: {
        jv *opt = jv_get(v, "option"), *str = jv_get(v, "string");
        if (str && (str->type == JV_STR || str->type == JV_RAW)) {
            const char *o = opt && opt->s ? opt->s : "UTF8";
            const char *prefix = "utf8:";
            if (streq_ci(o, "hex")) prefix = "hex:";
            else if (streq_ci(o, "base64")) prefix = "b64:";
            else if (streq_ci(o, "latin1")) prefix = "latin1:";
            else if (streq_ci(o, "decimal")) prefix = "dec:";
            else if (streq_ci(o, "binary")) prefix = "bin:";
            else if (streq_ci(o, "regex")) prefix = "regex:";
            else if (strstarts_ci(o, "simple")) prefix = "str:";
            else if (strstarts_ci(o, "extended")) prefix = "ext:";
            size_t n = strlen(prefix) + strlen(str->s) + 1;
            char *r = xmalloc(n);
            snprintf(r, n, "%s%s", prefix, str->s);
            return r;
        }
        return xstrdup("");
    }
    case JV_ARR: {
        buf_t b;
        buf_init(&b);
        for (size_t k = 0; k < v->n; k++) {
            if (k)
                buf_putc(&b, ',');
            char *s = jv_to_arg(v->items[k]);
            buf_puts(&b, s);
            free(s);
        }
        buf_cstr(&b);
        return (char *)b.p;
    }
    }
    return xstrdup("");
}

typedef struct {
    const op_def *op;
    args_t args;
} step_t;

typedef struct {
    step_t *steps;
    size_t n, cap;
} recipe_t;

/* operations that produce output without needing input: stdin is not read when one starts the recipe */
static int is_generator(const step_t *st)
{
    static const char *const gens[] = {"generate_uuid", "pseudo_random_number_generator", "get_time",
                                       "generate_password", "generate_fernet_key", NULL};
    for (int k = 0; gens[k]; k++)
        if (!strcmp(st->op->name, gens[k]))
            return 1;
    if (!strcmp(st->op->name, "generate_totp") || !strcmp(st->op->name, "generate_hotp"))
        return st->args.argc > 0 && st->args.argv[0][0];
    return 0;
}

static void recipe_add(recipe_t *r, const char *name, char **argv, int argc)
{
    const op_def *op = op_find(name);
    if (!op)
        die("unknown operation '%s' (try 'mcc -L')", name);
    if (r->n == r->cap) {
        r->cap = r->cap ? r->cap * 2 : 8;
        r->steps = xrealloc(r->steps, r->cap * sizeof *r->steps);
    }
    r->steps[r->n].op = op;
    r->steps[r->n].args.argc = argc;
    r->steps[r->n].args.argv = argv;
    r->n++;
}

/* CyberChef JSON recipe: [{"op":"From Base64","args":["A-Za-z0-9+/=",true]}, ...] */
static void parse_json_recipe(recipe_t *r, const char *s)
{
    parser p = {s, 0};
    jv *root = parse_value(&p, 0);
    if (root->type != JV_ARR)
        die("JSON recipe must be an array");
    for (size_t k = 0; k < root->n; k++) {
        jv *o = root->items[k];
        jv *name = jv_get(o, "op"), *args = jv_get(o, "args"), *dis = jv_get(o, "disabled");
        if (!name || !name->s)
            die("JSON recipe entry %zu has no \"op\"", k + 1);
        if (dis && dis->s && !strcmp(dis->s, "true"))
            continue;
        int argc = 0;
        char **argv = NULL;
        if (args && args->type == JV_ARR) {
            argc = (int)args->n;
            argv = xcalloc((size_t)argc + 1, sizeof *argv);
            for (int a = 0; a < argc; a++)
                argv[a] = jv_to_arg(args->items[a]);
        }
        recipe_add(r, name->s, argv, argc);
    }
}

/* Text recipe: ops separated by whitespace, '|', ';' or juxtaposition after ')'.
 * Each op is NAME or NAME(arg, arg, ...). Args may be quoted ('..' or ".."), bare, or
 * CyberChef key objects {'option':'Hex','string':'ff'}.
 * Lines starting with '#' are comments. */
static void parse_recipe(recipe_t *r, const char *s)
{
    size_t k = 0;
    while (s[k] && isspace((unsigned char)s[k]))
        k++;
    if (s[k] == '[') {
        parse_json_recipe(r, s + k);
        return;
    }
    parser p = {s, 0};
    for (;;) {
        while (p.s[p.i] && (isspace((unsigned char)p.s[p.i]) || p.s[p.i] == '|' || p.s[p.i] == ';'))
            p.i++;
        if (!p.s[p.i])
            break;
        if (p.s[p.i] == '#') {
            while (p.s[p.i] && p.s[p.i] != '\n')
                p.i++;
            continue;
        }
        size_t st = p.i;
        while (p.s[p.i] && (isalnum((unsigned char)p.s[p.i]) || p.s[p.i] == '_' || p.s[p.i] == '-' ||
                            p.s[p.i] == '.' || (unsigned char)p.s[p.i] >= 0x80))
            p.i++;
        if (p.i == st)
            perr(&p, "expected an operation name");
        char *name = strndup(p.s + st, p.i - st);
        /* CyberChef names contain spaces ("To Upper case"): join following words while that names an
         * operation, preferring the longest match */
        {
            buf_t join;
            buf_init(&join);
            buf_puts(&join, name);
            size_t q = p.i, best_end = 0;
            for (int w = 0; w < 5; w++) {
                size_t sp = q;
                while (p.s[sp] == ' ' || p.s[sp] == '\t')
                    sp++;
                if (sp == q)
                    break;
                size_t ws = sp;
                while (p.s[sp] && (isalnum((unsigned char)p.s[sp]) || p.s[sp] == '_' || p.s[sp] == '-' ||
                                   p.s[sp] == '.' || (unsigned char)p.s[sp] >= 0x80))
                    sp++;
                if (sp == ws)
                    break;
                buf_putc(&join, '_');
                buf_put(&join, p.s + ws, sp - ws);
                q = sp;
                if (op_find(buf_cstr(&join)))
                    best_end = q;
            }
            if (best_end) {
                free(name);
                name = strndup(p.s + st, best_end - st);
                p.i = best_end;
            }
            buf_free(&join);
        }
        size_t save = p.i;
        skip_ws(&p);
        int argc = 0, cap = 0;
        char **argv = NULL;
        if (p.s[p.i] == '(') {
            p.i++;
            for (;;) {
                skip_ws(&p);
                if (p.s[p.i] == ')') {
                    p.i++;
                    break;
                }
                if (!p.s[p.i])
                    perr(&p, "missing ')'");
                jv *v = parse_value(&p, 1);
                if (argc + 1 >= cap) {
                    cap = cap ? cap * 2 : 4;
                    argv = xrealloc(argv, (size_t)cap * sizeof *argv);
                }
                argv[argc++] = jv_to_arg(v);
                argv[argc] = NULL;
                skip_ws(&p);
                if (p.s[p.i] == ',')
                    p.i++;
                else if (p.s[p.i] != ')')
                    perr(&p, "expected ',' or ')'");
            }
        } else {
            p.i = save;
        }
        recipe_add(r, name, argv, argc);
        free(name);
    }
}

/* ======================= execution ======================= */
static int g_verbose;

static void run_steps(const step_t *steps, size_t n, buf_t *data);

static void run_fork(const step_t *fork_step, const step_t *rest, size_t n, buf_t *data, size_t *used)
{
    /* find the matching merge (or end of recipe) */
    size_t end = n, depth = 0;
    for (size_t k = 0; k < n; k++) {
        if (!strcmp(rest[k].op->name, OPF_FORK))
            depth++;
        else if (!strcmp(rest[k].op->name, OPF_MERGE)) {
            if (!depth) {
                end = k;
                break;
            }
            depth--;
        }
    }
    const char *split = arg_delim(&fork_step->args, 0, "\\n");
    const char *merge = arg_delim(&fork_step->args, 1, "\\n");
    /* fork args are usually written as escape sequences */
    char sbuf[64], mbuf[64];
    const char *in[2] = {split, merge};
    char *outp[2] = {sbuf, mbuf};
    for (int k = 0; k < 2; k++) {
        size_t j = 0;
        for (const char *c = in[k]; *c && j + 1 < 64; c++) {
            if (c[0] == '\\' && c[1]) {
                c++;
                outp[k][j++] = *c == 'n' ? '\n' : *c == 't' ? '\t' : *c == 'r' ? '\r' : *c;
            } else {
                outp[k][j++] = *c;
            }
        }
        outp[k][j] = 0;
    }
    char **parts;
    size_t *lens, cnt;
    split_lines(data, sbuf[0] ? sbuf : "\n", &parts, &lens, &cnt);
    buf_t result, piece;
    buf_init(&result);
    buf_init(&piece);
    for (size_t k = 0; k < cnt; k++) {
        buf_set(&piece, parts[k], lens[k]);
        run_steps(rest, end, &piece);
        if (k)
            buf_puts(&result, mbuf);
        buf_put(&result, piece.p, piece.n);
    }
    buf_swap(data, &result);
    buf_free(&result);
    buf_free(&piece);
    if (cnt)
        free(parts[0]); /* the private copy split_lines made */
    free(parts);
    free(lens);
    *used = end < n ? end + 1 : n; /* skip the merge too */
}

static void run_steps(const step_t *steps, size_t n, buf_t *data)
{
    buf_t out;
    buf_init(&out);
    for (size_t k = 0; k < n; k++) {
        const step_t *st = &steps[k];
        g_current_op = st->op->name;
        if (!strcmp(st->op->name, OPF_FORK)) {
            size_t used = 0;
            run_fork(st, steps + k + 1, n - k - 1, data, &used);
            k += used;
            continue;
        }
        if (!strcmp(st->op->name, OPF_MERGE))
            continue;
        if (g_verbose)
            fprintf(stderr, "mcc: [%zu] %s (%zu bytes in)\n", k + 1, st->op->name, data->n);
        buf_clear(&out);
        st->op->fn(data, &out, &st->args);
        buf_swap(data, &out);
    }
    g_current_op = NULL;
    buf_free(&out);
}

/* ======================= I/O ======================= */
static void read_all_fd(int fd, buf_t *b, const char *name)
{
    for (;;) {
        buf_reserve(b, 65536);
        ssize_t r = read(fd, b->p + b->n, b->cap - b->n - 1);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            die("read %s: %s", name, strerror(errno));
        }
        if (r == 0)
            break;
        b->n += (size_t)r;
    }
}

static void read_file(const char *path, buf_t *b)
{
    if (!strcmp(path, "-")) {
        read_all_fd(0, b, "stdin");
        return;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_BINARY);
    if (fd < 0)
        die("cannot open '%s': %s", path, strerror(errno));
    read_all_fd(fd, b, path);
    close(fd);
}

static void write_all(int fd, const uint8_t *p, size_t n, const char *name)
{
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EPIPE)
                exit(0);
            die("write %s: %s", name, strerror(errno));
        }
        p += w;
        n -= (size_t)w;
    }
}

/* ======================= main ======================= */
static void usage(void)
{
    printf(
        "mini-cyberchef (mcc) %s - CyberChef-style data transformations on the command line\n"
        "A single static binary: no runtime, no libraries, %d operations.\n"
        "\n"
        "Usage: mcc [options] RECIPE...\n"
        "       command | mcc RECIPE | other-command\n"
        "\n"
        "Input / output:\n"
        "  -i, --input FILE      read input from FILE ('-' = stdin; default: stdin when piped)\n"
        "  -s, --string TEXT     use TEXT as the input\n"
        "  -o, --output FILE     write output to FILE (default: stdout)\n"
        "  -a, --append          append to the output file instead of overwriting it\n"
        "  -n, --newline         always end the output with a newline\n"
        "  -N, --no-newline      never add a newline (default: added only when stdout is a terminal)\n"
        "  -l, --lines           run the recipe on every input line separately\n"
        "\n"
        "Recipe:\n"
        "  -f, --recipe-file F   read the recipe from file F (plain, Chef format or CyberChef JSON)\n"
        "  -v, --verbose         print each step and its input size to stderr\n"
        "\n"
        "Help:\n"
        "  -L, --list [WORD]     list operations, optionally only those matching WORD\n"
        "  -H, --help-op OP      arguments, aliases and examples of one operation\n"
        "  -E, --examples        cookbook of multi-step recipes\n"
        "  -h, --help            this help          -V, --version   print the version\n"
        "\n"
        "Recipe syntax:\n"
        "  op op op                       one operation per argument\n"
        "  'op | op(arg, arg) ; op'       or one string; '|', ';' or spaces separate operations\n"
        "  op(arg1, 'arg 2', \"a\\tb\")      quote arguments containing spaces, commas or parentheses;\n"
        "                                 \\n \\t \\r \\xHH \\uHHHH escapes work in quotes, other\n"
        "                                 backslashes are kept (so regexes like \"\\d+\" work)\n"
        "  \"From_Base64('A-Za-z0-9+/=',true)Gunzip()\"   CyberChef 'Chef format', pasted as is\n"
        "  -f recipe.json                 CyberChef JSON export ('Save recipe' -> JSON)\n"
        "  Names are case-insensitive and ' ', '-' and '_' are equivalent: 'From Base64' = from_base64.\n"
        "  Arguments can be omitted from the right; defaults are shown by 'mcc -H OP'.\n"
        "\n"
        "Byte arguments (keys, IVs, salts, XOR keys):\n"
        "  hex:00ff..  b64:AAE=  utf8:text  dec:1,2,3  bin:0101..   unprefixed: an even-length string\n"
        "  of hex digits is read as hex for cipher keys/IVs, anything else as UTF-8 text.\n"
        "\n"
        "Flow control:\n"
        "  fork(SPLIT, JOIN) ... merge    run the steps in between on each piece of the input\n"
        "  magic                          try decoders recursively and show what works\n"
        "\n"
        "Examples:\n"
        "  echo -n 'Hello' | mcc to_base64                          SGVsbG8=\n"
        "  mcc -s SGVsbG8= from_base64                              Hello\n"
        "  mcc -i dump.b64 from_base64 gunzip -o dump.bin           decode + decompress to a file\n"
        "  mcc -s 48656c6c6f 'from_hex | xor(hex:42) | to_base64'   chain operations\n"
        "  mcc -i words.txt -l sha256                               hash every line\n"
        "  mcc -i report.pdf 'openssl_encrypt(pw)' -o report.enc    openssl-compatible encryption\n"
        "  mcc -i backup.tgz gunzip untar                           list a .tar.gz\n"
        "  mcc -s 'a,b,c' 'fork(\",\", \"-\") to_upper merge'          A-B-C\n"
        "  mcc -i mystery.txt magic                                 guess the encoding\n"
        "  mcc -L compress ; mcc -H aes_encrypt ; mcc -E            discover operations\n"
        "\n"
        "Exit status: 0 on success, 1 on any error (message on stderr, nothing written).\n",
        MCC_VERSION, op_count());
}

int main(int argc, char **argv)
{
    const char *in_file = NULL, *in_str = NULL, *out_file = NULL, *recipe_file = NULL;
    int append = 0, newline = -1, per_line = 0;
    recipe_t recipe = {0};
    buf_t rtext;
    buf_init(&rtext);
#ifdef _WIN32
    win_init();
#endif

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
#define NEEDARG()                                                                                  \
    do {                                                                                           \
        if (i + 1 >= argc)                                                                         \
            die("option %s needs an argument", a);                                                 \
    } while (0)
        if (!strcmp(a, "-i") || !strcmp(a, "--input")) {
            NEEDARG();
            in_file = argv[++i];
        } else if (!strcmp(a, "-s") || !strcmp(a, "--string")) {
            NEEDARG();
            in_str = argv[++i];
        } else if (!strcmp(a, "-o") || !strcmp(a, "--output")) {
            NEEDARG();
            out_file = argv[++i];
        } else if (!strcmp(a, "-f") || !strcmp(a, "--recipe-file")) {
            NEEDARG();
            recipe_file = argv[++i];
        } else if (!strcmp(a, "-a") || !strcmp(a, "--append")) {
            append = 1;
        } else if (!strcmp(a, "-n") || !strcmp(a, "--newline")) {
            newline = 1;
        } else if (!strcmp(a, "-N") || !strcmp(a, "--no-newline")) {
            newline = 0;
        } else if (!strcmp(a, "-l") || !strcmp(a, "--lines")) {
            per_line = 1;
        } else if (!strcmp(a, "-v") || !strcmp(a, "--verbose")) {
            g_verbose = 1;
        } else if (!strcmp(a, "-L") || !strcmp(a, "--list")) {
            op_list(i + 1 < argc && argv[i + 1][0] != '-' ? argv[i + 1] : NULL);
            return 0;
        } else if (!strcmp(a, "-H") || !strcmp(a, "--help-op")) {
            NEEDARG();
            const op_def *op = op_find(argv[++i]);
            if (!op)
                die("unknown operation '%s'", argv[i]);
            op_help(op);
            return 0;
        } else if (!strcmp(a, "-E") || !strcmp(a, "--examples")) {
            print_cookbook();
            return 0;
        } else if (!strcmp(a, "--dump-examples")) {
            dump_examples();
            return 0;
        } else if (!strcmp(a, "--check-examples")) {
            return examples_check();
        } else if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
            usage();
            return 0;
        } else if (!strcmp(a, "-V") || !strcmp(a, "--version")) {
            printf("mcc %s\n", MCC_VERSION);
            return 0;
        } else if (!strcmp(a, "--")) {
            for (i++; i < argc; i++) {
                buf_puts(&rtext, argv[i]);
                buf_putc(&rtext, '\n');
            }
        } else if (a[0] == '-' && a[1]) {
            die("unknown option '%s' (see mcc --help)", a);
        } else {
            buf_puts(&rtext, a);
            buf_putc(&rtext, '\n');
        }
    }

    if (recipe_file) {
        buf_t rf;
        buf_init(&rf);
        read_file(recipe_file, &rf);
        parse_recipe(&recipe, buf_cstr(&rf));
    }
    if (rtext.n)
        parse_recipe(&recipe, buf_cstr(&rtext));

    buf_t data;
    buf_init(&data);
    if (in_str)
        buf_puts(&data, in_str);
    else if (in_file)
        read_file(in_file, &data);
    else if (!isatty(0) && !(recipe.n && is_generator(&recipe.steps[0])))
        read_all_fd(0, &data, "stdin");

    if (per_line) {
        char **parts;
        size_t *lens, cnt;
        split_lines(&data, "\n", &parts, &lens, &cnt);
        buf_t result, line;
        buf_init(&result);
        buf_init(&line);
        for (size_t k = 0; k < cnt; k++) {
            size_t l = lens[k];
            if (l && parts[k][l - 1] == '\r')
                l--;
            buf_set(&line, parts[k], l);
            run_steps(recipe.steps, recipe.n, &line);
            buf_put(&result, line.p, line.n);
            buf_putc(&result, '\n');
        }
        buf_swap(&data, &result);
        if (newline < 0)
            newline = 0;
    } else {
        run_steps(recipe.steps, recipe.n, &data);
    }

    int fd = 1;
    const char *oname = "stdout";
    if (out_file && strcmp(out_file, "-")) {
        fd = open(out_file, O_WRONLY | O_CREAT | O_CLOEXEC | O_BINARY | (append ? O_APPEND : O_TRUNC), 0644);
        if (fd < 0)
            die("cannot open '%s' for writing: %s", out_file, strerror(errno));
        oname = out_file;
        if (newline < 0)
            newline = 0;
    }
    if (newline < 0)
        newline = isatty(fd) && data.n && data.p[data.n - 1] != '\n';
    write_all(fd, data.p, data.n, oname);
    if (newline)
        write_all(fd, (const uint8_t *)"\n", 1, oname);
    if (fd != 1 && close(fd) < 0)
        die("close %s: %s", oname, strerror(errno));
    return 0;
}
