/*
 * A test stand-in for pkcs11-provider: the OpenSSL provider "pkcs11" with
 * a store for "pkcs11:<path>". The objects are the PEM blocks (CERTIFICATE,
 * PRIVATE KEY) of the file, or the file as one DER certificate. Like a
 * token, the first load asks for the PIN (1234), a wrong PIN ends the
 * store, and the store is at its end right after its last object. Only
 * the core headers are used, so no libcrypto is linked.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/core_object.h>
#include <openssl/params.h>

#define PIN "1234"
#define MAX_OBJECTS 16

struct object {
    int type;
    const char *structure;
    unsigned char *der;
    size_t len;
};

struct store {
    struct object objects[MAX_OBJECTS];
    int count, next, logged_in;
};

static int b64(int c)
{
    const char *a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const char *p = c ? strchr(a, c) : NULL;
    return p ? (int) (p - a) : -1;
}

// base64 between begin and end, line breaks skipped; 0 for a character that is not base64
static size_t unbase64(const char *begin, const char *end, unsigned char *out)
{
    size_t len = 0;
    unsigned int acc = 0;
    int bits = 0;
    for (const char *p = begin; p < end; p++) {
	if (*p == '\n' || *p == '\r' || *p == '=')
	    continue;
	int v = b64(*p);
	if (v < 0)
	    return 0;
	acc = (acc << 6) | (unsigned int) v;
	bits += 6;
	if (bits >= 8) {
	    bits -= 8;
	    out[len++] = (unsigned char) (acc >> bits);
	}
    }
    return len;
}

static int add(struct store *s, int type, const char *structure, unsigned char *der, size_t len)
{
    if (s->count == MAX_OBJECTS || !len) {
	free(der);
	return 0;
    }
    struct object *o = &s->objects[s->count++];
    o->type = type;
    o->structure = structure;
    o->der = der;
    o->len = len;
    return 1;
}

static int parse_pem(struct store *s, const char *text)
{
    const char *p = text;
    while ((p = strstr(p, "-----BEGIN "))) {
	const char *label = p + 11;
	const char *body = strstr(label, "-----");
	const char *end = body ? strstr(body + 5, "-----END ") : NULL;
	if (!end)
	    return 0;
	int type = OSSL_OBJECT_UNKNOWN;
	const char *structure = NULL;
	if (!strncmp(label, "CERTIFICATE-----", 16))
	    type = OSSL_OBJECT_CERT;
	else if (!strncmp(label, "PRIVATE KEY-----", 16)) {
	    type = OSSL_OBJECT_PKEY;
	    structure = "PrivateKeyInfo";
	}
	unsigned char *der = malloc((size_t) (end - body));
	size_t len = der ? unbase64(body + 5, end, der) : 0;
	if (type == OSSL_OBJECT_UNKNOWN || !add(s, type, structure, der, len))
	    return 0;
	p = end + 9;
    }
    return 1;
}

static void store_close_(void *ctx)
{
    struct store *s = ctx;
    for (int i = 0; i < s->count; i++)
	free(s->objects[i].der);
    free(s);
}

static void *store_open(void *provctx, const char *uri)
{
    (void) provctx;
    if (strncmp(uri, "pkcs11:", 7))
	return NULL;
    FILE *f = fopen(uri + 7, "rb");
    if (!f)
	return NULL;
    struct store *s = calloc(1, sizeof(struct store));
    unsigned char *buf = malloc(65536);
    size_t len = buf ? fread(buf, 1, 65535, f) : 0;
    fclose(f);
    int ok = s && buf;
    if (ok) {
	buf[len] = 0;
	if (strstr((char *) buf, "-----BEGIN "))
	    ok = parse_pem(s, (char *) buf);
	else {
	    ok = add(s, OSSL_OBJECT_CERT, NULL, buf, len);
	    buf = NULL;
	}
    }
    free(buf);
    if (!ok && s) {
	store_close_(s);
	s = NULL;
    }
    return s;
}

static int store_load(void *ctx, OSSL_CALLBACK *object_cb, void *object_cbarg, OSSL_PASSPHRASE_CALLBACK *pw_cb, void *pw_cbarg)
{
    struct store *s = ctx;
    if (!s->logged_in) {
	char pin[64];
	size_t pin_len = 0;
	OSSL_PARAM info[] = { OSSL_PARAM_END };
	if (!pw_cb || !pw_cb(pin, sizeof(pin), &pin_len, info, pw_cbarg) || pin_len != strlen(PIN) || memcmp(pin, PIN, pin_len)) {
	    s->next = s->count;
	    return 0;
	}
	s->logged_in = 1;
    }
    if (s->next >= s->count)
	return 0;
    struct object *o = &s->objects[s->next++];
    OSSL_PARAM params[4];
    int n = 0;
    params[n++] = (OSSL_PARAM) { OSSL_OBJECT_PARAM_TYPE, OSSL_PARAM_INTEGER, &o->type, sizeof(o->type), 0 };
    params[n++] = (OSSL_PARAM) { OSSL_OBJECT_PARAM_DATA, OSSL_PARAM_OCTET_STRING, o->der, o->len, 0 };
    if (o->structure)
	params[n++] = (OSSL_PARAM) { OSSL_OBJECT_PARAM_DATA_STRUCTURE, OSSL_PARAM_UTF8_STRING, (void *) o->structure, strlen(o->structure), 0 };
    params[n] = (OSSL_PARAM) OSSL_PARAM_END;
    return object_cb(params, object_cbarg);
}

static int store_eof(void *ctx)
{
    struct store *s = ctx;
    return s->next >= s->count;
}

static int store_close(void *ctx)
{
    store_close_(ctx);
    return 1;
}

static const OSSL_DISPATCH store_functions[] = {
    { OSSL_FUNC_STORE_OPEN, (void (*)(void)) store_open },
    { OSSL_FUNC_STORE_LOAD, (void (*)(void)) store_load },
    { OSSL_FUNC_STORE_EOF, (void (*)(void)) store_eof },
    { OSSL_FUNC_STORE_CLOSE, (void (*)(void)) store_close },
    { 0, NULL }
};

static const OSSL_ALGORITHM stores[] = {
    { "pkcs11", "provider=pkcs11", store_functions, "test token" },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM *query(void *provctx, int id, int *no_cache)
{
    (void) provctx;
    *no_cache = 0;
    return id == OSSL_OP_STORE ? stores : NULL;
}

static void teardown(void *provctx)
{
    (void) provctx;
}

static const OSSL_DISPATCH dispatch[] = {
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void)) query },
    { OSSL_FUNC_PROVIDER_TEARDOWN, (void (*)(void)) teardown },
    { 0, NULL }
};

int OSSL_provider_init(const OSSL_CORE_HANDLE *handle, const OSSL_DISPATCH *in, const OSSL_DISPATCH **out, void **provctx)
{
    (void) in;
    *out = dispatch;
    *provctx = (void *) handle;
    return 1;
}
