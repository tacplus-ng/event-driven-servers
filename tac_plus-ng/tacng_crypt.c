/*
 * Custom encryption routines for tac_plus-ng
 *
 * Build: cc -std=c99 -Wall -Wextra -O2 tacng_crypt.c -lcrypto -o tacng_crypt
 * Usage: tacng_crypt [ -v ( 1 | 2 | 3 | 4 ) ] ( -e | -d ) [ masterkey [ secret ] ]
 */

#define _DEFAULT_SOURCE
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "tacng_crypt.h"

int derive(const char *master, const unsigned char *salt, unsigned char *key, char version)
{
    if (version < TACNG_CRYPT_VERSION_FIRST || version > TACNG_CRYPT_VERSION_LAST)
	return 0;
    version -= '0';
    int iter = 37500 << version;
    return PKCS5_PBKDF2_HMAC(master, strlen(master), salt, 16, iter, EVP_sha256(), 32, key) == 1;
}

char *decrypt_tacng(const char *encoded, const char *master)
{
    unsigned char key[32], *buf = NULL;
    char *plain = NULL, *canonical = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    int a = 0, b = 0, t = 0, raw = 0, ok = 0;
    size_t n = 0, m = 0, pad = 0;
    if (!*master || strncmp(encoded, TACNG_CRYPT_PREFIX, TACNG_CRYPT_PREFIX_LEN))
	goto done;
    char version = encoded[TACNG_CRYPT_VERSION_OFFSET];
    // the version check stops at the NUL of "$tacng$", before the suffix is read
    if (version < TACNG_CRYPT_VERSION_FIRST || version > TACNG_CRYPT_VERSION_LAST || strncmp(encoded + TACNG_CRYPT_SUFFIX_OFFSET, TACNG_CRYPT_SUFFIX, TACNG_CRYPT_SUFFIX_LEN))
	goto done;
    encoded += TACNG_CRYPT_DATA_OFFSET;
    m = strlen(encoded);
    if (!m || m % 4 || m > 4 * ((TACNG_CRYPT_HEADER + TACNG_CRYPT_MAX_SECRET + TACNG_CRYPT_TAG + 2) / 3))
	goto done;
    buf = malloc(m / 4 * 3);
    canonical = malloc(m + 1);
    ctx = EVP_CIPHER_CTX_new();
    if (!buf || !canonical || !ctx)
	goto done;
    raw = EVP_DecodeBlock(buf, (const unsigned char *) encoded, (int) m);
    if (raw < 0)
	goto done;
    if (encoded[m - 1] == '=')
	pad++;
    if (encoded[m - 2] == '=')
	pad++;
    if ((size_t) raw < pad + TACNG_CRYPT_HEADER + TACNG_CRYPT_TAG)
	goto done;
    raw -= (int) pad;
    EVP_EncodeBlock((unsigned char *) canonical, buf, raw);
    if (strcmp(canonical, encoded))
	goto done;
    n = (size_t) raw - TACNG_CRYPT_HEADER - TACNG_CRYPT_TAG;
    if (n > TACNG_CRYPT_MAX_SECRET || !derive(master, buf, key, version))
	goto done;
    plain = malloc(n + 1);
    if (!plain)
	goto done;
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
	EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1 ||
	EVP_DecryptInit_ex(ctx, NULL, NULL, key, buf + 16) != 1 ||
	EVP_DecryptUpdate(ctx, NULL, &t, (const unsigned char *) TACNG_CRYPT_PREFIX, TACNG_CRYPT_PREFIX_LEN) != 1 ||
	EVP_DecryptUpdate(ctx, NULL, &t, (const unsigned char *) &version, 1) != 1 ||
	EVP_DecryptUpdate(ctx, NULL, &t, (const unsigned char *) TACNG_CRYPT_SUFFIX, TACNG_CRYPT_SUFFIX_LEN) != 1 ||
	EVP_DecryptUpdate(ctx, (unsigned char *) plain, &a, buf + TACNG_CRYPT_HEADER, (int) n) != 1 ||
	EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TACNG_CRYPT_TAG, buf + TACNG_CRYPT_HEADER + n) != 1 ||
	EVP_DecryptFinal_ex(ctx, (unsigned char *) plain + a, &b) != 1 || (size_t) (a + b) != n || memchr(plain, 0, n))
	goto done;
    plain[n] = 0;
    ok = 1;
  done:
    OPENSSL_cleanse(key, sizeof key);
    free(buf);
    free(canonical);
    EVP_CIPHER_CTX_free(ctx);
    if (!ok && plain) {
	OPENSSL_cleanse(plain, n + 1);
	free(plain);
	plain = NULL;
    }
    return plain;
}
