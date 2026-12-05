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

static char *encrypt_tacng(const char *plain, const char *master, char version)
{
    size_t n = strlen(plain), total = TACNG_CRYPT_HEADER + n + TACNG_CRYPT_TAG;
    unsigned char key[32], *buf = NULL;
    char *result = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    int a = 0, b = 0, t = 0;
    if (n > TACNG_CRYPT_MAX_SECRET || !*master)
	goto done;
    buf = malloc(total);
    ctx = EVP_CIPHER_CTX_new();
    if (!buf || !ctx || RAND_bytes(buf, TACNG_CRYPT_HEADER) != 1 || !derive(master, buf, key, version))
	goto done;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
	EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1 ||
	EVP_EncryptInit_ex(ctx, NULL, NULL, key, buf + 16) != 1 ||
	EVP_EncryptUpdate(ctx, NULL, &t, (const unsigned char *) TACNG_CRYPT_PREFIX, TACNG_CRYPT_PREFIX_LEN) != 1 ||
	EVP_EncryptUpdate(ctx, NULL, &t, (const unsigned char *) &version, 1) != 1 ||
	EVP_EncryptUpdate(ctx, NULL, &t, (const unsigned char *) TACNG_CRYPT_SUFFIX, TACNG_CRYPT_SUFFIX_LEN) != 1 ||
	EVP_EncryptUpdate(ctx, buf + TACNG_CRYPT_HEADER, &a, (const unsigned char *) plain, (int) n) != 1 ||
	EVP_EncryptFinal_ex(ctx, buf + TACNG_CRYPT_HEADER + a, &b) != 1 || (size_t) (a + b) != n ||
	EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TACNG_CRYPT_TAG, buf + TACNG_CRYPT_HEADER + n) != 1)
	goto done;
    // EVP_EncodeBlock() writes the NUL after the base64 data
    result = malloc(TACNG_CRYPT_DATA_OFFSET + 4 * ((total + 2) / 3) + 1);
    if (result) {
	memcpy(result, TACNG_CRYPT_PREFIX, TACNG_CRYPT_PREFIX_LEN);
	result[TACNG_CRYPT_VERSION_OFFSET] = version;
	memcpy(result + TACNG_CRYPT_SUFFIX_OFFSET, TACNG_CRYPT_SUFFIX, TACNG_CRYPT_SUFFIX_LEN);
	EVP_EncodeBlock((unsigned char *) result + TACNG_CRYPT_DATA_OFFSET, buf, (int) total);
    }
  done:
    OPENSSL_cleanse(key, sizeof key);
    free(buf);
    EVP_CIPHER_CTX_free(ctx);
    return result;
}

int main(int argc, char **argv)
{
    char *p = NULL, *master = NULL, *input = NULL, *out = NULL;
    char version = '4';
    char *prog = argv[0];

    if (argc > 3 && !strcmp(argv[1], "-v")) {
	version = argv[2][0];
	argc -= 2;
	argv += 2;
    }

    if (argc < 2 ||argc > 4 || (strcmp(argv[1], "-e") && strcmp(argv[1], "-d"))) {
	fprintf(stderr, "Usage: %s [ -v <n> ] ( -e | -d ) [ <masterkey> [ <secret> ] ]\n"
		"\nOptions:\n"
		" -v <n>    sets the number of iterations PKCS5_PBKDF2_HMAC() will use when\n"
		"           encrypting. <n> can a number from 1 to for and defaults to 4.\n"
		"           n=1: %d, n=2: %d, n=3: %d, n=4: %d iterations.\n"
		"           The output will reflect this number after the \"$tacng$\" prefix.\n\n"
		" -e        encrypts\n\n"
		" -d        decrypts\n\n"
		" <masterkey> and <secret> can be set interactively or via the command line.\n",
		prog, 37500 << 1, 37500 << 2, 37500 << 3, 37500 << 4);
	return 1;
    }
    int decrypt = !strcmp(argv[1], "-d");
    if (argc > 2)
	p = argv[2];

    if (!p && !isatty(STDIN_FILENO)) {
	fputs("Interactive terminal required\n", stderr);
	return 1;
    }
    if (!p) {
	p = getpass("Master key: ");
	if (!p)
	    return 1;
    }
    master = strdup(p);
    OPENSSL_cleanse(p, strlen(p));
    if (!master)
	return 1;

    if (argc > 3)
	p = argv[3];
    else
	p = NULL;
    if (!p && !isatty(STDIN_FILENO)) {
	fputs("Interactive terminal required\n", stderr);
	return 1;
    }
    if (!p)
	p = getpass(decrypt ? "Encoded secret: " : "Cleartext secret: ");
    input = p ? strdup(p) : NULL;
    if (p)
	OPENSSL_cleanse(p, strlen(p));
    out = input ? (decrypt ? decrypt_tacng(input, master) : encrypt_tacng(input, master, version)) : NULL;
    OPENSSL_cleanse(master, strlen(master));
    free(master);
    if (input) {
	OPENSSL_cleanse(input, strlen(input));
	free(input);
    }
    if (!out) {
	fputs("Operation failed\n", stderr);
	return 1;
    }
    puts(out);
    OPENSSL_cleanse(out, strlen(out));
    free(out);
    return 0;
}
