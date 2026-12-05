#ifndef __TACNG_CRYPT__
#define __TACNG_CRYPT__

#define TACNG_CRYPT_PREFIX "$tacng$"
#define TACNG_CRYPT_SUFFIX "$"
#define TACNG_CRYPT_PREFIX_LEN (sizeof(TACNG_CRYPT_PREFIX) - 1)
#define TACNG_CRYPT_SUFFIX_LEN (sizeof(TACNG_CRYPT_SUFFIX) - 1)
#define TACNG_CRYPT_VERSION_FIRST '1'
#define TACNG_CRYPT_VERSION_LAST '4'
// a value is PREFIX, one version character, SUFFIX, then the base64 data
#define TACNG_CRYPT_VERSION_OFFSET TACNG_CRYPT_PREFIX_LEN
#define TACNG_CRYPT_SUFFIX_OFFSET (TACNG_CRYPT_VERSION_OFFSET + 1)
#define TACNG_CRYPT_DATA_OFFSET (TACNG_CRYPT_SUFFIX_OFFSET + TACNG_CRYPT_SUFFIX_LEN)
#define TACNG_CRYPT_MAX_SECRET 16384
#define TACNG_CRYPT_HEADER 28
#define TACNG_CRYPT_TAG 16

char *decrypt_tacng(const char *encoded, const char *master);
int derive(const char *master, const unsigned char *salt, unsigned char *key, char version);
#endif
