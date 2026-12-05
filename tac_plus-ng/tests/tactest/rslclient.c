// TLS client for the record_size_limit tests (RFC 8449): it can send record_size_limit and max_fragment_length.
// usage: rslclient address port 12|13|d12 limit mfl-code cert key (d12: DTLS 1.2 over UDP)
// limit 0 sends no record_size_limit, mfl-code 0 no max_fragment_length. The SNI is "localhost".
// Output: "handshake=ok|failed server_ext=0|1|bad server_limit=N mfl=N max_record=N", max_record of the encrypted records.
#include <arpa/inet.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#define RECORD_SIZE_LIMIT 28

static unsigned client_limit, server_limit, max_record;
static const char *server_ext = "0";

static int add_cb(SSL *s, unsigned int type, unsigned int context, const unsigned char **out, size_t *outlen, X509 *x, size_t chainidx,
		  int *al, void *arg)
{
    static unsigned char v[2];
    if (!client_limit)
	return 0;
    v[0] = client_limit >> 8, v[1] = client_limit & 0xff;
    *out = v, *outlen = 2;
    return 1;
}

static int parse_cb(SSL *s, unsigned int type, unsigned int context, const unsigned char *in, size_t inlen, X509 *x, size_t chainidx,
		    int *al, void *arg)
{
    server_ext = "bad";
    if (inlen == 2) {
	server_limit = in[0] << 8 | in[1];
	if (server_limit >= 64)	// RFC 8449 section 4
	    server_ext = "1";
    }
    return 1;
}

static void msg_cb(int write_p, int version, int content_type, const void *buf, size_t len, SSL *ssl, void *arg)
{
    const unsigned char *h = buf;
    // header of a received record; type 23 is every encrypted record in TLS 1.3, application data in TLS 1.2
    if (!write_p && content_type == SSL3_RT_HEADER && len == 5 && h[0] == SSL3_RT_APPLICATION_DATA) {
	unsigned n = h[3] << 8 | h[4];
	if (n > max_record)
	    max_record = n;
    }
}

int main(int argc, char **argv)
{
    if (argc != 8) {
	fprintf(stderr, "usage: %s address port 12|13|d12 limit mfl-code cert key\n", argv[0]);
	return 2;
    }
    int dtls = !strcmp(argv[3], "d12");
    int version = dtls ? DTLS1_2_VERSION : atoi(argv[3]) == 13 ? TLS1_3_VERSION : TLS1_2_VERSION;
    client_limit = atoi(argv[4]);
    int mfl = atoi(argv[5]);

    struct addrinfo hints = {.ai_socktype = dtls ? SOCK_DGRAM : SOCK_STREAM,.ai_flags = AI_NUMERICHOST }, *ai;
    if (getaddrinfo(argv[1], argv[2], &hints, &ai))
	return 2;
    int fd = socket(ai->ai_family, hints.ai_socktype, 0);
    if (fd < 0 || connect(fd, ai->ai_addr, ai->ai_addrlen))
	return 2;

    SSL_CTX *ctx = SSL_CTX_new(dtls ? DTLS_client_method() : TLS_client_method());
    SSL_CTX_set_min_proto_version(ctx, version);
    SSL_CTX_set_max_proto_version(ctx, version);
    SSL_CTX_set_ciphersuites(ctx, "TLS_AES_256_GCM_SHA384");	// a 16-byte tag; the test computes the content from the record size
    SSL_CTX_set_cipher_list(ctx, "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES256-GCM-SHA384");
    if (SSL_CTX_use_certificate_file(ctx, argv[6], SSL_FILETYPE_PEM) != 1 || SSL_CTX_use_PrivateKey_file(ctx, argv[7], SSL_FILETYPE_PEM) != 1)
	return 2;
    if (!SSL_CTX_add_custom_ext(ctx, RECORD_SIZE_LIMIT, SSL_EXT_CLIENT_HELLO | SSL_EXT_TLS1_2_SERVER_HELLO | SSL_EXT_TLS1_3_ENCRYPTED_EXTENSIONS,
				add_cb, NULL, NULL, parse_cb, NULL))
	return 2;
    if (mfl)
	SSL_CTX_set_tlsext_max_fragment_length(ctx, mfl);
    SSL_CTX_set_msg_callback(ctx, msg_cb);

    SSL *ssl = SSL_new(ctx);
    if (dtls) {
	BIO *bio = BIO_new_dgram(fd, BIO_NOCLOSE);
	BIO_ctrl(bio, BIO_CTRL_DGRAM_SET_CONNECTED, 0, ai->ai_addr);
	struct timeval tv = {.tv_sec = 1 };
	BIO_ctrl(bio, BIO_CTRL_DGRAM_SET_RECV_TIMEOUT, 0, &tv);
	SSL_set_bio(ssl, bio, bio);
    } else
	SSL_set_fd(ssl, fd);
    SSL_set_tlsext_host_name(ssl, "localhost");
    int ok = SSL_connect(ssl) == 1;
    // DTLS: send a lost handshake message again, as "openssl s_client -timeout" does
    for (int i = 0; dtls && !ok && i < 10 && SSL_get_error(ssl, -1) == SSL_ERROR_WANT_READ; i++) {
	DTLSv1_handle_timeout(ssl);
	ok = SSL_connect(ssl) == 1;
    }
    int negotiated_mfl = ok ? SSL_SESSION_get_max_fragment_length(SSL_get_session(ssl)) : 0;
    printf("handshake=%s server_ext=%s server_limit=%u mfl=%d max_record=%u\n", ok ? "ok" : "failed", server_ext, server_limit, negotiated_mfl,
	   max_record);
    if (!ok)
	ERR_print_errors_fp(stdout);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    close(fd);
    return 0;
}
