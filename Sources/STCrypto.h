#ifndef ST_CRYPTO_H
#define ST_CRYPTO_H
#include <stddef.h>
int st_crypto_verify_ed25519(const unsigned char public_key[32], const unsigned char *msg, size_t msg_len, const unsigned char signature[64]);
void st_crypto_sha256_hex(const unsigned char *data, size_t len, char out_hex[65]);
#endif
