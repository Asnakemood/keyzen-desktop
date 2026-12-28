/*
 * keyzen_core.h — C ABI of the Keyzen Desktop protocol core.
 *
 * Every function except keyzen_version and keyzen_free returns a newly
 * allocated UTF-8 JSON document. The caller owns it and must release it with
 * keyzen_free(). The JSON always has an "ok" boolean; when "ok" is false an
 * "error" string explains why.
 */
#ifndef KEYZEN_CORE_H
#define KEYZEN_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Static library version, e.g. "0.1.0". Do not free. */
const char *keyzen_version(void);

/*
 * Classify a search query the same way the Keyzen worker does.
 * Result: {"kind":"fpr|keyid|unsupported|email|text|empty","query":"..."}
 *         plus "reason":"short-key-id|v3-fingerprint" for unsupported input.
 */
char *keyzen_classify_query(const char *raw);

/*
 * Parse an HKP machine-readable index (op=index&options=mr).
 * Result: {"ok":true,"keys":[{fpr,algo,bits,created,expires,revoked,expired,
 *          verified,uids:[{uid,created,expires,revoked,expired}]}]}
 */
char *keyzen_parse_mr_index(const char *body);

/*
 * Inspect an ASCII-armored OpenPGP key (one or more concatenated blocks).
 * Result: {"ok":true,"crcOk":true,"keys":[{version,fpr,keyid,algo,algoName,
 *          bits,created,expires,revoked,uids:[...],subkeys,packets,bytes}]}
 */
char *keyzen_inspect_key(const char *armored);

/*
 * Encode binary OpenPGP packet data as an ASCII-armored public key block.
 * Result: {"ok":true,"armored":"-----BEGIN PGP PUBLIC KEY BLOCK-----..."}
 */
char *keyzen_armor_public_key(const uint8_t *data, size_t len);

/*
 * WKD lookup hash for an address (z-base-32 of SHA-1 of the lowercased local
 * part). Result: {"ok":true,"hash":"...","local":"...","domain":"..."}
 */
char *keyzen_wkd_hash(const char *email);

/* Release a string returned by any function above. NULL is a no-op. */
void keyzen_free(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* KEYZEN_CORE_H */