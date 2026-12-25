/**
 * @file botan/hmac.c HMAC using Botan
 */
#include <stdlib.h>
#include <string.h>
#include <botan/build.h>
#include <botan/ffi.h>
#include <re_types.h>
#include <re_mem.h>
#include <re_sha.h>
#include <re_hmac.h>


struct hmac {
	botan_mac_t mac;
	size_t size;
};


static void destructor(void *arg)
{
	struct hmac *h = arg;

	if (h->mac)
		botan_mac_destroy(h->mac);
}


static int init(struct hmac *h, enum hmac_hash hash,
		const uint8_t *key, size_t len)
{
	const char *name;

	switch (hash) {
	case HMAC_HASH_SHA1:
		name = "HMAC(SHA-1)";
		h->size = SHA1_DIGEST_SIZE;
		break;

	case HMAC_HASH_SHA256:
		name = "HMAC(SHA-256)";
		h->size = SHA256_DIGEST_SIZE;
		break;

	default:
		return ENOTSUP;
	}

	int r = botan_mac_init(&h->mac, name, 0);
	if (!r)
		r = botan_mac_set_key(h->mac, key, len);

	if (r == BOTAN_FFI_ERROR_OUT_OF_MEMORY)
		return ENOMEM;
	return r ? EPROTO : 0;
}


int hmac_create(struct hmac **hp, enum hmac_hash hash,
		const uint8_t *key, size_t len)
{
	struct hmac *h;
	int err;

	if (!hp || !key || !len)
		return EINVAL;

	h = mem_zalloc(sizeof(*h), destructor);
	if (!h)
		return ENOMEM;

	err = init(h, hash, key, len);
	if (err)
		mem_deref(h);
	else
		*hp = h;

	return err;
}


int hmac_digest(struct hmac *h, uint8_t *md, size_t size,
		const uint8_t *data, size_t len)
{
	uint8_t digest[SHA256_DIGEST_SIZE];

	if (!h || !md || !size || (!data && len))
		return EINVAL;

	if ((len && botan_mac_update(h->mac, data, len)) ||
	    botan_mac_final(h->mac, digest))
		return EPROTO;

	memcpy(md, digest, MIN(h->size, size));
	mem_secclean(digest, sizeof(digest));
	return 0;
}


static void digest(enum hmac_hash hash, const uint8_t *key, size_t keylen,
		   const uint8_t *data, size_t len, uint8_t *out, size_t size)
{
	struct hmac h = {0};

	if (!out || !size || (!key && keylen) || (!data && len))
		return;

	if (init(&h, hash, key, keylen) ||
	    hmac_digest(&h, out, size, data, len))
		abort();

	destructor(&h);
}


void hmac_sha1(const uint8_t *key, size_t keylen,
	       const uint8_t *data, size_t len, uint8_t *out, size_t size)
{
	digest(HMAC_HASH_SHA1, key, keylen, data, len, out, size);
}


void hmac_sha256(const uint8_t *key, size_t keylen,
		 const uint8_t *data, size_t len, uint8_t *out, size_t size)
{
	digest(HMAC_HASH_SHA256, key, keylen, data, len, out, size);
}
