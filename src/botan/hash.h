/**
 * @file botan/hash.h Shared Botan digest helper
 */
#include <stdlib.h>
#include <botan/build.h>
#include <botan/ffi.h>


static inline void botan_digest(const char *name, const uint8_t *data,
				size_t len, uint8_t *md)
{
	botan_hash_t hash = NULL;

	if (!md || (!data && len))
		return;

	/* A void digest API must never return an invalid digest on failure. */
	if (botan_hash_init(&hash, name, 0) ||
	    (len && botan_hash_update(hash, data, len)) ||
	    botan_hash_final(hash, md))
		abort();

	botan_hash_destroy(hash);
}
