/**
 * @file botan/aes.cpp AES-CTR and AES-GCM using Botan
 */
#include <botan/aead.h>
#include <botan/exceptn.h>
#include <botan/stream_cipher.h>
#include <cstring>
#include "../../botan/cpp.h"


enum {
	GCM_IV_SIZE = 12,
	GCM_TAG_SIZE = 16,
};


struct aes {
	std::unique_ptr<Botan::StreamCipher> ctr;
	std::unique_ptr<Botan::AEAD_Mode> enc, dec;
	Botan::AEAD_Mode *current = nullptr;
	Botan::secure_vector<uint8_t> aad;
	uint8_t iv[AES_BLOCK_SIZE];
	bool ready = false;
	bool started = false;

	int start(Botan::AEAD_Mode *cipher)
	{
		if (!ready || (current && current != cipher))
			return EINVAL;

		if (!started) {
			current = cipher;
			cipher->reset();
			cipher->set_associated_data(aad);
			cipher->start(iv, GCM_IV_SIZE);
			started = true;
		}
		return 0;
	}
};


int aes_alloc(struct aes **aesp, enum aes_mode mode_arg, const uint8_t *key,
	      size_t key_bits, const uint8_t *iv)
{
	const auto mode = enum_value(mode_arg);
	if (!aesp || !key)
		return EINVAL;
	if ((key_bits != 128 && key_bits != 256) ||
	    (mode != AES_MODE_CTR && mode != AES_MODE_GCM))
		return ENOTSUP;

	struct aes *st;
	int err = alloc_object(&st);
	if (err)
		return err;

	err = botan_call([&] {
		const size_t len = key_bits / 8;
		if (mode == AES_MODE_CTR) {
			st->ctr = Botan::StreamCipher::create_or_throw(
				key_bits == 128 ? "CTR-BE(AES-128)" :
						  "CTR-BE(AES-256)");
			st->ctr->set_key(key, len);
		}
		else {
			const char *name = key_bits == 128 ? "AES-128/GCM" :
							    "AES-256/GCM";
			st->enc = Botan::AEAD_Mode::create_or_throw(
				name, Botan::Cipher_Dir::Encryption);
			st->dec = Botan::AEAD_Mode::create_or_throw(
				name, Botan::Cipher_Dir::Decryption);

			/* libre returns even partial blocks immediately. */
			if (st->enc->update_granularity() != 1 ||
			    st->dec->update_granularity() != 1)
				return ENOTSUP;

			st->enc->set_key(key, len);
			st->dec->set_key(key, len);
		}
		aes_set_iv(st, iv);
		return 0;
	});
	if (err)
		mem_deref(st);
	else
		*aesp = st;

	return err;
}


void aes_set_iv(struct aes *st, const uint8_t *iv)
{
	if (!st || !iv)
		return;

	memcpy(st->iv, iv, st->ctr ? AES_BLOCK_SIZE : GCM_IV_SIZE);
	st->aad.clear();
	st->current = nullptr;
	st->started = false;
	st->ready = true;
}


static int update(struct aes *st, uint8_t *out, const uint8_t *in,
		  size_t len, bool encrypt)
{
	if (!st || !in || !st->ready)
		return EINVAL;

	int err = botan_call([&] {
		if (st->ctr) {
			if (!out)
				return EINVAL;
			if (!st->started) {
				st->ctr->set_iv(st->iv, AES_BLOCK_SIZE);
				st->started = true;
			}
			st->ctr->cipher(in, out, len);
			return 0;
		}

		auto *cipher = encrypt ? st->enc.get() : st->dec.get();
		/* SRTCP supplies associated data in several calls. */
		if (!out) {
			if (st->started || (st->current && st->current != cipher))
				return EINVAL;
			st->current = cipher;
			st->aad.insert(st->aad.end(), in, in + len);
			return 0;
		}

		int e = st->start(cipher);
		if (e)
			return e;
		if (out != in)
			memmove(out, in, len);
		return cipher->process(out, len) == len ? 0 : EPROTO;
	});
	if (err)
		st->ready = false;
	return err;
}


int aes_encr(struct aes *st, uint8_t *out, const uint8_t *in, size_t len)
{
	return update(st, out, in, len, true);
}


int aes_decr(struct aes *st, uint8_t *out, const uint8_t *in, size_t len)
{
	return update(st, out, in, len, false);
}


int aes_get_authtag(struct aes *st, uint8_t *tag, size_t len)
{
	if (!st || !tag || !len)
		return EINVAL;
	if (st->ctr || len != GCM_TAG_SIZE)
		return ENOTSUP;

	int err = botan_call([&] {
		int e = st->start(st->enc.get());
		if (e)
			return e;
		Botan::secure_vector<uint8_t> result;
		st->enc->finish(result);
		if (result.size() != len)
			return EPROTO;
		memcpy(tag, result.data(), len);
		return 0;
	});
	st->ready = false;
	return err;
}


int aes_authenticate(struct aes *st, const uint8_t *tag, size_t len)
{
	if (!st || !tag || !len)
		return EINVAL;
	if (st->ctr || len != GCM_TAG_SIZE)
		return ENOTSUP;

	int err = botan_call([&] {
		int e = st->start(st->dec.get());
		if (e)
			return e;
		Botan::secure_vector<uint8_t> expected(tag, tag + len);
		try {
			st->dec->finish(expected);
		}
		catch (const Botan::Invalid_Authentication_Tag &) {
			return EAUTH;
		}
		return 0;
	});
	st->ready = false;
	return err;
}
