/**
 * @file botan/tls.cpp Botan TLS context and credentials
 */
#include <botan/credentials_manager.h>
#include <botan/data_src.h>
#include <botan/dns_name.h>
#include <botan/ec_group.h>
#include <botan/ecdsa.h>
#include <botan/ipv4_address.h>
#include <botan/ipv6_address.h>
#include <botan/pem.h>
#include <botan/pkcs8.h>
#include <botan/rsa.h>
#include <botan/tls_ciphersuite.h>
#include <botan/tls_session_manager_hybrid.h>
#include <botan/tls_session_manager_memory.h>
#include <botan/x509_crl.h>
#include <botan/x509self.h>
#include <algorithm>
#include "tls.h"
extern "C" {
#include <re_sha.h>
}


static std::string_view contents(const mbuf *mb)
{
	return {reinterpret_cast<const char *>(mb->buf), mb->end};
}


/* A PEM bundle can contain a key before, after or between certificates. */
static Chain certificates(std::string_view pem)
{
	Chain chain;
	constexpr auto begin = "-----BEGIN CERTIFICATE-----";
	size_t pos;

	while ((pos = pem.find(begin)) != pem.npos) {
		pem.remove_prefix(pos);
		constexpr std::string_view end = "-----END CERTIFICATE-----";
		size_t len = pem.find(end);
		if (len == pem.npos)
			throw Botan::Decoding_Error("Incomplete certificate");

		len += end.size();
		Botan::DataSource_Memory src(pem.substr(0, len));
		chain.emplace_back(src);
		pem.remove_prefix(len);
	}
	return chain;
}


int identity::parse(std::string_view cert, std::string_view priv,
		    const char *pwd)
{
	return botan_call([&] {
		auto parsed = certificates(cert);
		if (parsed.empty())
			return EBADMSG;

		const auto &leaf = parsed.front();
		const auto &algo = leaf.subject_public_key_algo();
		std::shared_ptr<Botan::Private_Key> pk;
		Botan::DataSource_Memory src(priv);
		while (Botan::PEM_Code::matches(src)) {
			std::string label;
			auto der = Botan::PEM_Code::decode(src, label);

			if (label == "EC PRIVATE KEY")
				pk = std::make_shared<Botan::ECDSA_PrivateKey>(
					algo, der);
			else if (label == "RSA PRIVATE KEY")
				pk = std::make_shared<Botan::RSA_PrivateKey>(
					algo, der);
			else if (label == "PRIVATE KEY")
				pk = Botan::PKCS8::load_key(der);
			else if (label == "ENCRYPTED PRIVATE KEY" && pwd)
				pk = Botan::PKCS8::load_key(der, pwd);

			if (pk)
				break;
		}
		if (!pk)
			return EBADMSG;
		if (pk->subject_public_key() != leaf.subject_public_key_info())
			return EKEYREJECTED;

		chain = std::move(parsed);
		key = std::move(pk);
		return 0;
	}, EBADMSG);
}


int identity::load(const char *path, const char *pwd)
{
	mbuf *mb;
	int err = fs_fread(&mb, path);
	if (err)
		return err;

	err = parse(contents(mb), contents(mb), pwd);
	mem_secclean(mb->buf, mb->end);
	mem_deref(mb);
	return err;
}


int tls_alloc(struct tls **tlsp, enum tls_method method, const char *keyfile,
	      const char *pwd)
{
	if (!tlsp)
		return EINVAL;
	if (enum_value(method) != TLS_METHOD_TLS)
		return ENOSYS;

	struct tls *ctx;
	int err = alloc_object(&ctx);
	if (err)
		return err;

	err = botan_call([&] {
		ctx->rng = std::make_shared<Botan::AutoSeeded_RNG>();
		return keyfile ? ctx->local.load(keyfile, pwd) : 0;
	});

	if (err)
		mem_deref(ctx);
	else
		*tlsp = ctx;

	return err;
}


int tls_set_certificate_pem(struct tls *ctx, const char *cert, size_t len,
			    const char *key, size_t keylen)
{
	if (!ctx || !cert || !len || (key && !keylen))
		return EINVAL;

	return ctx->local.parse({cert, len}, {key ? key : cert,
					      key ? keylen : len});
}


int tls_set_certificate(struct tls *ctx, const char *cert, size_t len)
{
	return tls_set_certificate_pem(ctx, cert, len, nullptr, 0);
}


int tls_set_certificate_chain_pem(struct tls *ctx, const char *pem, size_t len)
{
	return tls_set_certificate(ctx, pem, len);
}


int tls_set_certificate_chain(struct tls *ctx, const char *path)
{
	return ctx && path ? ctx->local.load(path) : EINVAL;
}


int tls_set_selfsigned_ec(struct tls *ctx, const char *cn, const char *curve)
{
	if (!ctx || !cn || !curve)
		return EINVAL;

	return botan_call([&] {
		if (!str_cmp(curve, "prime256v1"))
			curve = "secp256r1";

		auto group = Botan::EC_Group::from_name(curve);
		auto key = std::make_shared<Botan::ECDSA_PrivateKey>(
			*ctx->rng, group);
		Botan::X509_Cert_Options opts;
		opts.common_name = cn;
		auto cert = Botan::X509::create_self_signed_cert(
			opts, *key, "SHA-256", *ctx->rng);
		ctx->local = {{cert}, key, {}};
		return 0;
	}, ENOTSUP);
}


int tls_add_certf(struct tls *ctx, const char *file, const char *host)
{
	if (!ctx || !file)
		return EINVAL;

	return botan_call([&] {
		identity id;
		int err = id.load(file);
		if (err)
			return err;
		if (host)
			id.host = host;
		ctx->certs.push_back(std::move(id));
		return 0;
	});
}


const identity *tls::select(std::string_view sni) const
{
	for (const auto &id : certs) {
		const auto &leaf = id.chain.front();
		if (sni.empty())
			return &id;

		if (auto ip = Botan::IPv4Address::from_string(sni)) {
			if (leaf.matches_ip(*ip))
				return &id;
		}
		else if (auto ip6 = Botan::IPv6Address::from_string(sni)) {
			if (leaf.matches_ip(*ip6))
				return &id;
		}
		else if (auto name = Botan::DNSName::from_string(sni)) {
			if (leaf.matches_dns_name(*name))
				return &id;
		}
	}
	return nullptr;
}


const char *tls_sni_cert_host(const struct tls *ctx, const char *sni)
{
	if (!ctx)
		return nullptr;

	try {
		const auto *id = ctx->select(sni ? sni : "");
		return id && !id->host.empty() ? id->host.c_str() : nullptr;
	}
	catch (...) {
		return nullptr;
	}
}


static int add_ca(const struct tls *ctx, std::string_view pem)
{
	return botan_call([&] {
		auto chain = certificates(pem);
		if (chain.empty())
			return EBADMSG;
		for (const auto &cert : chain)
			ctx->ca.add_certificate(cert);
		return 0;
	}, EBADMSG);
}


int tls_add_capem(const struct tls *ctx, const char *pem)
{
	return ctx && pem ? add_ca(ctx, pem) : EINVAL;
}


int tls_add_ca(struct tls *ctx, const char *file)
{
	return tls_add_cafile_path(ctx, file, nullptr);
}


int tls_add_cafile_path(struct tls *ctx, const char *file, const char *dir)
{
	if (!ctx || (!file && !dir))
		return EINVAL;
	if (dir && !fs_isdir(dir))
		return ENOTDIR;

	if (file) {
		mbuf *mb;
		int err = fs_fread(&mb, file);
		if (err)
			return err;

		err = add_ca(ctx, contents(mb));
		mem_deref(mb);
		if (err)
			return err;
	}

	return botan_call([&] {
		if (dir)
			ctx->dirs.emplace_back(dir);
		return 0;
	}, EBADMSG);
}


int tls_add_crlpem(const struct tls *ctx, const char *pem)
{
	if (!ctx || !pem)
		return EINVAL;

	return botan_call([&] {
		Botan::DataSource_Memory src(pem);
		ctx->ca.add_crl(Botan::X509_CRL(src));
		return 0;
	}, EBADMSG);
}


int cert_fingerprint(const Certificate &cert, unsigned type,
		     uint8_t *md, size_t size)
{
	if (!md)
		return EINVAL;
	if (type != TLS_FINGERPRINT_SHA256)
		return ENOSYS;
	if (size < SHA256_DIGEST_SIZE)
		return EOVERFLOW;

	return botan_call([&] {
		const auto der = cert.BER_encode();
		sha256(der.data(), der.size(), md);
		return 0;
	});
}


int tls_fingerprint(const struct tls *ctx, enum tls_fingerprint type,
		    uint8_t *md, size_t size)
{
	if (!ctx || ctx->local.chain.empty())
		return EINVAL;
	return cert_fingerprint(ctx->local.chain.front(), enum_value(type),
				md, size);
}


static int write_dn(struct tls *ctx, mbuf *mb, bool issuer)
{
	if (!ctx || !mb)
		return EINVAL;
	if (ctx->local.chain.empty())
		return ENOENT;

	return botan_call([&] {
		const auto &c = ctx->local.chain.front();
		const auto &dn = issuer ? c.issuer_dn() : c.subject_dn();
		return mbuf_write_str(mb, dn.to_string().c_str());
	});
}


int tls_get_subject(struct tls *ctx, mbuf *mb)
{
	return write_dn(ctx, mb, false);
}


int tls_get_issuer(struct tls *ctx, mbuf *mb)
{
	return write_dn(ctx, mb, true);
}


int tls_set_verify_purpose(struct tls *ctx, const char *purpose)
{
	if (!ctx || !purpose)
		return EINVAL;

	if (!str_cmp(purpose, "sslserver"))
		ctx->purpose = Botan::Usage_Type::TLS_SERVER_AUTH;
	else if (!str_cmp(purpose, "sslclient"))
		ctx->purpose = Botan::Usage_Type::TLS_CLIENT_AUTH;
	else
		return ENOTSUP;
	return 0;
}


void tls_disable_verify_server(struct tls *ctx)
{
	if (ctx)
		ctx->verify_server = false;
}


void tls_enable_verify_client(struct tls *ctx, bool enable)
{
	if (ctx)
		ctx->verify_client = enable;
}


void tls_set_verify_client_trust_all(struct tls *ctx)
{
	if (ctx)
		ctx->trust_client = true;
}


enum {
	tls12 = static_cast<int>(btls::Version_Code::TLS_V12),
	tls13 = static_cast<int>(btls::Version_Code::TLS_V13),
};


int tls_set_min_proto_version(struct tls *ctx, int version)
{
	if (!ctx)
		return EINVAL;
	if (version && version != tls12 && version != tls13)
		return EACCES;
	ctx->opts.tls12 = version != tls13;
	return 0;
}


int tls_set_max_proto_version(struct tls *ctx, int version)
{
	if (!ctx)
		return EINVAL;
	if (version && version != tls12 && version != tls13)
		return EACCES;
	ctx->opts.tls13 = version != tls12;
	return 0;
}


bool policy::acceptable_ciphersuite(const btls::Ciphersuite &suite) const
{
	return Policy::acceptable_ciphersuite(suite) &&
		(suites.empty() || std::find(suites.begin(), suites.end(),
			suite.ciphersuite_code()) != suites.end());
}


int tls_set_ciphers(struct tls *ctx, const char *names[], size_t count)
{
	if (!ctx || !names || !count)
		return EINVAL;

	return botan_call([&] {
		std::vector<uint16_t> suites;
		for (size_t i = 0; i < count; ++i) {
			if (!names[i])
				return EINVAL;
			auto suite = btls::Ciphersuite::from_name(names[i]);
			if (!suite)
				return ENOTSUP;
			suites.push_back(suite->ciphersuite_code());
		}
		ctx->opts.suites = std::move(suites);
		return 0;
	});
}


namespace {

/* A new ticket key is generated each time resumption is configured. */
struct ticket_credentials final : Botan::Credentials_Manager {
	Botan::secure_vector<uint8_t> key;

	explicit ticket_credentials(Botan::RandomNumberGenerator &rng)
		: key(rng.random_vec(32)) {}

	Botan::secure_vector<uint8_t> session_ticket_key() override
	{
		return key;
	}
};

using session_cache = btls::Session_Manager_In_Memory;

} /* namespace */


int tls_set_resumption(struct tls *ctx, enum tls_resume_mode mode_arg)
{
	const auto mode = enum_value(mode_arg);
	if (!ctx || (mode & ~TLS_RESUMPTION_ALL))
		return EINVAL;

	return botan_call([&] {
		auto &sessions = ctx->server_sessions;
		const auto &rng = ctx->rng;
		if (mode == TLS_RESUMPTION_NONE)
			sessions.reset();
		else if (mode == TLS_RESUMPTION_IDS)
			sessions = std::make_shared<session_cache>(rng);
		else {
			auto keys = std::make_shared<ticket_credentials>(*rng);
			if (mode == TLS_RESUMPTION_ALL)
				sessions = std::make_shared<btls::Session_Manager_Hybrid>(
					std::make_unique<session_cache>(rng),
					keys, rng);
			else
				sessions = std::make_shared<btls::Session_Manager_Stateless>(
					keys, rng);
		}
		return 0;
	});
}


int tls_set_session_reuse(struct tls *ctx, int enabled)
{
	if (!ctx)
		return EINVAL;

	return botan_call([&] {
		std::shared_ptr<btls::Session_Manager> sessions;
		if (enabled)
			sessions = std::make_shared<session_cache>(ctx->rng);

		int err = tls_set_resumption(ctx, enabled ?
			TLS_RESUMPTION_ALL : TLS_RESUMPTION_NONE);
		if (err)
			return err;
		ctx->client_sessions = std::move(sessions);
		return 0;
	});
}
