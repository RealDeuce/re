/**
 * @file botan/tls_tcp.cpp Botan TLS over TCP
 */
#include <botan/credentials_manager.h>
#include <botan/ocsp.h>
#include <botan/tls_callbacks.h>
#include <botan/tls_client.h>
#include <botan/tls_exceptn.h>
#include <botan/tls_server.h>
#include <botan/tls_session.h>
#include <botan/tls_session_manager_noop.h>
#include <algorithm>
#include "tls.h"


namespace {

struct callbacks final : btls::Callbacks, Botan::Credentials_Manager {
	struct tls *ctx = nullptr;
	tcp_conn *tcp = nullptr;
	tcp_helper *th = nullptr;
	mbuf plain{};
	identity local;
	std::string hostname;
	std::string cipher;
	Chain peer;
	tls_conn_d verify{};
	int depth = -1;
	int error = 0;
	bool active = false;
	bool check_client = false;
	bool verified = false;
	bool resumed = false;

	~callbacks() override
	{
		mbuf_reset(&plain);
		mem_deref(th);
		mem_deref(tcp);
		mem_deref(ctx);
	}

	void tls_emit_data(std::span<const uint8_t> data) override
	{
		mbuf mb{const_cast<uint8_t *>(data.data()), data.size(),
			0, data.size()};
		if (!error)
			error = tcp_send_helper(tcp, &mb, th);
	}

	void tls_record_received(uint64_t, std::span<const uint8_t> data)
		override
	{
		if (!error)
			error = mbuf_write_mem(&plain, data.data(), data.size());
	}

	void tls_alert(btls::Alert alert) override
	{
		if (alert.is_fatal() && !error)
			error = EPROTO;
	}

	void tls_session_established(const btls::Session_Summary &s) override
	{
		cipher = s.ciphersuite().to_string();
		peer = s.peer_certs();
		resumed = s.was_resumption();
		if (resumed && active && !hostname.empty())
			verified = true;
	}

	std::vector<Botan::Certificate_Store *> trusted_certificate_authorities(
		const std::string &, const std::string &) override
	{
		std::vector<Botan::Certificate_Store *> stores{&ctx->ca};
		for (auto &dir : ctx->dirs)
			stores.push_back(&dir);
		return stores;
	}

	void tls_verify_cert_chain(const Chain &chain,
		const std::vector<std::optional<Botan::OCSP::Response>> &ocsp,
		const std::vector<Botan::Certificate_Store *> &roots,
		Botan::Usage_Type usage, std::string_view,
		const btls::Policy &opts) override
	{
		/* libre enables verification per connection. */
		if (active ? hostname.empty() : !check_client)
			return;

		if (ctx->purpose != Botan::Usage_Type::UNSPECIFIED)
			usage = ctx->purpose;

		try {
			Callbacks::tls_verify_cert_chain(chain, ocsp, roots,
				usage, hostname, opts);
			verified = depth < 0 ||
				chain.size() <= static_cast<size_t>(depth) + 1;
		}
		catch (const btls::TLS_Exception &) {
			if (!verify.verifyh)
				throw;
			verified = false;
		}

		if (verify.verifyh)
			verified = verify.verifyh(verified, verify.arg) == 1;
		if (!verified)
			throw btls::TLS_Exception(btls::AlertType::BadCertificate);
	}

	Chain find_cert_chain(const std::vector<std::string> &types,
		const std::vector<Botan::AlgorithmIdentifier> &,
		const std::vector<Botan::X509_DN> &, const std::string &,
		const std::string &name) override
	{
		if (!active && !ctx->certs.empty()) {
			const auto *id = ctx->select(name);
			if (!id)
				throw btls::TLS_Exception(
					btls::AlertType::UnrecognizedName);
			local = *id;
		}

		if (!local.key || (!types.empty() &&
		    std::find(types.begin(), types.end(), local.key->algo_name())
			== types.end()))
			return {};
		return local.chain;
	}

	std::shared_ptr<Botan::Private_Key> private_key_for(
		const Certificate &cert, const std::string &,
		const std::string &) override
	{
		if (local.chain.empty() || local.chain.front() != cert)
			return nullptr;
		return local.key;
	}
};

} /* namespace */


struct tls_conn {
	std::shared_ptr<callbacks> cb = std::make_shared<callbacks>();
	std::unique_ptr<btls::Channel> channel;
	bool up = false;

	~tls_conn()
	{
		if (channel && up) {
			botan_call([&] {
				channel->close();
				return 0;
			});
		}
	}

	int start(bool active);
};


int tls_conn::start(bool active)
{
	auto *ctx = cb->ctx;
	cb->active = active;
	auto opts = std::make_shared<policy>(ctx->opts);
	opts->request_client = cb->check_client || ctx->trust_client;
	auto sessions = active ? ctx->client_sessions : ctx->server_sessions;

	/* Never resume across a change of client identity or client auth. */
	if (!sessions || cb->check_client || ctx->trust_client ||
	    cb->local.key != ctx->local.key)
		sessions = std::make_shared<btls::Session_Manager_Noop>();

	if (active) {
		sa peer;
		char ip[64];
		int err = tcp_conn_peer_get(cb->tcp, &peer);
		if (err)
			return err;
		err = sa_ntop(&peer, ip, sizeof(ip));
		if (err)
			return err;

		/* Separate verified and anonymous entries even for one IP. */
		bool anon = cb->hostname.empty();
		btls::Server_Information info(anon ? ip : cb->hostname,
			anon ? "anonymous" : "tls", sa_port(&peer));
		channel = std::make_unique<btls::Client>(cb, sessions, cb,
			opts, ctx->rng, info, opts->latest_supported_version(false));
	}
	else {
		channel = std::make_unique<btls::Server>(cb, sessions, cb,
							opts, ctx->rng);
	}
	return cb->error;
}


static bool estab_handler(int *err, bool active, void *arg)
{
	auto *tc = static_cast<tls_conn *>(arg);
	if (active)
		*err = botan_call([&] { return tc->start(true); });

	return true;
}


static bool send_handler(int *err, mbuf *mb, void *arg)
{
	auto *tc = static_cast<tls_conn *>(arg);
	*err = botan_call([&] {
		if (!tc->up)
			return ENOTCONN;
		tc->channel->send(mbuf_buf(mb), mbuf_get_left(mb));
		return tc->cb->error;
	});
	return true;
}


static bool recv_handler(int *err, mbuf *mb, bool *estab, void *arg)
{
	auto *tc = static_cast<tls_conn *>(arg);
	*err = botan_call([&] {
		if (!tc->channel) {
			int e = tc->start(false);
			if (e)
				return e;
		}

		tc->channel->received_data(mbuf_buf(mb), mbuf_get_left(mb));
		if (tc->cb->error)
			return tc->cb->error;

		if (!tc->up && tc->channel->is_active()) {
			tc->up = true;
			*estab = true;
		}

		/* Deliver all complete records from this read together. */
		auto &plain = tc->cb->plain;
		plain.pos = 0;
		std::swap(plain, *mb);
		plain.pos = plain.end = 0;
		return 0;
	});
	return *err || !tc->up;
}


int tls_start_tcp(struct tls_conn **ptc, struct tls *ctx, tcp_conn *tcp,
		  int layer)
{
	if (!ptc || !ctx || !tcp)
		return EINVAL;

	tls_conn *tc;
	int err = alloc_object(&tc);
	if (err)
		return err;

	auto &cb = *tc->cb;
	cb.ctx = static_cast<tls *>(mem_ref(ctx));
	cb.tcp = static_cast<tcp_conn *>(mem_ref(tcp));
	err = botan_call([&] {
		cb.local = ctx->local;
		return tcp_register_helper(&cb.th, tcp, layer, estab_handler,
					   send_handler, recv_handler, tc);
	});
	if (err)
		mem_deref(tc);
	else
		*ptc = tc;

	return err;
}


const tcp_conn *tls_get_tcp_conn(const tls_conn *tc)
{
	return tc ? tc->cb->tcp : nullptr;
}


int tls_conn_change_cert(tls_conn *tc, const char *file)
{
	if (!tc || !file)
		return EINVAL;
	if (tc->channel)
		return EALREADY;
	return tc->cb->local.load(file);
}


int tls_set_verify_server(tls_conn *tc, const char *host)
{
	if (!tc || !str_isset(host))
		return EINVAL;
	if (tc->channel)
		return EALREADY;
	if (!tc->cb->ctx->verify_server)
		return 0;

	return botan_call([&] {
		tc->cb->hostname = host;
		return 0;
	});
}


int tls_verify_client(tls_conn *tc)
{
	if (!tc)
		return EINVAL;
	if (tc->channel)
		return EALREADY;
	tc->cb->check_client = tc->cb->ctx->verify_client;
	return 0;
}


int tls_set_verify_client_handler(tls_conn *tc, int depth,
	int (*verifyh)(int, void *), void *arg)
{
	if (!tc)
		return EINVAL;
	if (tc->channel)
		return EALREADY;
	tc->cb->check_client = true;
	tc->cb->depth = depth;
	tc->cb->verify = {verifyh, arg};
	return 0;
}


int tls_peer_verify(const tls_conn *tc)
{
	if (!tc)
		return EINVAL;
	return tc->up && tc->cb->verified ? 0 : EAUTH;
}


int tls_peer_fingerprint(const tls_conn *tc, enum tls_fingerprint type,
			 uint8_t *md, size_t size)
{
	if (!tc || !md)
		return EINVAL;
	if (tc->cb->peer.empty())
		return ENOENT;
	return cert_fingerprint(tc->cb->peer.front(), enum_value(type),
				md, size);
}


int tls_peer_common_name(const tls_conn *tc, char *cn, size_t size)
{
	if (!tc || !cn || !size)
		return EINVAL;
	if (tc->cb->peer.empty())
		return ENOENT;

	return botan_call([&] {
		const auto &dn = tc->cb->peer.front().subject_dn();
		auto names = dn.get_attribute("X520.CommonName");
		if (names.empty())
			return ENOENT;
		if (names.front().size() >= size)
			return EOVERFLOW;
		str_ncpy(cn, names.front().c_str(), size);
		return 0;
	});
}


const char *tls_cipher_name(const tls_conn *tc)
{
	return tc && tc->up ? tc->cb->cipher.c_str() : nullptr;
}


bool tls_get_session_reuse(const tls_conn *tc)
{
	return tc && tc->cb->ctx->client_sessions;
}


bool tls_session_reused(const tls_conn *tc)
{
	return tc && tc->cb->resumed;
}


/* Botan performs lookup and insertion during the handshake. */
int tls_reuse_session(const tls_conn *tc)
{
	return tc ? 0 : EINVAL;
}


int tls_update_sessions(const tls_conn *tc)
{
	return tc ? 0 : EINVAL;
}
