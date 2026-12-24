/**
 * @file botan/tls.h Private Botan TLS definitions
 */
#pragma once

#include <botan/auto_rng.h>
#include <botan/certstor.h>
#include <botan/tls_policy.h>
#include <botan/tls_session_manager.h>
#include <botan/x509cert.h>
#include <list>
#include "../../botan/cpp.h"


namespace btls = Botan::TLS;
using Certificate = Botan::X509_Certificate;
using Chain = std::vector<Certificate>;


struct identity {
	Chain chain;
	std::shared_ptr<Botan::Private_Key> key;
	std::string host;

	int load(const char *path, const char *pwd = nullptr);
	int parse(std::string_view cert, std::string_view priv,
		  const char *pwd = nullptr);
};


struct policy : btls::Policy {
	bool tls12 = true;
	bool tls13 = true;
	bool request_client = false;
	std::vector<uint16_t> suites;

	bool allow_tls12() const override { return tls12; }
	bool allow_tls13() const override { return tls13; }
	/* As with OpenSSL, a CA alone suffices without a CRL or OCSP. */
	bool require_cert_revocation_info() const override { return false; }
	bool request_client_certificate_authentication() const override
	{
		return request_client;
	}

	bool acceptable_ciphersuite(const btls::Ciphersuite &suite)
		const override;
};


struct tls {
	std::shared_ptr<Botan::AutoSeeded_RNG> rng;
	std::shared_ptr<btls::Session_Manager> client_sessions;
	std::shared_ptr<btls::Session_Manager> server_sessions;
	mutable Botan::Certificate_Store_In_Memory ca;
	std::list<Botan::Certificate_Store_In_Memory> dirs;
	identity local;
	std::list<identity> certs;
	policy opts;
	bool verify_server = true;
	bool verify_client = false;
	bool trust_client = false;
	Botan::Usage_Type purpose = Botan::Usage_Type::UNSPECIFIED;

	const identity *select(std::string_view sni) const;
};


int cert_fingerprint(const Certificate &cert, unsigned type,
		     uint8_t *md, size_t size);
