//
// Direct communication (PC5 unicast) KDF + MIC utilities.
// Research subset inspired by TS 33.503 6.2.
//

#pragma once

#include <cstdint>
#include <string>

#include <lib/pc5/direct_comm_pdu.hpp>
#include <utils/octet_string.hpp>

namespace crypto::pc5::direct
{

// Pre-integrity key used before nonces are both known.
// K_pre_int = HKDF(salt=K_NR_ProSe, ikm="PC5-DC-PRE" || knrpId, info="K_pre_int", len=32)
OctetString DeriveKPreInt(const OctetString &kNrProSe, const std::string &knrpId);

// Session base key derived after NonceI and NonceR exchange.
// K_sess = HKDF(salt=K_NR_ProSe, ikm="PC5-DC" || knrpId || nonceI || nonceR, info="K_sess", len=32)
OctetString DeriveKSess(const OctetString &kNrProSe, const std::string &knrpId,
                        const OctetString &nonceI, const OctetString &nonceR);

// K_int = HKDF(salt=K_sess, ikm="INT", info="K_int", len=32)
OctetString DeriveKInt(const OctetString &kSess);

// Compute MIC-32 (HMAC-SHA256 truncated to 4 bytes) over DirectCommPdu,
// excluding the MIC TLV itself.
uint32_t ComputeMic32(const OctetString &kInt, const ::pc5::DirectCommPdu &pdu);

bool VerifyMic32(const OctetString &kInt, const ::pc5::DirectCommPdu &pdu);

} // namespace crypto::pc5::direct
