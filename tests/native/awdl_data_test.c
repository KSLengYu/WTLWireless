// <wtl> project: wtlwireless | file: tests/native/awdl_data_test.c | author: KSLengYu </wtl>
// SPDX-License-Identifier: ISC
// Host unit tests for Stage 3 Apple AWDL 802.11 Data encapsulation and decapsulation.
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static const uint8_t kAwdlBssid[6] = {0x00, 0x25, 0x00, 0xff, 0x94, 0x73};
static const uint8_t kAwdlLlc[8] = {0xaa, 0xaa, 0x03, 0x00, 0x17, 0xf2, 0x08, 0x00};
static const uint8_t kSnap[6] = {0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00};

static uint32_t encap_data(const uint8_t *eth, uint32_t eth_len, const uint8_t self_mac[6],
                           uint16_t dot11_seq, uint16_t awdl_seq, int is_llw, uint8_t *out, uint32_t cap) {
    uint32_t hdr_len = is_llw ? 8u : 16u;
    if (!eth || eth_len < 14 || eth_len > 1514 || 24 + hdr_len + (eth_len - 14) > cap) return 0;
    uint32_t pay = eth_len - 14;
    out[0] = 0x08;
    out[1] = 0x00;
    out[2] = out[3] = 0;
    memcpy(out + 4, eth, 6);
    memcpy(out + 10, self_mac, 6);
    memcpy(out + 16, kAwdlBssid, 6);
    uint16_t sc = (uint16_t)((dot11_seq & 0x0fffu) << 4);
    out[22] = (uint8_t)sc;
    out[23] = (uint8_t)(sc >> 8);
    if (is_llw) {
        memcpy(out + 24, kSnap, 6);
    } else {
        memcpy(out + 24, kAwdlLlc, 8);
        out[32] = 0x03;
        out[33] = 0x04;
        out[34] = (uint8_t)awdl_seq;
        out[35] = (uint8_t)(awdl_seq >> 8);
        out[36] = 0x00;
        out[37] = 0x00;
    }
    uint8_t *et = out + 24 + hdr_len - 2;
    et[0] = eth[12];
    et[1] = eth[13];
    if (pay) memcpy(out + 24 + hdr_len, eth + 14, pay);
    return 24 + hdr_len + pay;
}

static uint32_t decap_msdu(const uint8_t da[6], const uint8_t sa[6], const uint8_t *msdu,
                           uint32_t mlen, uint8_t *eth_out, int *is_llw_out, uint32_t cap) {
    uint32_t hdr_len = 0;
    int is_llw = 0;
    if (mlen >= 16 && memcmp(msdu, kAwdlLlc, 8) == 0 && msdu[8] == 0x03 && msdu[9] == 0x04) {
        hdr_len = 16;
    } else if (mlen >= 8 && memcmp(msdu, kSnap, 6) == 0) {
        hdr_len = 8;
        is_llw = 1;
    } else {
        return 0;
    }
    uint32_t pay = mlen - hdr_len;
    if (pay > 1500 || 14 + pay > cap) return 0;
    memcpy(eth_out, da, 6);
    memcpy(eth_out + 6, sa, 6);
    eth_out[12] = msdu[hdr_len - 2];
    eth_out[13] = msdu[hdr_len - 1];
    if (pay) memcpy(eth_out + 14, msdu + hdr_len, pay);
    if (is_llw_out) *is_llw_out = is_llw;
    return 14 + pay;
}

static uint32_t decap_awdl_80211(const uint8_t *f, uint32_t flen, const uint8_t self_mac[6],
                                 uint8_t out_eth[][1514], int out_llw[], uint32_t max_out) {
    if (flen < 24) return 0;
    uint16_t fc = (uint16_t)(f[0] | ((uint16_t)f[1] << 8));
    uint8_t type = (fc >> 2) & 3, sub = (fc >> 4) & 0xf;
    if (type != 2 || (f[1] & 3) != 0 || (sub & 4) || (f[1] & 0x40)) return 0;
    if (memcmp(f + 16, kAwdlBssid, 6) != 0) return 0;
    if (!(f[4] & 1) && memcmp(f + 4, self_mac, 6) != 0) return 0;
    if (!memcmp(f + 10, self_mac, 6)) return 0;
    uint32_t h = 24, amsdu = 0;
    if (sub & 8) {
        if (flen < 26) return 0;
        amsdu = (f[24] & 0x80) != 0;
        h += 2;
        if (f[1] & 0x80) h += 4;
    }
    if (flen <= h) return 0;
    if (!amsdu) {
        uint32_t n = decap_msdu(f + 4, f + 10, f + h, flen - h, out_eth[0], out_llw ? &out_llw[0] : NULL, 1514);
        return n ? 1u : 0u;
    }
    uint32_t count = 0, o = h;
    while (o + 14 <= flen && count < max_out) {
        uint32_t slen = ((uint32_t)f[o + 12] << 8) | f[o + 13];
        if (slen < 8 || o + 14 + slen > flen) break;
        if (decap_msdu(f + o, f + o + 6, f + o + 14, slen, out_eth[count], out_llw ? &out_llw[count] : NULL, 1514)) count++;
        uint32_t step = (14 + slen + 3) & ~3u;
        if (step == 0 || o + step <= o) break;
        o += step;
    }
    return count;
}

int main(void) {
    const uint8_t peer_mac[6] = {0xc2, 0x6f, 0x8e, 0x72, 0xfa, 0x13};
    const uint8_t self_mac[6] = {0x62, 0xb4, 0xad, 0x2d, 0x43, 0x63};

    // 1. Roundtrip multicast IPv6 mDNS packet (Data 0x08)
    uint8_t eth_in[64];
    eth_in[0] = 0x33; eth_in[1] = 0x33; eth_in[2] = 0x00; eth_in[3] = 0x00; eth_in[4] = 0x00; eth_in[5] = 0xfb;
    memcpy(eth_in + 6, peer_mac, 6);
    eth_in[12] = 0x86; eth_in[13] = 0xdd;
    for (uint32_t i = 14; i < sizeof(eth_in); i++) eth_in[i] = (uint8_t)i;

    uint8_t air[1600];
    uint32_t air_len = encap_data(eth_in, sizeof(eth_in), peer_mac, 42, 0x1234, 0, air, sizeof(air));
    assert(air_len == sizeof(eth_in) + 26);
    assert(air[24] == 0xaa && air[27] == 0x00 && air[28] == 0x17 && air[29] == 0xf2 && air[30] == 0x08 && air[31] == 0x00);
    assert(air[32] == 0x03 && air[33] == 0x04 && air[34] == 0x34 && air[35] == 0x12);
    assert(air[38] == 0x86 && air[39] == 0xdd);

    uint8_t eth_out[4][1514];
    int llw_out[4] = {};
    assert(decap_awdl_80211(air, air_len, self_mac, eth_out, llw_out, 4) == 1);
    assert(llw_out[0] == 0);
    assert(memcmp(eth_out[0], eth_in, sizeof(eth_in)) == 0);
    // Own echoed frame must be ignored
    assert(decap_awdl_80211(air, air_len, peer_mac, eth_out, llw_out, 4) == 0);

    // 2. QoS Data (0x88) unicast with 2-byte QoS ctrl
    uint8_t qos_air[1600];
    memcpy(qos_air, air, 24);
    qos_air[0] = 0x88;
    memcpy(qos_air + 4, self_mac, 6);
    memcpy(eth_in, self_mac, 6);
    qos_air[24] = 0x00; qos_air[25] = 0x00;
    memcpy(qos_air + 26, air + 24, air_len - 24);
    assert(decap_awdl_80211(qos_air, air_len + 2, self_mac, eth_out, llw_out, 4) == 1);
    assert(llw_out[0] == 0);
    assert(memcmp(eth_out[0], eth_in, sizeof(eth_in)) == 0);

    // 3. QoS Data with A-MSDU containing 2 subframes (AWDL + small LLW RFC 1042)
    uint8_t amsdu[256] = {};
    amsdu[0] = 0x88; amsdu[1] = 0x00;
    memcpy(amsdu + 4, self_mac, 6);
    memcpy(amsdu + 10, peer_mac, 6);
    memcpy(amsdu + 16, kAwdlBssid, 6);
    amsdu[24] = 0x80; amsdu[25] = 0x00; // A-MSDU present
    uint32_t p = 26;
    memcpy(amsdu + p, self_mac, 6);
    memcpy(amsdu + p + 6, peer_mac, 6);
    amsdu[p + 12] = 0; amsdu[p + 13] = 20;
    memcpy(amsdu + p + 14, kAwdlLlc, 8);
    amsdu[p + 22] = 0x03; amsdu[p + 23] = 0x04;
    amsdu[p + 28] = 0x86; amsdu[p + 29] = 0xdd;
    amsdu[p + 30] = 0x60;
    p += ((14 + 20 + 3) & ~3u);
    memcpy(amsdu + p, self_mac, 6);
    memcpy(amsdu + p + 6, peer_mac, 6);
    amsdu[p + 12] = 0; amsdu[p + 13] = 12; // RFC 1042 (6) + EtherType (2) + 4B payload = 12 < 16
    memcpy(amsdu + p + 14, kSnap, 6);
    amsdu[p + 20] = 0x86; amsdu[p + 21] = 0xdd;
    amsdu[p + 22] = 0x61;
    p += 14 + 12;
    assert(decap_awdl_80211(amsdu, p, self_mac, eth_out, llw_out, 4) == 2);
    assert(llw_out[0] == 0 && llw_out[1] == 1);
    assert(eth_out[0][14] == 0x60 && eth_out[1][14] == 0x61);

    // 4. Unicast LLW RFC 1042 roundtrip
    uint8_t llw_eth[64];
    memcpy(llw_eth, self_mac, 6);
    memcpy(llw_eth + 6, peer_mac, 6);
    llw_eth[12] = 0x86; llw_eth[13] = 0xdd;
    for (uint32_t i = 14; i < sizeof(llw_eth); i++) llw_eth[i] = (uint8_t)(i ^ 0xa5);
    uint32_t llw_air_len = encap_data(llw_eth, sizeof(llw_eth), peer_mac, 99, 0, 1, air, sizeof(air));
    assert(llw_air_len == sizeof(llw_eth) + 18);
    assert(memcmp(air + 24, kSnap, 6) == 0 && air[30] == 0x86 && air[31] == 0xdd);
    assert(decap_awdl_80211(air, llw_air_len, self_mac, eth_out, llw_out, 4) == 1);
    assert(llw_out[0] == 1);
    assert(memcmp(eth_out[0], llw_eth, sizeof(llw_eth)) == 0);

    printf("ok   awdl_data_test (4 cases)\n");
    return 0;
}
