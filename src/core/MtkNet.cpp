// <wtl> project: wtlwireless | file: src/core/MtkNet.cpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// W6: data path over the BSS joined in W5 (the Ethernet front end itself is WTLWirelessEth.cpp from 0.8.0).
// TX: Ethernet -> 802.11 data (ToDS, non-QoS, LLC/SNAP) on TX ring 0 in CT mode; TXD per
//   mt7925_mac_write_txwi / _80211 and hw txp per mt76_connac_write_hw_txp. The token is the slot
//   index, released by the firmware's TXRX_NOTIFY (mt7925_mac_tx_free).
// RX: RXD groups and header pad per mt7925_mac_fill_rx, then 802.11 (FromDS) -> Ethernet. RX header
//   translation stays off (STA_REC_HDR_TRANS dis_rx_hdr_tran), but a translated frame is accepted too.
// All of the above from Linux mt76 v6.18 (Copyright (C) 2023 MediaTek Inc., ISC).
// A 1 ms work-loop timer polls both RX rings, runs the scan / join / security machines, sends a null-data
// keepalive when idle. Counters are published as MtkW6* properties once a second.
// 0.5.1: at most TX_INFLIGHT_MAX data frames wait in the firmware and the output queue holds 64, so
// a full upload no longer builds a second of queue (measured: 1215 ms loaded latency at 9.6 Mb/s).
// 0.6.0 (W8): QoS data and firmware rate control after an HT/VHT association; ADDBA requests are declined
// (status 37), so there is no aggregation yet and no RX reordering is needed.
// 0.6.1: every 64th unicast data frame asks for a TX status record (rate, power, tries, ACK errors);
// TX-free headers add attempt counts. Published as MtkW9* to find why upload stays near 9 Mb/s.
// 0.8.0 (W0): the IONetworkController half moved to WTLWirelessEth. This file keeps the 802.11 side and serves
// the ops table (MtkCoreApi.h): txEthernet is the old outputPacket body, received frames go to the
// front end's rx / rx_flush, link changes to its link callback, a cleared TX stall to tx_space. All of
// them run on the core work loop gate (tick, or the front end's gated output queue / command gate).
// 0.9.0 (W1/W2): the RX path only classifies, queues and delivers (a deauth sets deauthPending, EAPOL goes to
// the supplicant queue, block-ack actions to baQueue); it never issues a firmware command. Data is gated by the
// port: nothing but EAPOL passes before the keys are installed on a WPA2 network. Protected frames must have been
// decrypted by the hardware with the expected cipher (RXD2 SEC_MODE), plaintext data on a WPA2 association is
// dropped. TX sets FC Protected and TXD3 PROTECT_FRAME once the PTK is installed; the firmware adds the CCMP
// header and PN. The ops table v2 adds scan / results / join / disconnect / status for a native front end.

#include "WTLWireless.hpp"
#include "MtkCrypto.h"
#include <kern/clock.h>

namespace {
constexpr uint8_t UNI_DEV_INFO_UPDATE = 0x01, UNI_BSS_INFO_UPDATE = 0x02, UNI_BAND_CONFIG = 0x08, UNI_ROC = 0x27;
constexpr uint8_t AWDL_BSS_IDX = 1, AWDL_OM_IDX = 1;
constexpr uint16_t AP_WCID = 1, AWDL_BMC_WCID = 18, BMC_WCID = 19;   // same as MtkJoin.cpp
constexpr uint32_t WTBL_UPDATE = 0x820d4380;
constexpr uint8_t LMAC_AC_BE = 1, LMAC_AC_VO = 3;
constexpr uint8_t RATE_IDX_OFDM6 = 18, RATE_IDX_OFDM12 = 20, RATE_IDX_OFDM24 = 22, RATE_IDX_OFDM54 = 25,
                  RATE_IDX_HT_MCS7 = 26, RATE_IDX_HT_MCS15 = 27, RATE_IDX_VHT1_MCS8 = 28, RATE_IDX_VHT2_MCS8 = 29;
constexpr uint32_t DMA_CTL_LAST_SEC0 = 1u << 30;
constexpr uint32_t TICK_US = 1000;
constexpr uint32_t TX_LOST_TICKS = 500;
constexpr uint64_t LINK_SPEED = 54000000ULL;    // what en1 reports while associated (0.5.0 on)
constexpr uint32_t REJOIN_DELAY_TICKS = 500;

inline uint32_t le32(const uint8_t *p) { return (uint32_t)p[3] << 24 | (uint32_t)p[2] << 16 | (uint32_t)p[1] << 8 | p[0]; }
inline uint16_t le16(const uint8_t *p) { return (uint16_t)(p[1] << 8 | p[0]); }
inline void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
inline void put32(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i)); }

const uint8_t kSnap[6] = {0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00};
const uint8_t kBridgeTunnel[6] = {0xaa, 0xaa, 0x03, 0x00, 0x00, 0xf8};
const uint8_t kAwdlBssid[6] = {0x00, 0x25, 0x00, 0xff, 0x94, 0x73};
const uint8_t kAwdlLlc[8] = {0xaa, 0xaa, 0x03, 0x00, 0x17, 0xf2, 0x08, 0x00};
} // namespace

// ---------------------------------------------------------------- TX ring 0

// The head slot can be filled when the device has fetched every descriptor but one, fewer than
// TX_INFLIGHT_MAX frames wait for a TX-free, and the firmware has released the slot's token
// (or TX_LOST_TICKS passed without a release). force (management frames) skips the in-flight cap.
bool WTLWireless::txSlotReady(bool force, uint32_t maxInFlight) {
    uint16_t next = (uint16_t)((txData.head + 1) % txData.n);
    if (next == (rawRead(txData.regs + 12) & 0xffff)) { txRingFull++; return false; }
    uint32_t cap = maxInFlight ? (maxInFlight <= txCapBa ? maxInFlight : txCapBa) : txInflightMax;
    if (!force && txInFlight >= cap) { txCapped++; return false; }
    uint16_t s = txData.head;
    if (txBusy[s]) {
        if (!force && ticks - txBusyAt[s] < TX_LOST_TICKS) return false;
        if (txBusyAwdl[s]) {
            awdlTxTimeoutCount++;
            awdlLvlTxFail[txBusyLevel[s] < 7 ? txBusyLevel[s] : 0]++;
        }
        txRelease(s);
        txLostFree++;
    }
    return true;
}

void WTLWireless::txRelease(uint16_t slot) {
    if (!txBusy[slot]) return;
    if (txBusyAwdlAf[slot]) {
        if (feAwdlAfStatus && fe.ctx) feAwdlAfStatus(fe.ctx, txBusyAwdlAfPeer[slot], 0xdau);
        txBusyAwdlAf[slot] = false;
    }
    txBusy[slot] = false;
    txBusyAwdl[slot] = false;
    txBusyPeer149[slot] = false;
    txBusyEnqRoc[slot] = false;
    txBusyEnqCh[slot] = 0;
    txBusyPeerIdx[slot] = -1;
    txBusyPeerGen[slot] = 0;
    if (txInFlight) txInFlight--;
}

// Tokens the firmware never released (lost TX-free) stop counting as in flight
void WTLWireless::txSweep() {
    for (uint16_t i = 0; i < txData.n; i++)
        if (txBusy[i] && ticks - txBusyAt[i] >= TX_LOST_TICKS) {
            if (txBusyAwdl[i]) {
                awdlTxTimeoutCount++;
                awdlLvlTxFail[txBusyLevel[i] < 7 ? txBusyLevel[i] : 0]++;
            }
            txRelease(i);
            txLostFree++;
        }
}

// TXD + hw txp for the frame already at slot + 128, then kick ring 0
// rate 0 = no FIXED_RATE (firmware rate control from STA_REC_RA); protect = TXD3 PROTECT_FRAME (hardware CCMP
// with the installed key, the frame carries FC Protected)
void WTLWireless::txQueue(uint32_t flen, uint8_t qIdx, uint8_t ftype, uint8_t stype, uint8_t rate, bool mcast, bool status,
                      uint32_t hdrLen, uint8_t tid, bool protect, uint16_t wcid, uint8_t ownMac, uint8_t retries, uint8_t pid,
                      uint8_t bw) {
    uint16_t slot = txData.head;
    uint8_t *w = txData.bufs.va + slot * txData.bufSize;
    uint32_t pa = txData.bufs.iova + slot * txData.bufSize;
    bzero(w, 128);
    put32(w + 0, (flen + 32) | (0u << 23) | ((uint32_t)qIdx << 25));            // TX_BYTES, PKT_FMT CT, Q_IDX
    put32(w + 4, wcid | (2u << 14) | ((hdrLen / 2) << 16) | ((uint32_t)(tid & 0xf) << 21) |
                 ((uint32_t)(ownMac & 0x3f) << 25) | (rate ? 1u << 31 : 0));  // WLAN_IDX, HDR 802.11, HDR_INFO, TID, OWN_MAC, FIXED_RATE
    put32(w + 8, ((uint32_t)ftype << 4) | stype);                                 // FRAME_TYPE, SUB_TYPE
    // BA_DISABLE with TX status or a fixed rate, as at the end of mt7925_mac_write_txwi; PROTECT_FRAME with a key
    bool baDisable = status || (rate && !(awdlForceBaOnFixed && ownMac == AWDL_OM_IDX && !mcast));
    uint32_t mcastBits = mcast ? ((ownMac == AWDL_OM_IDX) ? ((1u << 4) | (1u << 0)) : (1u << 4)) : 0;
    put32(w + 12, ((uint32_t)(retries & 0x1f) << 11) | mcastBits | (baDisable ? 1u << 28 : 0) |
                  (protect ? 1u << 1 : 0));
    put32(w + 20, status ? ((uint32_t)pid | (1u << 10)) : 0);                     // PID, TX_STATUS_HOST
    uint32_t txd6 = (1u << 2) | (1u << 4) | (1u << 3) | ((uint32_t)rate << 16);  // DAS, MSDU_CNT 1, DIS_MAT, TX_RATE
    if (rate && bw) txd6 |= (1u << 25) | ((uint32_t)(bw & 7u) << 22);            // MT_TXD6_FIXED_BW | MT_TXD6_BW
    put32(w + 24, txd6);
    put16(w + 32, (uint16_t)(slot | 0x8000));                                     // txp.msdu_id[0] = token | VALID
    put32(w + 40, pa + 128);                                                      // txp.ptr[0].buf0
    put16(w + 44, (uint16_t)(flen | 0x8000));                                     // len0 | LAST
    txData.bufs.toDevice();
    volatile uint32_t *d = desc(txData, slot);
    d[0] = pa;
    d[2] = 0;
    d[3] = 0;
    d[1] = (64u << 16) | DMA_CTL_LAST_SEC0;                                       // SD_LEN0 = TXD + txp
    txBusy[slot] = true;
    txBusyAwdl[slot] = (ownMac == AWDL_OM_IDX);
    txBusyLevel[slot] = awdlLevel < 7 ? awdlLevel : 0;
    txBusyAt[slot] = ticks;
    txInFlight++;
    if (wcid == AP_WCID) txQueued++;
    if (txInFlight > txInFlightPeak) txInFlightPeak = txInFlight;
    txData.head = (uint16_t)((slot + 1) % txData.n);
    rawWrite(txData.regs + 8, txData.head);
    lastTxTick = ticks;
}

// Management frame (auth / assoc / deauth / block ack) at 6 Mb/s with TX status, waits until the device fetched it
bool WTLWireless::txMgmt(const uint8_t *frame, uint32_t len, uint8_t subtype, uint8_t qIdx, uint8_t tid) {
    if (len > 1900 || len < 24) return false;
    if (!txSlotReady(true)) return false;                              // ring full: do not overwrite the head slot
    memcpy(txData.bufs.va + txData.head * txData.bufSize + 128, frame, len);
    txQueue(len, qIdx, 0, subtype, RATE_IDX_OFDM6, false, true, 24, tid);
    for (int t = 0; t < 2000; t++) {
        if ((rawRead(txData.regs + 12) & 0xffff) == txData.head) return true;
        IODelay(100);
    }
    return false;
}

// mt7925_mac_tx_free: release the tokens (slot indexes) listed in a TXRX_NOTIFY packet
void WTLWireless::txFree(const uint8_t *p, uint32_t len) {
    txFreeEvents++;
    if (len < 8 || ((le32(p + 4) >> 16) & 0xf) < 4) { txFreeBadVer++; return; }
    uint32_t total = (le32(p) >> 16) & 0x3ff, count = 0, curPair = 0, curSt = 0;
    for (uint32_t o = 8; o + 4 <= len && count < total; o += 4) {
        uint32_t info = le32(p + o);
        if (info & (1u << 31)) { curPair = info; continue; }      // new WLAN_ID pair
        if (info & (1u << 30)) {                                  // header: tx count / status
            curSt = (info >> 28) & 3;
            if (curSt) {
                txFailed++;
                tfStatErr++;
                tfStatByCode[curSt]++;
                if (curPair) tfStatLastPair = curPair;
                if (awdlRocActive) {
                    if (awdlRocCh <= 14) tfStatOnCh6++;
                    else tfStatOnAwdl++;
                } else {
                    tfStatOnInfra++;
                }
            }
            tfHeaders++;
            tfAttempts += (info >> 24) & 0xf;
            continue;
        }
        for (int i = 0; i < 2; i++) {
            uint32_t id = (info >> (15 * i)) & 0x7fff;
            if (id == 0x7fff) continue;
            count++;
            if (id < txData.n && txBusy[id]) {
                if (txBusyAwdlAf[id]) {
                    if (feAwdlAfStatus && fe.ctx)
                        feAwdlAfStatus(fe.ctx, txBusyAwdlAfPeer[id], curSt == 0 ? 0x00u : 0xdau);
                    txBusyAwdlAf[id] = false;
                }
                if (txBusyAwdl[id]) {
                    uint8_t lvl = txBusyLevel[id] < 7 ? txBusyLevel[id] : 0;
                    if (curSt == 0) {
                        awdlLvlTxOk[lvl]++;
                    } else {
                        awdlLvlTxFail[lvl]++;
                        awdlTxFailTotal++;
                        (txBusyPeer149[id] ? awdlErrOn149 : awdlErrOff149)++;
                        int8_t pIdx = txBusyPeerIdx[id];
                        bool peerMatch = pIdx >= 0 && pIdx < kAwdlMaxPeers &&
                                         awdlPeers[pIdx].used && awdlPeers[pIdx].gen == txBusyPeerGen[id];
                        uint8_t curSl = 0; uint32_t curInto = 0, curRem = 0;
                        bool hasSlot = peerMatch && awdlPeerSlotAt(pIdx, awdlG2NowUs(), curSl, curInto, curRem);
                        uint8_t enqCh = txBusyEnqCh[id];
                        bool homeTx = !txBusyEnqRoc[id] && linkUp && tgtCh > 14u && enqCh == tgtCh;
                        uint8_t expectCh = homeTx ? tgtCh : (enqCh ? enqCh : 149u);
                        bool onExpectedCh = homeTx
                            ? (!awdlRocActive && !awdlScanRunning && !awdlPmState)
                            : (awdlRocActive && awdlRocCh == expectCh && !awdlRocAborting &&
                               txBusyEnqRocId[id] == awdlRocCount);
                        if (!onExpectedCh) awdlErrRocOff++;
                        else if (hasSlot && awdlPeers[pIdx].schedCh[curSl] != expectCh) awdlErrPeerOff++;
                        else if (!txBusyEnqNext149[id] && txBusyEnqRemMs[id] < 15u) awdlErrLateEnq++;
                        else if (hasSlot) {
                            if (homeTx && tgtCh != 149u) awdlErrHome++;
                            else awdlErrMid149++;
                        } else awdlErrOther++;
                        uint32_t ageMs = (uint32_t)(ticks - txBusyAt[id]);
                        uint32_t rocNowAge = awdlRocGrantSeen ? (uint32_t)(ticks - awdlRocStartAt) : 0u;
                        snprintf(awdlLastErrAttr, sizeof(awdlLastErrAttr),
                                 "st%u roc%u/%u rMs%u>%u qIf%u er%u:%u fr%u:%u sl%u",
                                 curSt, onExpectedCh ? 1u : 0u, awdlRocAborting ? 1u : 0u,
                                 txBusyEnqRocAge[id], rocNowAge, txBusyEnqInF[id],
                                 txBusyEnqRemMs[id], txBusyEnqNext149[id] ? 1u : 0u,
                                 hasSlot ? (curRem / 1000u) : 999u,
                                 (hasSlot && awdlPeers[pIdx].schedCh[curSl] == expectCh) ? 1u : 0u,
                                 (unsigned)ageMs);
                    }
                }
                txRelease((uint16_t)id);
                txFreed++;
            }
        }
    }
}

// ---------------------------------------------------------------- RX

// A received frame from the association on: data to the stack once the port is open, EAPOL to the supplicant
// queue, beacons to the BSS cache, block-ack actions to baQueue, a deauth / disassoc from the AP flags the link
// lost. Nothing in here issues a firmware command or changes join / security state.
void WTLWireless::rxFrame(const uint8_t *p, uint32_t len) {
    if (!(rxCtrl & DMA_CTL_LAST_SEC0)) { rxPartial++; return; }
    if (len < 32) {
        if (awdlRocActive && !awdlRocBadHex[0])
            snprintf(awdlRocBadHex, sizeof(awdlRocBadHex), "short ch %u len %u ctrl %08x", awdlRocCh, len, rxCtrl);
        rxBad++;
        return;
    }
    if (awdlRocActive || awdlScanRunning) awdlRocRxFrames++;
    uint32_t rxd0 = le32(p), rxd1 = le32(p + 4), rxd2 = le32(p + 8), rxd3 = le32(p + 12);
    uint32_t total = rxd0 & 0xffff;
    if (total && total < len) len = total;
    if (rxd2 & ((1u << 23) | (1u << 24))) {
        if (awdlRocActive && !awdlRocBadHex[0])
            snprintf(awdlRocBadHex, sizeof(awdlRocBadHex), "rxd2 ch %u %08x %08x %08x %08x len %u", awdlRocCh, rxd0, rxd1, rxd2, rxd3, len);
        rxBad++;
        return;
    }
    if (rxd3 & (1u << 24)) {
        if (awdlRocActive && !awdlRocBadHex[0])
            snprintf(awdlRocBadHex, sizeof(awdlRocBadHex), "fcs ch %u %08x %08x %08x %08x len %u", awdlRocCh, rxd0, rxd1, rxd2, rxd3, len);
        rxBad++;
        return;
    }
    if (rxd1 & ((1u << 25) | (1u << 26))) { rxIcvErr++; return; }     // ICV / CCMP MIC / TKIP MIC error
    uint32_t secMode = (rxd2 >> 16) & 0x1f;                           // RXD2 SEC_MODE: 0 none, 2 TKIP, 4 CCMP
    bool decrypted = secMode != 0 && !(rxd1 & ((1u << 23) | (1u << 24)));   // and no CM / CLM error
    bool hasPn = false;
    uint64_t pn = 0;
    if (rxd1 & (1u << 16)) {                                          // group 1: the PN, little-endian in bytes 0..5
        uint32_t g1 = 32 + ((rxd1 & (1u << 19)) ? 16 : 0);            // after group 4 when present
        if (g1 + 16 <= len) {
            for (int i = 5; i >= 0; i--) pn = pn << 8 | p[g1 + i];
            hasPn = true;
        }
    }
    uint32_t off = rxFrameOffset(rxd1, rxd2);
    if (off + (awdlOn ? 10u : 14u) > len) {
        if (awdlRocActive && !awdlRocBadHex[0])
            snprintf(awdlRocBadHex, sizeof(awdlRocBadHex), "off ch %u off %u len %u %08x %08x", awdlRocCh, off, len, rxd1, rxd2);
        rxBad++;
        return;
    }
    const uint8_t *f = p + off;
    uint32_t flen = len - off;

    if (rxd2 & (1u << 7)) {                                           // HDR_TRANS: the firmware made it 802.3
        if (rxd2 & (1u << 25)) {
            if (awdlRocActive && !awdlRocBadHex[0])
                snprintf(awdlRocBadHex, sizeof(awdlRocBadHex), "tr25 ch %u fl %u %08x", awdlRocCh, flen, rxd2);
            rxBad++;
            return;
        }
        if (flen < 14) {
            if (awdlRocActive && !awdlRocBadHex[0])
                snprintf(awdlRocBadHex, sizeof(awdlRocBadHex), "trlen ch %u fl %u %08x", awdlRocCh, flen, rxd2);
            rxBad++;
            return;
        }
        rxTrans++;
        if (awdlRocActive) awdlRocTrans++;
        if (awdlOn && !awdlLastTransHex[0] && flen >= 16)
            snprintf(awdlLastTransHex, sizeof(awdlLastTransHex),
                     "ch %u fl %u da %02x:%02x:%02x sa %02x:%02x:%02x %02x%02x %02x%02x",
                     (awdlRocActive || awdlScanRunning) ? awdlRocCh : tgtCh, flen,
                     f[0], f[1], f[2], f[6], f[7], f[8], f[12], f[13], f[14], f[15]);
        if (awdlOn && flen >= 22 && ((f[0] & 1) || !memcmp(f, awdlMac, 6)) && memcmp(f + 6, awdlMac, 6)) {
            if (f[12] == 0x08 && f[13] == 0x00 && f[14] == 0x03 && f[15] == 0x04) {
                uint8_t eth[1514];
                uint32_t payLen = flen - 22;
                if (payLen <= 1500) {
                    memcpy(eth, f, 12);
                    eth[12] = f[20];
                    eth[13] = f[21];
                    if (payLen) memcpy(eth + 14, f + 22, payLen);
                    awdlDataRxCount++;
                    awdlLastDataRxTick = ticks;
                    if (feRxAwdlData) feRxAwdlData(fe.ctx, eth, 14 + payLen);
                } else {
                    awdlRxLongPay++;
                }
                return;
            }
            if (!memcmp(f, awdlMac, 6)) awdlRxHtNon++;
        }
        if (linkUp || joinState >= 3) rxTranslated(p, len, f, flen, rxd1, secMode, decrypted, hasPn, pn);
        return;
    }

    uint16_t fc = le16(f);
    uint8_t type = (fc >> 2) & 3, sub = (fc >> 4) & 0xf;
    if (type == 1) {                                                  // control: BlockAckReq from AP or AWDL peer
        if (sub == 8 && flen >= 20) {
            if ((linkUp || joinState >= 3) && !memcmp(f + 4, mac, 6) && !memcmp(f + 10, tgtBssid, 6)) rxBar(f, flen);
            else if (awdlOn && !memcmp(f + 4, awdlMac, 6) && awdlRxBaIndex(f + 10, (uint8_t)(le16(f + 16) >> 12)) >= 0) awdlRxBar(f, flen);
            else if (rxDropOn) mtk_rxdrop_note(&rxDrop, MTK_RXDROP_CTRL_OTHER, f, flen);
        } else {
            if (flen < 24 && !awdlOn) rxBad++;
            else if (rxDropOn) mtk_rxdrop_note(&rxDrop, MTK_RXDROP_CTRL_OTHER, f, flen);
        }
        return;
    }
    if (flen < 24) {
        if (awdlRocActive && !awdlRocBadHex[0])
            snprintf(awdlRocBadHex, sizeof(awdlRocBadHex), "flen ch %u fl %u %08x %08x", awdlRocCh, flen, rxd1, rxd2);
        rxBad++;
        return;
    }
    if (type == 0) {
        mgmtSub[sub]++;
        if ((sub == 8 || sub == 5) && flen >= 36 && !(f[10] & 1) && !memcmp(f + 10, f + 16, 6)) {
            bssNoteFrame(f, flen, rxRssi(p, len, rxd1));              // beacons keep the cache fresh while associated
            return;
        }
        bool mgmtUsed = false;                                        // for the phase 0 drop counter only
        if (sub == 13 && flen >= 28 && f[24] == 3 &&
            (((linkUp || joinState >= 3) && !memcmp(f + 4, mac, 6) && !memcmp(f + 16, tgtBssid, 6)) ||
             (awdlOn && !memcmp(f + 4, awdlMac, 6) && !memcmp(f + 16, kAwdlBssid, 6)))) {
            baQueue(f, flen);                                         // action: block ack (ADDBA / DELBA), handled in tick
            mgmtUsed = true;
        } else if (awdlOn && (sub == 13 || sub == 14) && flen >= 30) {
            rxAwdlCheck(p, len, rxd1, f, flen);                       // Apple AWDL Vendor-Specific Action frame
            mgmtUsed = true;
        }
        if ((linkUp || joinState >= 3) && (sub == 12 || sub == 10) && !memcmp(f + 4, mac, 6) && !memcmp(f + 16, tgtBssid, 6) && flen >= 26) {
            mgmtUsed = true;
            lastDeauth = (uint32_t)sub << 16 | le16(f + 24);         // subtype << 16 | reason
            deauths++;
            deauthPendingReason = le16(f + 24);
            linkLost();                                               // flags it; the tick tears the link down
        }
        if (!mgmtUsed && rxDropOn) mtk_rxdrop_note(&rxDrop, MTK_RXDROP_MGMT_UNUSED, f, flen);
        return;
    }
    if (awdlOn && type == 2 && (f[1] & 3) == 0 && !(sub & 4)) {
        if (f[1] & 0x40) {
            if (!memcmp(f + 16, kAwdlBssid, 6)) awdlRxProtDrop++;
            return;
        }
        rxAwdlDataFrame(f, flen, sub);
        return;
    }
    if (!linkUp && joinState < 3) return;
    if (type != 2 || (f[1] & 3) != 2 || memcmp(f + 10, tgtBssid, 6) != 0) {   // data, FromDS, from our AP
        if (rxDropOn) mtk_rxdrop_note(&rxDrop, MTK_RXDROP_DATA_OTHER_BSS, f, flen);
        return;
    }
    if (sub & 4) {                                                    // null / no payload
        if (rxDropOn) mtk_rxdrop_note(&rxDrop, MTK_RXDROP_DATA_NOPAYLOAD, f, flen);
        return;
    }
    if (!(f[4] & 1) && memcmp(f + 4, mac, 6)) {                       // unicast to another station
        if (rxDropOn) mtk_rxdrop_note(&rxDrop, MTK_RXDROP_DATA_UNICAST_OTHER, f, flen);
        return;
    }
    bool protFrame = (f[1] & 0x40) != 0;
    uint32_t h = 24;
    if (sub & 8) {
        h += 2;                                                       // QoS control
        if (f[24] & 0x80) { rxAmsdu++; return; }                      // A-MSDU (not advertised beyond 3839, dropped)
        if (f[1] & 0x80) h += 4;                                      // HT control (Order)
    }
    if (flen < h + 8) { rxBad++; return; }
    const uint8_t *l = f + h;
    if (memcmp(l, kSnap, 6) && memcmp(l, kBridgeTunnel, 6)) { rxNonSnap++; return; }
    bool eapol = l[6] == 0x88 && l[7] == 0x8e;
    bool group = (f[4] & 1) != 0;
    int pnSlot = -1;
    if (protFrame) {
        // decrypted by the hardware (CCMP header and MIC already stripped); the cipher must be the expected one
        uint32_t want = (group && tgtGroup == 2) ? 2u : 4u;
        if (!decrypted || secMode != want) { rxCipherMismatch++; return; }
        if (secMode == 4) {
            if (hasPn) pnSlot = (group ? 8 : 0) + ((sub & 8) ? (f[24] & 0x7) : 0);   // replay counter: key, TID
            else rxNoPn++;                                            // no group 1: the PN is not reported
        }
    } else if (tgtRsn && !eapol) {
        rxUnprotDrop++;                                               // plaintext data on a protected association
        return;
    }
    if (eapol) {
        if (!group && !memcmp(f + 10, tgtBssid, 6)) {
            rxEapol++;
            secQueueEapol(l + 8, flen - h - 8);
        }
        return;                                                       // never to the front end
    }
    if (!portOpen) { rxPortDrop++; return; }
    if (!memcmp(f + 16, mac, 6)) { rxOwn++; return; }                 // our broadcast, relayed back by the AP
    int tid = -1;
    uint16_t seq = 0;
    if ((sub & 8) && !group && ((f[24] >> 5) & 3) != 1) {             // unicast QoS data, not no-ack
        tid = f[24] & 0xf;
        seq = le16(f + 22) >> 4;
        if (tid >= 8 || !rxTid[tid].active) tid = -1;
    }
    if (!group) lastInfraTrafficAt = ticks;
    deliver(f + 4, f + 16, l + 6, flen - h - 6, tid, seq, pnSlot, pn);
}

// Refuse a block-ack agreement (ADDBA response, status 37 = request declined): no A-MPDU until the
// driver does RX reordering
void WTLWireless::addbaDecline(const uint8_t *f, uint32_t flen) {
    uint8_t r[24 + 9] = {};
    r[0] = 0xd0;                                // action
    memcpy(r + 4, tgtBssid, 6);
    memcpy(r + 10, mac, 6);
    memcpy(r + 16, tgtBssid, 6);
    r[24] = 3;                                  // category block ack
    r[25] = 1;                                  // ADDBA response
    r[26] = f[26];                              // dialog token
    put16(r + 27, 37);                          // status: request declined
    r[29] = f[27];                              // BA parameter set as requested
    r[30] = f[28];
    put16(r + 31, 0);                           // timeout
    txMgmt(r, sizeof(r), 13);
    addbaDeclined++;
}

// PKT_TYPE_TXS (mt7925_rx_check): 16-byte RXD/TXS header (MT_TXS_HDR_SIZE = 4 DW), followed by records of
// 12 dwords (48B, MT_TXS_SIZE = 12) on Connac3 (or 8 dwords = 32B on older paths).
// TXS0: rate 13:0, tx_status_host 15, ack_err 18:16, fmt 24:23, bw 31:29; TXS1: power 7:0, seqno 31:20;
// TXS2: delay 15:0, wcid 27:16, band 29:28; TXS3: pid 31:24; TXS5(f0): tx_count 29:25.
void WTLWireless::txStatus(const uint8_t *p, uint32_t len) {
    if (!awdlTxsRawHex[0] && len >= 20) {
        uint32_t n = len < 48 ? len : 48;
        int k = snprintf(awdlTxsRawHex, sizeof(awdlTxsRawHex), "l%u:", len);
        for (uint32_t i = 0; i < n && k > 0 && (size_t)k + 4 < sizeof(awdlTxsRawHex); i += 4)
            k += snprintf(awdlTxsRawHex + k, sizeof(awdlTxsRawHex) - (size_t)k, "%s%08x", i ? " " : "", le32(p + i));
    }
    uint32_t stride = (len >= 64 && ((len - 16) % 48) == 0) ? 48 : 32;
    for (uint32_t o = 16; o + 32 <= len; o += stride) {
        uint32_t w[8];
        for (int i = 0; i < 8; i++) w[i] = le32(p + o + 4 * i);
        if (((w[0] >> 23) & 3) > 1) continue;                     // TXS_FORMAT
        uint16_t wcid = (uint16_t)((w[2] >> 16) & 0xfff);
        bool isPeerWcid = wcid >= kAwdlPeerBaseWcid && wcid < kAwdlPeerBaseWcid + kAwdlMaxPeers;
        if (wcid == BMC_WCID || wcid == AWDL_BMC_WCID || isPeerWcid || (awdlOn && wcid == 0)) {
            uint32_t tpid = (w[3] >> 24) & 0xffu;
            if (tpid == 5) {
                awdlLlwTxsCount++;
                if (w[0] & (7u << 16)) awdlLlwTxsErr++;
                memcpy(awdlLlwTxsLast, w, sizeof(awdlLlwTxsLast));
                if (isPeerWcid) {
                    AwdlPeer &ap = awdlPeers[wcid - kAwdlPeerBaseWcid];
                    ap.lastLlwTxsSeq = (uint16_t)((w[1] >> 20) & 0xfffu);
                    ap.hasLlwTxsSeq = true;
                }
            } else if (tpid == 4) {
                awdlDataTxsCount++;
                memcpy(awdlDataTxsLast, w, sizeof(awdlDataTxsLast));
                awdlDataTxsCountSum += (w[5] >> 25) & 0x1f;
                if (w[0] & (7u << 16)) awdlDataTxsAckErr++;
                if (isPeerWcid) {
                    AwdlPeer &ap = awdlPeers[wcid - kAwdlPeerBaseWcid];
                    ap.lastTxsSeq = (uint16_t)((w[1] >> 20) & 0xfffu);
                    ap.hasTxsSeq = true;
                    awdlUcTxsCount++;
                    memcpy(awdlUcTxsLast, w, sizeof(awdlUcTxsLast));
                    awdlUcTxsCountSum += (w[5] >> 25) & 0x1f;
                    uint32_t ur = w[0] & 0x3fffu;
                    awdlUcTxsMode[(ur >> 6) & 0xf]++;
                    awdlUcTxsMcs[ur & 0xf]++;
                    awdlUcTxsNss[((ur >> 10) & 0xf) & 3]++;
                    awdlUcTxsBw[((w[0] >> 29) & 7) & 3]++;
                    bool ucErr = (w[0] & (7u << 16)) != 0;
                    if (ucErr) awdlUcTxsAckErr++;
                    uint16_t bit = (uint16_t)(1u << (awdlTxsHistIdx & 15u));
                    if (ucErr) awdlTxsHistMask |= bit;
                    else awdlTxsHistMask &= (uint16_t)~bit;
                    awdlTxsHistIdx = (uint8_t)((awdlTxsHistIdx + 1u) & 15u);
                    if (awdlTxsHistCount < 16u) awdlTxsHistCount++;
                }
            } else {
                awdlTxsCount++;
                memcpy(awdlTxsLast, w, sizeof(awdlTxsLast));
                if (w[0] & (7u << 16)) awdlTxsAckErr++;
            }
            continue;
        }
        if (wcid != AP_WCID) continue;
        txsRecords++;
        memcpy(txsLast, w, sizeof(txsLast));
        uint32_t rate = w[0] & 0x3fff;
        txsMode[(rate >> 6) & 0xf]++;
        txsMcs[rate & 0xf]++;
        txsNss[((rate >> 10) & 0xf) & 3]++;
        txsBw[((w[0] >> 29) & 7) & 3]++;
        if (w[0] & (7u << 16)) txsAckErr++;
        txsPwrSum += (int8_t)(w[1] & 0xff);
        txsCountSum += (w[5] >> 25) & 0x1f;
        txsDelaySum += w[2] & 0xffff;                              // TXS2 TX_DELAY
        uint32_t seq = w[1] >> 20;                                 // TXS1 SEQNO: does the hardware number frames?
        if (txsRecords > 1) txsSeqSpan = (seq - txsLastSeq) & 0xfff;
        txsLastSeq = seq;
    }
}

// A frame the firmware translated to 802.3. Some APs get this whatever STA_REC_HDR_TRANS says (I-142: every data
// frame of one range extender). On a WPA2 link only what the hardware decrypted with the expected cipher is taken,
// as mt7925_mac_fill_rx does. TID and sequence number come from RXD group 4. The subframes of one A-MSDU share a
// sequence number and a PN, so they pass reorder and the replay check as one unit (mt76_rx_release_burst).
void WTLWireless::rxTranslated(const uint8_t *p, uint32_t len, const uint8_t *f, uint32_t flen, uint32_t rxd1,
                               uint32_t secMode, bool decrypted, bool hasPn, uint64_t pn) {
    bool group = (f[0] & 1) != 0, g4 = (rxd1 & (1u << 19)) && len >= 48;
    uint32_t fmt = le32(p + 16) & 3;                                  // RXD4 payload format: 0 MSDU, 3 first, 2 middle, 1 last
    rxTransLast = secMode | (decrypted ? 0x100u : 0) | (fmt << 12) | (g4 ? 0x10000u : 0) | ((rxd1 & 0xfff) << 20);
    if (!portOpen) { rxTransDrop++; return; }
    if (tgtRsn) {
        uint32_t want = (group && tgtGroup == 2) ? 2u : 4u;
        if (!decrypted || secMode != want) { rxTransUndec++; rxTransDrop++; return; }
    }
    if (f[12] == 0x88 && f[13] == 0x8e) {                             // EAPOL: a rekey, encrypted; never to the front end
        if (tgtRsn && !group && !memcmp(f + 6, tgtBssid, 6)) { rxEapol++; secQueueEapol(f + 14, flen - 14); }
        else rxTransDrop++;
        return;
    }
    if (fmt == 3 && !memcmp(f, kSnap, 6)) { rxTransDrop++; return; }  // forged A-MSDU: an LLC header as destination
    if (!memcmp(f + 6, mac, 6)) { rxOwn++; return; }                  // our broadcast, relayed back by the AP
    int tid = -1, pnSlot = -1;
    uint32_t pnTid = 0;
    uint16_t seq = 0;
    if (g4) {                                                         // frame control, sequence control, QoS control
        uint32_t v0 = le32(p + 32), v2 = le32(p + 40);
        seq = (uint16_t)((v2 & 0xffff) >> 4);
        if ((v0 & 0x8c) == 0x88) {                                    // QoS data
            uint32_t qos = v2 >> 16;
            pnTid = qos & 0x7;
            if (!group && ((qos >> 5) & 3) != 1) {                    // unicast, not no-ack
                tid = qos & 0xf;
                if (tid >= 8 || !rxTid[tid].active) tid = -1;
            }
        }
    } else {
        rxTransNoG4++;
    }
    if (tgtRsn && secMode == 4) {
        if (hasPn && (group || g4)) pnSlot = (group ? 8 : 0) + (int)pnTid;
        else rxNoPn++;                                                // no PN, or a unicast frame with no TID to file it under
    }
    mbuf_t m = rxMbuf(f, f + 6, f + 12, flen - 12);
    if (!m) return;
    rxTransOk++;
    if (fmt) rxTransAmsdu++;
    bool cont = g4 && fmt && fmt != 3 && amsduHead && amsduSeq == seq && amsduTid == tid;
    if (!cont) amsduRelease();                                        // an open burst ends where another frame begins
    if (!fmt || !g4) {
        if (fmt && fmt != 3) pnSlot = -1;                             // the first subframe's PN, and no sequence number to group by
        if (tid >= 0) rxBaReorder((uint8_t)tid, seq, m, pnSlot, pn);
        else inputChecked(m, pnSlot, pn);
        return;
    }
    if (cont) {
        mbuf_setnextpkt(amsduTail, m);
        amsduTail = m;
        if (++amsduCount >= 64) fmt = 1;                              // no A-MSDU is longer; do not let a chain grow
    } else {
        amsduCount = 1;
        amsduHead = amsduTail = m;
        amsduTid = tid;
        amsduSeq = seq;
        amsduPnSlot = pnSlot;
        amsduPn = pn;
        amsduAt = ticks;
    }
    if (fmt == 1) amsduRelease();
}

void WTLWireless::amsduRelease() {
    mbuf_t m = amsduHead;
    if (!m) return;
    amsduHead = amsduTail = nullptr;
    if (amsduTid >= 0 && rxTid[amsduTid].active) rxBaReorder((uint8_t)amsduTid, amsduSeq, m, amsduPnSlot, amsduPn);
    else inputChecked(m, amsduPnSlot, amsduPn);
}

// m may be several packets linked by nextpkt (an A-MSDU burst)
void WTLWireless::freePkts(mbuf_t m) {
    while (m) {
        mbuf_t next = mbuf_nextpkt(m);
        mbuf_setnextpkt(m, nullptr);
        mbuf_freem(m);
        m = next;
    }
}

mbuf_t WTLWireless::rxMbuf(const uint8_t *da, const uint8_t *sa, const uint8_t *typeAndPayload, uint32_t n) {
    if (!fe.rx || !ifEnabled || n < 2 || n > 1502) { rxDropped++; return nullptr; }
    mbuf_t m = fe.rx_alloc(fe.ctx, 12 + n);
    if (!m) { rxDropped++; return nullptr; }
    uint8_t eh[12];
    memcpy(eh, da, 6);
    memcpy(eh + 6, sa, 6);
    if (mbuf_copyback(m, 0, 12, eh, MBUF_DONTWAIT) || mbuf_copyback(m, 12, n, typeAndPayload, MBUF_DONTWAIT)) {
        mbuf_freem(m);
        rxDropped++;
        return nullptr;
    }
    return m;
}

// Hand one Ethernet frame (DA, SA, ethertype + payload) to the network stack; the PN and its replay-counter
// slot travel with the frame through the block-ack reorder buffer and are checked when it is delivered in order
void WTLWireless::deliver(const uint8_t *da, const uint8_t *sa, const uint8_t *typeAndPayload, uint32_t n, int tid,
                      uint16_t seq, int pnSlot, uint64_t pn) {
    mbuf_t m = rxMbuf(da, sa, typeAndPayload, n);
    if (!m) return;
    if (tid >= 0) rxBaReorder((uint8_t)tid, seq, m, pnSlot, pn);
    else inputChecked(m, pnSlot, pn);
}

void WTLWireless::inputChecked(mbuf_t m, int pnSlot, uint64_t pn) {
    if (!pnAccept(pnSlot, pn)) { freePkts(m); return; }
    inputQueue(m);
}

void WTLWireless::inputQueue(mbuf_t m) {
    while (m) {
        mbuf_t next = mbuf_nextpkt(m);
        mbuf_setnextpkt(m, nullptr);
        if (fe.rx) {
            fe.rx(fe.ctx, m);
            rxQueued = true;
            rxPackets++;
        } else {
            mbuf_freem(m);
        }
        m = next;
    }
}

// ---------------------------------------------------------------- link

// From the RX path: the AP deauthenticated or disassociated us. Only a flag; the tick does the teardown and the
// manager rejoins (a firmware command from here would re-dispatch the ring slot being read).
void WTLWireless::linkLost() {
    if (!linkUp && joinState < 3) return;
    deauthPending = true;
}

void WTLWireless::reportLink() {
    if (!fe.link) return;
    bool up = linkUp && portOpen && ifEnabled;
    if (up == linkReported) return;
    linkReported = up;
    fe.link(fe.ctx, up, up ? LINK_SPEED : 0);
}

void WTLWireless::keepalive(bool status) {
    if (awdlRocActive) return;
    if (!txSlotReady(false)) return;
    uint8_t *f = txData.bufs.va + txData.head * txData.bufSize + 128;
    bzero(f, 24);
    f[0] = 0x48;                                // null data
    f[1] = 0x01;                                // ToDS
    memcpy(f + 4, tgtBssid, 6);
    memcpy(f + 10, mac, 6);
    memcpy(f + 16, tgtBssid, 6);
    txQueue(24, LMAC_AC_BE, 2, 4, RATE_IDX_OFDM12, false, status);
    keepalives++;
}

void WTLWireless::sendNullPm(bool pm) {
    if (!linkUp || !portOpen || awdlRocActive || !txSlotReady(false)) return;
    uint8_t *f = txData.bufs.va + txData.head * txData.bufSize + 128;
    bzero(f, 24);
    f[0] = 0x48;                                // null data
    f[1] = pm ? 0x11 : 0x01;                    // ToDS | (PM ? 0x10 : 0)
    memcpy(f + 4, tgtBssid, 6);
    memcpy(f + 10, mac, 6);
    memcpy(f + 16, tgtBssid, 6);
    txQueue(24, LMAC_AC_BE, 2, 4, RATE_IDX_OFDM12, false, false);
}

// Link supervisor (I-096), once a second: MtkSuper.c decides from the counters, this does what it says
void WTLWireless::stallService() {
    if (!super.stall_ms) return;
    if (!fwDead && (awdlRocActive || ticks % 1000)) return;
    mtk_super_in in = {};
    in.now_ms = ticks;
    in.link = linkUp && portOpen;
    in.fw_dead = fwDead;
    in.rx_frames = rxFrames;
    in.tx_queued = txQueued;
    in.tx_freed = txFreed;
    in.txs_records = txsRecords;
    in.txs_ack_err = txsAckErr;
    switch (mtk_super_step(&super, &in)) {
    case MTK_SUPER_PROBE:
        keepalive(true);
        break;
    case MTK_SUPER_REJOIN:
        // the AP stopped acknowledging us without a deauth: the same path as a deauth, the manager rejoins
        step("stall: the AP no longer acknowledges frames, rejoining");
        deauthPendingReason = 0;
        deauthPending = true;
        break;
    case MTK_SUPER_RELOAD:
        reload(fwDead ? "firmware unresponsive" : stallFreezeRx ? "test (frozen rx)" : "tx tokens or tx status stopped");
        break;
    default:
        break;
    }
    if (super.probes || super.reloads || super.capped) {
        char s[160];
        snprintf(s, sizeof(s), "probes %u idle-ok %u rejoins %u reloads %u failed %u capped %u last-reload-ms %u", super.probes,
                 super.idle_ok, super.rejoins, super.reloads, stallReloadFails, super.capped, stallLastReloadMs);
        setProperty("MtkStall", s);
    }
}

// Chip reset, firmware reload and rejoin without detaching anything: the front end and its interface stay, the link
// goes down and the connection manager rejoins the wanted network (native: macOS sees a link loss and its join result).
// Runs on the gate from the tick; blocks it for the firmware download (about a second).
int WTLWireless::reload(const char *why) {
    uint64_t t0, t1;
    clock_get_uptime(&t0);
    char pm[280];
    snprintf(pm, sizeof(pm), "%s | cid 0x%02x | scan %u | roc %u/%u | snif %u | tx cpu %u dma %u | rx cpu %u dma %u | mcu rx cpu %u dma %u | seq %u | pci cmd %04x | irq %08x",
             why, lastTimeoutCid, scanRunning ? 1u : 0u, awdlRocActive ? 1u : 0u, awdlRocCh, awdlSnifferOn ? 1u : 0u,
             rawRead(txData.regs + 8), rawRead(txData.regs + 12), rawRead(rxData.regs + 8), rawRead(rxData.regs + 12),
             rawRead(rxMcu.regs + 8), rawRead(rxMcu.regs + 12), mcuSeq & 0xf, pci->configRead16(kIOPCIConfigCommand),
             irqStatusOr);
    setProperty("MtkStallPostMortem", pm);
    IOLog("WTLWireless: reload: %s\n", pm);
    bool wasFwDead = fwDead;
    fwDead = true;                              // the teardown below must not wait 3 s per firmware command
    awdlClearPeers(false);
    awdlVifUp = false;
    awdlRocActive = false;
    awdlRocAborting = false;
    awdlRocGrantSeen = false;
    awdlKeepPmForSwitch = false;
    awdlPromiscOn = false;
    awdlSnifferOn = false;
    awdlPmState = 0;
    awdlSyncAlignUntil = 0;
    awdlSyncAlignForData = false;
    awdlSyncConsecAlign = 0;
    awdlScanRunning = false;
    awdlScanDone = false;
    awdlRocGrant = false;
    bool scanWasRunning = scanRunning;
    joinTeardown(0);
    scanRunning = false;
    scanDone = false;
    scanDoneAt = 0;
    scanCancelWanted = false;
    scanCancelSent = false;
    scanCancelAt = 0;
    scanCancelGuardUntil = 0;
    scanRunningDirected = false;
    scanActiveSsidLen = 0;
    scanActiveCh = 0;
    if (scanWasRunning && feScanDone && fe.ctx) feScanDone(fe.ctx, -1, 0);
    for (uint16_t i = 0; i < txData.n; i++) txBusy[i] = false;
    txInFlight = 0;
    stallFreezeRx = false;
    int rc;
    if (wasFwDead) {
        // MCU is already unresponsive: skip fwOwn() (handing ownership to a dead MCU guarantees a ~650 ms drvOwn timeout)
        rc = drvOwn() > 0 ? hwStart() : -4;
    } else {
        fwOwn();
        rc = drvOwn() > 0 ? hwStart() : -4;
    }
    if (rc && rc != -3 && pciFlr()) {
        fwOwn();
        if (drvOwn() > 0) rc = hwStart();
    }
    if (rc) {
        stallReloadFails++;
        step("stall: reload failed, the firmware stays stopped");
        return rc;
    }
    fwDead = false;
    uniCmdTimeouts = 0;
    if (hwInit(true)) {
        stallReloadFails++;
        return -8;
    }
    scanWanted = true;
    cmKick = true;
    rejoinPending = true;
    lastResult = MTK_JOIN_AP_LEFT;
    cmFails = 0;
    rejoinAt = ticks + REJOIN_DELAY_TICKS;
    clock_get_uptime(&t1);
    uint64_t ns;
    absolutetime_to_nanoseconds(t1 - t0, &ns);
    stallLastReloadMs = (uint32_t)(ns / 1000000);
    step("stall: chip reset and firmware reloaded, rejoining");
    return 0;
}

void WTLWireless::timerFired(OSObject *owner, IOTimerEventSource *) {
    WTLWireless *self = OSDynamicCast(WTLWireless, owner);
    if (self) self->tick();
}

void WTLWireless::tick() {
    if (stopping || quiesced) return;
    timer->setTimeoutUS(TICK_US);               // first, so nothing below can stop the clock
    ticks++;
    pollRx();
    uint32_t len = 0;
    const uint8_t *p;
    for (int guard = 0; guard < 64 && (p = rxPoll(rxMcu, &len)); guard++) {
        dispatchRx(p, len);
        rxRelease(rxMcu);
    }
    if (rxQueued && fe.rx_flush) {
        fe.rx_flush(fe.ctx);
        rxQueued = false;
    }
    if (txStalled && !awdlRocActive && txSlotReady(false)) {
        txStalled = false;
        if (fe.tx_space) fe.tx_space(fe.ctx);
    }
    if (deauthPending) {
        deauthPending = false;
        uint8_t prev = joinState;
        uint32_t m2 = supp.m2;                  // before the teardown clears the supplicant
        bool wasUp = prev == 5;
        bool shortLink = wasUp && ticks - linkUpAt < 10000;
        joinTeardown(0);
        if (!wasUp) {
            // thrown out during the join: a deauth after our message 2 is the wrong-passphrase signature
            joinFailures++;
            cmResult(prev == 4 && m2 ? MTK_JOIN_WRONG_KEY : MTK_JOIN_AP_LEFT);
        } else if (shortLink) {
            joinFailures++;                     // connected, then thrown out within 10 s: back off like a failure
            cmResult(MTK_JOIN_AP_LEFT);
        } else {
            lastResult = MTK_JOIN_AP_LEFT;      // a long link ended: rejoin soon, no backoff
            cmFails = 0;
            rejoinAt = ticks + REJOIN_DELAY_TICKS;
        }
        rejoinPending = true;
        cmKick = true;
        char s[96];
        snprintf(s, sizeof(s), "W6 link lost (deauth / disassoc reason %u in state %u), result %u", deauthPendingReason, prev,
                 lastResult);
        step(s);
    }
    secService();
    joinService();
    scanService();
    cmService();
    if (awdlPmState == 2 && !awdlRocActive) {
        if (!awdlKeepPmForSwitch) {
            if (linkUp && portOpen && !fwDead) sendNullPm(false);
            awdlPmState = 0;
        }
    } else if (awdlPmState == 1 && !awdlRocActive && (uint32_t)(ticks - awdlPmAt) > 10u) {
        if (linkUp && portOpen && !fwDead) sendNullPm(false);
        awdlPmState = 0;
        awdlKeepPmForSwitch = false;
    } else if (awdlPmState != 0 && (!linkUp || !portOpen || fwDead || !awdlOn)) {
        awdlPmState = 0;
        awdlKeepPmForSwitch = false;
    }
    awdlService();
    frontEndService();
    stallService();
    if (linkUp && portOpen && !awdlRocActive && ticks - lastTxTick > 10000) keepalive();
    if (ticks % 100 == 0) txSweep();
    baService();
    if (ticks % 10 == 0) rxBaTimeouts();
    if (awdlOn && ticks % 4 == 0) awdlRxBaTimeouts();
    if (amsduHead && ticks - amsduAt >= 10) amsduRelease();           // the last subframe never came
    if (ticks % 1000 == 0) bssAge();
    if (countryPending && ticks % 100 == 0) countryService();
    txInflightMax = txBaState == 2 ? txCapBa : txCapNoBa;
    if (linkUp && portOpen && !awdlRocActive && htActive && txBaOn && txPackets > 200 &&
        (txBaState == 0 || (txBaState == 1 && txBaRequests < 4)) &&
        (int32_t)(ticks - txBaNextTick) >= 0)
        txBaRequest();
    bool onRoc5g = awdlRocActive && awdlRocCh > 14 && awdlRocGrantSeen && !awdlRocAborting;
    bool onHome5g = linkUp && tgtCh > 14 && !awdlRocActive;
    uint8_t curBaCh = onRoc5g ? awdlRocCh : tgtCh;
    uint8_t social5g = (awdlSocialCh == 44 || awdlSocialCh == 149) ? awdlSocialCh : 149u;
    if (awdlOn && awdlVifUp && txBaOn && (awdlDataTxBa || (awdlTuneTx != 7 && awdlTuneTx != 8)) &&
        !scanRunning && !fwDead && (onRoc5g || onHome5g)) {
        for (int i = 0; i < kAwdlMaxPeers; i++) {
            AwdlPeer &ap = awdlPeers[i];
            if (!ap.used || !ap.active || !ap.qosOn) continue;
            if (curBaCh != social5g && !awdlPeerHasCh(i, curBaCh)) continue;
            if (ap.txDataSeen && ap.hasTxsSeq && ap.txUcCount >= 8) {
                if (ap.txBaState == 1 && ap.txBaReqs >= 4 && (int32_t)(ticks - ap.txBaNextTick) >= 15000) {
                    ap.txBaState = 0;
                    ap.txBaReqs = 0;
                }
                if ((ap.txBaState == 0 || (ap.txBaState == 1 && ap.txBaReqs < 4)) &&
                    (int32_t)(ticks - ap.txBaNextTick) >= 0)
                    awdlTxBaRequest(i, 0);
            }
            if (ap.txLlwSeen && ap.hasLlwTxsSeq && ap.txLlwCount >= 4) {
                if (ap.txBa7State == 1 && ap.txBa7Reqs >= 4 && (int32_t)(ticks - ap.txBa7NextTick) >= 15000) {
                    ap.txBa7State = 0;
                    ap.txBa7Reqs = 0;
                }
                if ((ap.txBa7State == 0 || (ap.txBa7State == 1 && ap.txBa7Reqs < 4)) &&
                    (int32_t)(ticks - ap.txBa7NextTick) >= 0)
                    awdlTxBaRequest(i, 7);
            }
        }
    }
    if (!w6Pass && ifEnabled && rxPackets && txPackets) {
        w6Pass = true;
        step("W6 pass: en1 passing traffic");
    }
    if (ticks % 1000 == 0) publishW6();
}

void WTLWireless::publishW6() {
    setNum("MtkW6Ticks", ticks);
    setNum("MtkW6TxPackets", txPackets);
    setNum("MtkW6TxStall", txStall);
    setNum("MtkW6TxDrop", txDrop);
    setNum("MtkW6TxRingFull", txRingFull);
    setNum("MtkW6TxFreeEvents", txFreeEvents);
    setNum("MtkW6TxFreed", txFreed);
    setNum("MtkW6TxFreeBadVer", txFreeBadVer);
    setNum("MtkW6TxLostFree", txLostFree);
    setNum("MtkW6TxFailed", txFailed);
    setNum("MtkW6TxCapped", txCapped);
    setNum("MtkW8AddbaDeclined", addbaDeclined);
    setNum("MtkW8RxAmsdu", rxAmsdu);
    if (txsRecords) {
        char t[200];
        snprintf(t, sizeof(t), "n %u ackerr %u avg_tries x10 %u avg_pwr x10 %d mode %u/%u/%u/%u/%u nss %u/%u mcs0-9 %u/%u/%u/%u/%u/%u/%u/%u/%u/%u bw %u/%u/%u",
                 txsRecords, txsAckErr, txsCountSum * 10 / txsRecords, (int)(txsPwrSum * 10 / (int32_t)txsRecords),
                 txsMode[0], txsMode[1], txsMode[2], txsMode[4], txsMode[8], txsNss[0], txsNss[1],
                 txsMcs[0], txsMcs[1], txsMcs[2], txsMcs[3], txsMcs[4], txsMcs[5], txsMcs[6], txsMcs[7], txsMcs[8], txsMcs[9],
                 txsBw[0], txsBw[1], txsBw[2]);
        setProperty("MtkW9Txs", t);
        snprintf(t, sizeof(t), "%08x %08x %08x %08x %08x %08x %08x %08x", txsLast[0], txsLast[1], txsLast[2], txsLast[3],
                 txsLast[4], txsLast[5], txsLast[6], txsLast[7]);
        setProperty("MtkW9TxsLast", t);
        setNum("MtkW9TxsAvgDelay", txsDelaySum / txsRecords);
        setNum("MtkW9TxsSeqSpan", txsSeqSpan);
    }
    setNum("MtkW9TxFreeHeaders", tfHeaders);
    setNum("MtkW9TxFreeAttempts", tfAttempts);
    setNum("MtkW9TxFreeStatErr", tfStatErr);
    {
        char ed[128];
        snprintf(ed, sizeof(ed), "s1 %u s2 %u s3 %u | awdl %u ch6 %u infra %u | pair %08x",
                 tfStatByCode[1], tfStatByCode[2], tfStatByCode[3],
                 tfStatOnAwdl, tfStatOnCh6, tfStatOnInfra, tfStatLastPair);
        setProperty("MtkW9TxFreeErrDetail", ed);
    }
    char b[200];
    snprintf(b, sizeof(b), "rx sessions %u buffered %u dup %u timeout %u bar %u delba %u | tx state %u req %u status %u win %u ssn %u | rc %d",
             baRxSessions, baBuffered, baDup, baTimeoutRelease, barRx, delbaRx, txBaState, txBaRequests, baTxStatus, txBaWin,
             txBaSsn, (int)baLastRc);
    setProperty("MtkW9Ba", b);
    setNum("MtkW6TxInFlightPeak", txInFlightPeak);
    setNum("MtkW6RxPackets", rxPackets);
    setNum("MtkW6RxBad", rxBad);
    setNum("MtkW6RxPartial", rxPartial);
    setNum("MtkW6RxTrans", rxTrans);
    char ti[96];
    snprintf(ti, sizeof(ti), "ok %u undecrypted %u amsdu %u nogroup4 %u last %08x", rxTransOk, rxTransUndec, rxTransAmsdu,
             rxTransNoG4, rxTransLast);
    setProperty("MtkW6RxTransInfo", ti);
    setNum("MtkW6RxNonSnap", rxNonSnap);
    setNum("MtkW6RxOwn", rxOwn);
    setNum("MtkW6RxDropped", rxDropped);
    setNum("MtkW6RxFrames", rxFrames);
    if (rxDropOn) {                       // AWDL phase 0: drops by reason, and the first bytes of the newest few (newest = 0)
        setNum("MtkW6RxDropCtrlOther", rxDrop.count[MTK_RXDROP_CTRL_OTHER]);
        setNum("MtkW6RxDropMgmtUnused", rxDrop.count[MTK_RXDROP_MGMT_UNUSED]);
        setNum("MtkW6RxDropDataOtherBss", rxDrop.count[MTK_RXDROP_DATA_OTHER_BSS]);
        setNum("MtkW6RxDropDataNoPayload", rxDrop.count[MTK_RXDROP_DATA_NOPAYLOAD]);
        setNum("MtkW6RxDropDataUnicastOther", rxDrop.count[MTK_RXDROP_DATA_UNICAST_OTHER]);
        for (uint32_t i = 0; i < MTK_RXDROP_RING; i++) {
            char key[24], val[2 + 2 * MTK_RXDROP_BYTES + 8];
            snprintf(key, sizeof(key), "MtkW6RxDropRing%u", i);
            if (mtk_rxdrop_format(&rxDrop, i, val, sizeof(val))) setProperty(key, val);
        }
    }
    setNum("MtkW6Deauths", deauths);
    setNum("MtkW6LastDeauth", lastDeauth);
    setNum("MtkW6Rejoins", rejoins);
    setNum("MtkW6Keepalives", keepalives);
    setNum("MtkW6Link", (linkUp ? 1 : 0) | (ifEnabled ? 2 : 0) | (linkReported ? 4 : 0) | (portOpen ? 8 : 0));
    char s[200];
    size_t k = 0;
    s[0] = 0;
    for (int t = 0; t < 32 && k + 12 < sizeof(s); t++)
        if (rxTypes[t]) k += snprintf(s + k, sizeof(s) - k, "%s%d:%u", k ? " " : "", t, rxTypes[t]);
    setProperty("MtkW6RxTypes", s[0] ? s : "none");
    k = 0;
    s[0] = 0;
    for (int e = 0; e < 256 && k + 12 < sizeof(s); e++)
        if (evCount[e]) k += snprintf(s + k, sizeof(s) - k, "%s%02x:%u", k ? " " : "", e, evCount[e]);
    setProperty("MtkW6EventIds", s[0] ? s : "none");
    // 0.9.0 machines
    snprintf(s, sizeof(s), "scans %u fails %u bss %d running %u wanted %u userpending %u", scans, scanFails, nBss, scanRunning,
             scanWanted, userScanPending);
    setProperty("MtkW1Scan", s);
    snprintf(s, sizeof(s), "state %u joins %u fails %u last %u rejoins %u authtx %u assoctx %u tries %u", joinState, joins,
             joinFailures, lastResult, rejoins, authTx, assocTx, joinTries);
    setProperty("MtkW1Join", s);
    snprintf(s, sizeof(s), "m1 %u m2 %u m3 %u m4 %u g1 %u g2 %u badmic %u replays %u reinst %u pnreplay %u nopn %u icv %u mismatch %u unprot %u portdrop %u trans %u eapol rx %u tx %u qdrop %u installs %u/%u",
             supp.m1, supp.m2, supp.m3, supp.m4, supp.g1, supp.g2, supp.bad_mic, supp.replays, supp.reinstall_skipped, rxPnReplays, rxNoPn,
             rxIcvErr, rxCipherMismatch, rxUnprotDrop, rxPortDrop, rxTransDrop, rxEapol, txEapolCount, eapolQDropped, secInstalls,
             secInstallFails);
    setProperty("MtkW2Sec", s);
    snprintf(s, sizeof(s), "want %u pmk %u autoopen %u (%u ssids) fails %u runs %u switch %u disc %u rejoinpend %u", wantActive, wantHasPmk,
             autoOpen, nAutoOpenSsids, cmFails, cmRuns, switchPending, disconnectPending, rejoinPending);
    setProperty("MtkCm", s);
    snprintf(s, sizeof(s), "indispatch %u timeouts %u fails %u dead %u last_to 0x%02x (tot %u), status seen %u odd %u refused %u (last cid 0x%02x status 0x%x)",
             uniCmdInDispatch, uniCmdTimeouts, uniCmdFails, fwDead, lastTimeoutCid, uniCmdTimeoutTotal,
             uniCmdStatusSeen, uniCmdStatusOdd, uniCmdRefused, uniCmdRefusedCid,
             uniCmdRefusedStatus);
    setProperty("MtkW2Cmd", s);
    if (scanStaleSeq) setNum("MtkW4ScanStale", scanStaleSeq);
    setNum("MtkAwdlRx", awdlRxCount);
    setNum("MtkAwdlTx", awdlTxCount);
    setNum("MtkAwdlTxDrop", awdlTxDrop);
    setNum("MtkAwdlRoc", awdlRocCount);
    setNum("MtkAwdlActionRaw", awdlActionRaw);
    setNum("MtkAwdlRawSig", awdlRawSig);
    setNum("MtkAwdlRocTrans", awdlRocTrans);
    setNum("MtkAwdlRfcr1", awdlRfcr1);
    snprintf(s, sizeof(s), "up %u dev %d bss %d flt %d acq %d ab %d rocst %u grants %u rocrx %u snif %u/%d r%u/%u roc%u/%u g%u/%u ev%u",
             awdlVifUp, awdlDevRc, awdlBssRc, awdlFltRc, awdlAcqRc, awdlAbRc,
             awdlRocStatus, awdlRocGrants, awdlRocRxFrames, awdlSnifferOn, awdlSnifRc,
             awdlDataRx149, awdlDataRx153, awdlRoc149, awdlRoc153,
             awdlRocGrants ? (awdlGrantMsSum / awdlRocGrants) : 0u, awdlGrantMsMax, awdlHomeEvicts);
    setProperty("MtkAwdlVif", s);
    k = 0;
    s[0] = 0;
    for (int m = 0; m < 16 && k + 12 < sizeof(s); m++)
        if (mgmtSub[m]) k += (size_t)snprintf(s + k, sizeof(s) - k, "%s%d:%u", k ? " " : "", m, mgmtSub[m]);
    setProperty("MtkAwdlMgmtSub", s[0] ? s : "none");
    if (awdlLastActionHex[0]) setProperty("MtkAwdlLastAction", awdlLastActionHex);
    if (awdlGrantHex[0]) setProperty("MtkAwdlGrant", awdlGrantHex);
    if (awdlVendorHex[0]) setProperty("MtkAwdlVendor", awdlVendorHex);
    if (awdlLastSub13[0]) setProperty("MtkAwdlLastSub13", awdlLastSub13);
    if (awdlLastNonBa13[0]) setProperty("MtkAwdlLastNonBa13", awdlLastNonBa13);
    if (awdlRawSigHex[0]) setProperty("MtkAwdlRawSigHex", awdlRawSigHex);
    if (awdlLastTransHex[0]) setProperty("MtkAwdlLastTrans", awdlLastTransHex);
    if (awdlRocBadHex[0]) setProperty("MtkAwdlRocBad", awdlRocBadHex);
    if (awdlLastDataHex[0]) setProperty("MtkAwdlLastData", awdlLastDataHex);
    if (awdlTcpTraceHex[0]) setProperty("MtkAwdlTcpTrace", awdlTcpTraceHex);
    if (awdlHexDump[0]) setProperty("MtkAwdlHexDump", awdlHexDump);
    if (awdlLastTxHex[0]) setProperty("MtkAwdlLastTx", awdlLastTxHex);
    if (awdlTxsRawHex[0]) setProperty("MtkAwdlTxsRaw", awdlTxsRawHex);
    if (awdlPeerRxHex[0]) setProperty("MtkAwdlPeerRx", awdlPeerRxHex);
    snprintf(s, sizeof(s), "cnt %u err %u wcid %u band %u pwr %d pid %02x txc %u | %08x %08x %08x %08x",
             awdlTxsCount, awdlTxsAckErr, (awdlTxsLast[2] >> 16) & 0xfffu, (awdlTxsLast[2] >> 28) & 3u,
             (int)(int8_t)(awdlTxsLast[1] & 0xffu), (awdlTxsLast[3] >> 24) & 0xffu,
             (awdlTxsLast[5] >> 25) & 0x1fu, awdlTxsLast[0], awdlTxsLast[1], awdlTxsLast[2], awdlTxsLast[3]);
    setProperty("MtkAwdlTxs", s);
    snprintf(s, sizeof(s), "cnt %u err %u w%u rate %04x pwr %d txc_avg_x10 %u | %08x %08x %08x %08x",
             awdlDataTxsCount, awdlDataTxsAckErr, (awdlDataTxsLast[2] >> 16) & 0xfffu,
             awdlDataTxsLast[0] & 0x3fffu, (int)(int8_t)(awdlDataTxsLast[1] & 0xffu),
             awdlDataTxsCount ? (awdlDataTxsCountSum * 10u / awdlDataTxsCount) : 0u,
             awdlDataTxsLast[0], awdlDataTxsLast[1], awdlDataTxsLast[2], awdlDataTxsLast[3]);
    setProperty("MtkAwdlDataTxs", s);
    if (awdlUcTxsCount) {
        char us[224];
        snprintf(us, sizeof(us),
                 "n %u err %u avg_x10 %u mode %u/%u/%u/%u nss %u/%u mcs0-9 %u/%u/%u/%u/%u/%u/%u/%u/%u/%u bw %u/%u/%u | w%u rate %04x seq %u",
                 awdlUcTxsCount, awdlUcTxsAckErr, awdlUcTxsCountSum * 10u / awdlUcTxsCount,
                 awdlUcTxsMode[0], awdlUcTxsMode[1], awdlUcTxsMode[2], awdlUcTxsMode[4],
                 awdlUcTxsNss[0], awdlUcTxsNss[1],
                 awdlUcTxsMcs[0], awdlUcTxsMcs[1], awdlUcTxsMcs[2], awdlUcTxsMcs[3], awdlUcTxsMcs[4],
                 awdlUcTxsMcs[5], awdlUcTxsMcs[6], awdlUcTxsMcs[7], awdlUcTxsMcs[8], awdlUcTxsMcs[9],
                 awdlUcTxsBw[0], awdlUcTxsBw[1], awdlUcTxsBw[2],
                 (awdlUcTxsLast[2] >> 16) & 0xfffu, awdlUcTxsLast[0] & 0x3fffu, (awdlUcTxsLast[1] >> 20) & 0xfffu);
        setProperty("MtkAwdlUcTxs", us);
    }
    {
        char ps[384];
        int pk = 0;
        ps[0] = 0;
        for (uint8_t i = 0; i < kAwdlMaxPeers && pk >= 0 && (size_t)pk + 44 < sizeof(ps); i++) {
            const AwdlPeer &ap = awdlPeers[i];
            if (!ap.used) continue;
            pk += snprintf(ps + pk, sizeof(ps) - (size_t)pk, "%s%02x%02x:w%u:a%u:r%d:c%u",
                           pk ? " " : "", ap.mac[4], ap.mac[5], ap.wcid, ap.active ? 1u : 0u, (int)ap.rssi, ap.ch);
        }
        setProperty("MtkAwdlPeers", ps[0] ? ps : "none");
    }
    uint16_t dq = (uint16_t)((awdlDataTxHead - awdlDataTxTail) & (kAwdlDataTxQ - 1));
    snprintf(s, sizeof(s), "rx %u tx %u drop %u exp %u held %u q %u dup %u pdup %u",
             awdlDataRxCount, awdlDataTxCount, awdlDataTxDrop, awdlDataTxExpired, awdlDataTxHeld, dq,
             awdlDataRxDup, awdlDataPayDup);
    setProperty("MtkAwdlData", s);
    {
        char rs[160];
        snprintf(rs, sizeof(rs), "prot %u bss %u llc %u (sh %u sn %u ty %u) snap %u (ok %u sh %u) frag %u long %u ht %u",
                 awdlRxProtDrop, awdlRxOtherBss, awdlRxBadLlc,
                 awdlRxBadShort, awdlRxBadSnap, awdlRxBadType,
                 awdlRxSnapOk, awdlRxSnapFull, awdlRxSnapShort,
                 awdlRxFragFrames, awdlRxLongPay, awdlRxHtNon);
        setProperty("MtkAwdlRxDiag", rs);
        if (awdlBadLlcHex[0]) setProperty("MtkAwdlBadLlcHex", awdlBadLlcHex);
        if (awdlBadLlcBigHex[0]) setProperty("MtkAwdlBadLlcBigHex", awdlBadLlcBigHex);
        if (awdlSnapDiagHex[0]) setProperty("MtkAwdlSnapDiagHex", awdlSnapDiagHex);
        if (awdlLlwTxWireHex[0]) setProperty("MtkLlwTxWireHex", awdlLlwTxWireHex);
        if (awdlLlwTxIpHex[0]) setProperty("MtkLlwTxIpHex", awdlLlwTxIpHex);
        if (awdlLlwRxWireHex[0]) setProperty("MtkLlwRxWireHex", awdlLlwRxWireHex);
        if (awdlLlwRxIpHex[0]) setProperty("MtkLlwRxIpHex", awdlLlwRxIpHex);
        {
            char ls[128];
            snprintf(ls, sizeof(ls), "cnt %u err %u | %08x %08x %08x %08x",
                     awdlLlwTxsCount, awdlLlwTxsErr, awdlLlwTxsLast[0], awdlLlwTxsLast[1], awdlLlwTxsLast[2], awdlLlwTxsLast[3]);
            setProperty("MtkLlwTxs", ls);
        }
    }
    {
        uint32_t rxAct = 0;
        uint16_t rxLastWcid = 0;
        uint32_t bestTick = 0;
        for (int i = 0; i < kAwdlRxBaSlots; i++) {
            if (!awdlRxBa[i].active) continue;
            rxAct++;
            if (!rxLastWcid || (int32_t)(awdlRxBa[i].lastRxTick - bestTick) >= 0) {
                rxLastWcid = awdlRxBa[i].wcid;
                bestTick = awdlRxBa[i].lastRxTick;
            }
        }
        char bs[160];
        int bk = snprintf(bs, sizeof(bs), "rx a%u s%u w%u buf %u dup %u to %u bar %u del %u | tx s%u",
                          rxAct, awdlBaRxSessions, rxLastWcid, awdlBaBuf, awdlBaDup,
                          awdlBaTimeout, awdlBarRx, awdlDelbaRx, awdlBaTxSessions);
        for (int i = 0; i < kAwdlMaxPeers && bk > 0 && (size_t)bk + 36 < sizeof(bs); i++) {
            const AwdlPeer &ap = awdlPeers[i];
            if (!ap.used || (!ap.qosOn && !ap.txBaState && !ap.txBa7State && !ap.txLlwSeen)) continue;
            bk += snprintf(bs + bk, sizeof(bs) - (size_t)bk, " w%u:q%u:st%u:r%u",
                           ap.wcid, ap.qosOn ? 1u : 0u, ap.txBaState, ap.txBaReqs);
            if (ap.txBa7State || ap.txLlwSeen)
                bk += snprintf(bs + bk, sizeof(bs) - (size_t)bk, "/7:%u:%u", ap.txBa7State, ap.txBa7Reqs);
        }
        setProperty("MtkAwdlBa", bs);
    }
    setNum("MtkAwdlCtrlViolation", awdlCtrlViolation);
    uint32_t lastFbSec = awdlLastFallbackTick ? (uint32_t)((ticks - awdlLastFallbackTick) / 1000u) : 0u;
    snprintf(s, sizeof(s), "lvl %u auto %u max %u reason %s fb %u last_s %u cg %u/%u",
             awdlLevel, awdlAutoLevel ? 1u : 0u, awdlAutoMaxLevel, awdlLastLevelReason,
             awdlFallbackCount, lastFbSec, awdlCongestActive ? 1u : 0u, awdlCongestCount);
    setProperty("MtkAwdlLevel", s);
    snprintf(s, sizeof(s), "tx_to %u err149 %u/%u | L0 %u/%u L1 %u/%u L2 %u/%u L3 %u/%u L4 %u/%u L5 %u/%u L6 %u/%u",
             awdlTxTimeoutCount, awdlErrOn149, awdlErrOff149,
             awdlLvlTxOk[0], awdlLvlTxFail[0], awdlLvlTxOk[1], awdlLvlTxFail[1],
             awdlLvlTxOk[2], awdlLvlTxFail[2], awdlLvlTxOk[3], awdlLvlTxFail[3],
             awdlLvlTxOk[4], awdlLvlTxFail[4], awdlLvlTxOk[5], awdlLvlTxFail[5],
             awdlLvlTxOk[6], awdlLvlTxFail[6]);
    setProperty("MtkAwdlLevelStats", s);
    snprintf(s, sizeof(s), "roc_off %u peer_off %u late_enq %u mid149 %u home %u other %u | %s",
             awdlErrRocOff, awdlErrPeerOff, awdlErrLateEnq, awdlErrMid149, awdlErrHome, awdlErrOther,
             awdlLastErrAttr[0] ? awdlLastErrAttr : "none");
    setProperty("MtkAwdlErrAttr", s);
    {
        char ts[256];
        snprintf(ts, sizeof(ts),
                 "ch %u dwell %u cd %u mode %u flt %u txmode %u lastch %u | rm %u fr %u ofdm %x bw %u nss %u qos %u ret %u rxba %u txba %u wu %u sg %u nec %u rr %u rcap %u rgrd %u fba %u rbw %u inf %u icap %u sz %u txop %u ra %u rarc %d fp %u cg %u",
                 awdlTuneCh, awdlTuneDwell, awdlTuneCooldown, awdlTuneMode, awdlTuneFlt, awdlTuneTx, awdlRocCh,
                 awdlDataRateMode, awdlDataFixedRate, awdlDataOfdmMask, awdlDataBw, awdlDataNss, awdlDataQos, awdlDataRetries,
                 awdlDataRxBa ? 1u : 0u, awdlDataTxBa ? 1u : 0u, awdlCtrlWarmupPkts,
                 awdlSlotGuardUs, awdlNearEndCap, awdlRaResetOnWin ? 1u : 0u, awdlRocDwellCapMs, awdlRocTxGuardMs,
                 awdlForceBaOnFixed ? 1u : 0u, awdlRocBwEn ? 1u : 0u, awdlStaConnMode,
                 awdlTxInflightCap, awdlSeqZero ? 1u : 0u, awdlBeTxop, awdlRaFixed, (int)awdlRaFixedRc,
                 awdlFollowPeerCh ? 1u : 0u, awdlCongestGuard ? 1u : 0u);
        setProperty("MtkAwdlTune", ts);
    }
    {
        char sy[1024];
        int sk = snprintf(sy, sizeof(sy), "n %u hit %u miss %u avg %d max %d align %u/%u g2v %u",
                          awdlSyncPredSamples, awdlSyncPredHits, awdlSyncPredMiss,
                          awdlSyncPredSamples ? (int)(awdlSyncJitterSumUs / (int32_t)awdlSyncPredSamples) : 0,
                          (int)awdlSyncJitterMaxUs, awdlSyncAlignWaits, (unsigned)awdlSyncConsecAlign,
                          awdlG2OffsetValid ? 1u : 0u);
        for (uint8_t i = 0; i < kAwdlMaxPeers && sk > 0 && (size_t)sk + 96 < sizeof(sy); i++) {
            const AwdlPeer &ap = awdlPeers[i];
            if (!ap.used || !ap.schedPres) continue;
            sk += snprintf(sy + sk, sizeof(sy) - (size_t)sk,
                           " | %02x%02x(w%u):t%u:p%u:td%u:aw%u:g2=%08x.%08x:phy=%08x:ch=",
                           ap.mac[4], ap.mac[5], ap.wcid, ap.schedType, ap.schedPres,
                           ap.schedTxDownTu, ap.schedAwSeq, ap.schedG2[0], ap.schedG2[1], ap.schedPhyTxUs);
            for (uint8_t j = 0; j < 16 && sk > 0 && (size_t)sk + 6 < sizeof(sy); j++)
                sk += snprintf(sy + sk, sizeof(sy) - (size_t)sk, "%s%u", j ? "," : "", ap.schedCh[j]);
        }
        setProperty("MtkAwdlSync", sy);
    }
    {
        char cp[256];
        int ck = 0;
        cp[0] = 0;
        for (uint8_t i = 0; i < kAwdlMaxPeers && ck >= 0 && (size_t)ck + 64 < sizeof(cp); i++) {
            const AwdlPeer &ap = awdlPeers[i];
            if (!ap.used || (!ap.schedHtLen && !ap.schedVhtLen)) continue;
            ck += snprintf(cp + ck, sizeof(cp) - (size_t)ck, "%s%02x%02x:ht%u=", ck ? " | " : "",
                           ap.mac[4], ap.mac[5], ap.schedHtLen);
            for (uint8_t j = 0; j < ap.schedHtLen && j < 12 && ck > 0 && (size_t)ck + 4 < sizeof(cp); j++)
                ck += snprintf(cp + ck, sizeof(cp) - (size_t)ck, "%02x", ap.schedHt[j]);
            ck += snprintf(cp + ck, sizeof(cp) - (size_t)ck, ":vht%u=", ap.schedVhtLen);
            for (uint8_t j = 0; j < ap.schedVhtLen && j < 12 && ck > 0 && (size_t)ck + 4 < sizeof(cp); j++)
                ck += snprintf(cp + ck, sizeof(cp) - (size_t)ck, "%02x", ap.schedVht[j]);
        }
        if (cp[0]) setProperty("MtkAwdlCap", cp);
    }
}

// Called at the end of start() once the hardware is ready: the Ethernet front end (medium, interface, link
// down), then the timer, armed whatever the front end did, so the machines and the user client always run
int WTLWireless::netStage() {
    IOWorkLoop *wl = getWorkLoop();
    if (!wl) { step("W6 fail: no work loop"); return -1; }
    timer = IOTimerEventSource::timerEventSource(this, &WTLWireless::timerFired);
    if (!timer || wl->addEventSource(timer) != kIOReturnSuccess) { step("W6 fail: timer"); return -2; }

    if (feNativeWanted) {
        // 0.10.0: WTLWirelessNative matches us (registerService ran in start) and registers through the ops table; the Ethernet
        // front end only starts if it declines (MTK_CORE_FE_DECLINED) or has not registered within the fallback time
        feWantedAt = ticks;
        feFallbackCall = thread_call_allocate(&WTLWireless::feFallbackThread, this);
        setProperty("MtkFrontEndWanted", "native");
        timer->setTimeoutUS(TICK_US);
        step("W6 waiting for the native front end (WTLWirelessNative)");
        return 0;
    }
    int fr = startFrontEnd();
    setNum("MtkW0FrontEnd", (uint32_t)fr);
    timer->setTimeoutUS(TICK_US);
    if (fr) { step("W6 fail: Ethernet front end (WTLWirelessEth) did not start; machines running without it"); return -4; }
    step("W6 interface attached (link down until a network is joined)");
    return 0;
}

constexpr uint32_t FE_FALLBACK_TICKS = 15000;   // 15 s at the 1 ms tick: nothing has claimed the core
constexpr uint32_t FE_CLAIM_TICKS = 90000;      // 90 s once WTLWirelessNative claimed it (its interface start took up to 26 s)

// Tick: while the native front end is wanted and nothing has registered, start the Ethernet one after a decline or
// FE_FALLBACK_TICKS. The start itself runs on its own thread (IONetworkController::start and the interface attach belong
// off the gate, as in the normal path), never from the tick.
void WTLWireless::frontEndService() {
    if (!feNativeWanted || feFallbackDone || fe.rx || !feFallbackCall) return;
    if (!feDeclined && ticks - feWantedAt < (feClaimed ? FE_CLAIM_TICKS : FE_FALLBACK_TICKS)) return;
    feFallbackDone = true;
    setProperty("MtkFrontEndFallback", feDeclined ? "native front end declined, Ethernet front end started"
                                       : feClaimed ? "native front end claimed the core but did not register in 90 s, Ethernet front end started"
                                                   : "native front end did not register in time, Ethernet front end started");
    thread_call_enter(feFallbackCall);
}

void WTLWireless::feFallbackThread(void *owner, void *) {
    WTLWireless *self = static_cast<WTLWireless *>(owner);
    int fr = self->startFrontEnd();
    self->setNum("MtkW0FrontEnd", (uint32_t)fr);
    self->step(fr ? "W6 fail: Ethernet front end (WTLWirelessEth) did not start after the native fallback"
                  : "W6 interface attached by the fallback (link down until a network is joined)");
}

// The front end is a child in the service plane, found by class name so the core needs no WTLWirelessEth header.
// A front end that fails start() stays attached and referenced: IONetworkController::start may already have
// put its command gate on our work loop, so it is never freed while the core runs.
int WTLWireless::startFrontEnd() {
    OSObject *o = OSMetaClass::allocClassWithName("WTLWirelessEth");
    IOService *s = OSDynamicCast(IOService, o);
    if (!s) { OSSafeReleaseNULL(o); return -1; }
    if (!s->init() || !s->attach(this)) { s->release(); return -2; }
    frontEnd = s;
    return s->start(this) ? 0 : -3;
}

// ---------------------------------------------------------------- ops table (MtkCoreApi.h)

IOWorkLoop *WTLWireless::getWorkLoop() const {
    return workLoop;
}

const mtk_core_ops WTLWireless::kOps = {
    MTK_CORE_API_V1, sizeof(mtk_core_ops), &WTLWireless::opSetCallbacks, &WTLWireless::opTx, &WTLWireless::opSetEnabled,
    &WTLWireless::opGetMac, &WTLWireless::opGetLinkInfo,
};

const mtk_core_ops_v2 WTLWireless::kOpsV2 = {
    {MTK_CORE_API_V2, sizeof(mtk_core_ops_v2), &WTLWireless::opSetCallbacks, &WTLWireless::opTx, &WTLWireless::opSetEnabled,
     &WTLWireless::opGetMac, &WTLWireless::opGetLinkInfo},
    &WTLWireless::opScan, &WTLWireless::opResults, &WTLWireless::opJoin, &WTLWireless::opDisconnect, &WTLWireless::opStatus,
};

const mtk_core_ops_v3 WTLWireless::kOpsV3 = {
    {{MTK_CORE_API_V3, sizeof(mtk_core_ops_v3), &WTLWireless::opSetCallbacks, &WTLWireless::opTx, &WTLWireless::opSetEnabled,
      &WTLWireless::opGetMac, &WTLWireless::opGetLinkInfo},
     &WTLWireless::opScan, &WTLWireless::opResults, &WTLWireless::opJoin, &WTLWireless::opDisconnect, &WTLWireless::opStatus},
    &WTLWireless::opSetMode, &WTLWireless::opGetBss, &WTLWireless::opGetChannels, &WTLWireless::opTxBytes,
};

const mtk_core_ops_v4 WTLWireless::kOpsV4 = {
    {{{MTK_CORE_API_V4, sizeof(mtk_core_ops_v4), &WTLWireless::opSetCallbacks, &WTLWireless::opTx, &WTLWireless::opSetEnabled,
       &WTLWireless::opGetMac, &WTLWireless::opGetLinkInfo},
      &WTLWireless::opScan, &WTLWireless::opResults, &WTLWireless::opJoin, &WTLWireless::opDisconnect, &WTLWireless::opStatus},
     &WTLWireless::opSetMode, &WTLWireless::opGetBss, &WTLWireless::opGetChannels, &WTLWireless::opTxBytes},
    &WTLWireless::opSetMac,
};

const mtk_core_ops_v5 WTLWireless::kOpsV5 = {
    {{{{MTK_CORE_API_V5, sizeof(mtk_core_ops_v5), &WTLWireless::opSetCallbacks, &WTLWireless::opTx, &WTLWireless::opSetEnabled,
        &WTLWireless::opGetMac, &WTLWireless::opGetLinkInfo},
       &WTLWireless::opScan, &WTLWireless::opResults, &WTLWireless::opJoin, &WTLWireless::opDisconnect, &WTLWireless::opStatus},
      &WTLWireless::opSetMode, &WTLWireless::opGetBss, &WTLWireless::opGetChannels, &WTLWireless::opTxBytes},
     &WTLWireless::opSetMac},
    &WTLWireless::opGetRateInfo, &WTLWireless::opSetCountry,
};

const mtk_core_ops_v6 WTLWireless::kOpsV6 = {
    {{{{{MTK_CORE_API_V6, sizeof(mtk_core_ops_v6), &WTLWireless::opSetCallbacks, &WTLWireless::opTx, &WTLWireless::opSetEnabled,
         &WTLWireless::opGetMac, &WTLWireless::opGetLinkInfo},
        &WTLWireless::opScan, &WTLWireless::opResults, &WTLWireless::opJoin, &WTLWireless::opDisconnect, &WTLWireless::opStatus},
       &WTLWireless::opSetMode, &WTLWireless::opGetBss, &WTLWireless::opGetChannels, &WTLWireless::opTxBytes},
      &WTLWireless::opSetMac},
     &WTLWireless::opGetRateInfo, &WTLWireless::opSetCountry},
    &WTLWireless::opGetChipInfo, &WTLWireless::opGetChannels2, &WTLWireless::opGetLinkChan,
};

const mtk_core_ops_v7 WTLWireless::kOpsV7 = {
    {{{{{{MTK_CORE_API_V7, sizeof(mtk_core_ops_v7), &WTLWireless::opSetCallbacks, &WTLWireless::opTx, &WTLWireless::opSetEnabled,
          &WTLWireless::opGetMac, &WTLWireless::opGetLinkInfo},
         &WTLWireless::opScan, &WTLWireless::opResults, &WTLWireless::opJoin, &WTLWireless::opDisconnect, &WTLWireless::opStatus},
        &WTLWireless::opSetMode, &WTLWireless::opGetBss, &WTLWireless::opGetChannels, &WTLWireless::opTxBytes},
       &WTLWireless::opSetMac},
      &WTLWireless::opGetRateInfo, &WTLWireless::opSetCountry},
     &WTLWireless::opGetChipInfo, &WTLWireless::opGetChannels2, &WTLWireless::opGetLinkChan},
    &WTLWireless::opAwdlSetState, &WTLWireless::opAwdlTxAction, &WTLWireless::opAwdlTimeUs,
};

const mtk_core_ops_v8 WTLWireless::kOpsV8 = {
    {{{{{{{MTK_CORE_API_V8, sizeof(mtk_core_ops_v8), &WTLWireless::opSetCallbacks, &WTLWireless::opTx, &WTLWireless::opSetEnabled,
           &WTLWireless::opGetMac, &WTLWireless::opGetLinkInfo},
          &WTLWireless::opScan, &WTLWireless::opResults, &WTLWireless::opJoin, &WTLWireless::opDisconnect, &WTLWireless::opStatus},
         &WTLWireless::opSetMode, &WTLWireless::opGetBss, &WTLWireless::opGetChannels, &WTLWireless::opTxBytes},
        &WTLWireless::opSetMac},
       &WTLWireless::opGetRateInfo, &WTLWireless::opSetCountry},
      &WTLWireless::opGetChipInfo, &WTLWireless::opGetChannels2, &WTLWireless::opGetLinkChan},
     &WTLWireless::opAwdlSetState, &WTLWireless::opAwdlTxAction, &WTLWireless::opAwdlTimeUs},
    &WTLWireless::opAwdlTxData,
    &WTLWireless::opLlwTxData,
};

IOReturn WTLWireless::callPlatformFunction(const OSSymbol *functionName, bool waitForFunction, void *param1, void *param2,
                                       void *param3, void *param4) {
    if (functionName && functionName->isEqualTo(MTK_CORE_OPS_V8)) {
        if (!param1 || !param2) return kIOReturnBadArgument;
        *(const mtk_core_ops_v8 **)param1 = &kOpsV8;
        *(void **)param2 = this;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_OPS_V7)) {
        if (!param1 || !param2) return kIOReturnBadArgument;
        *(const mtk_core_ops_v7 **)param1 = &kOpsV7;
        *(void **)param2 = this;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_OPS_V6)) {
        if (!param1 || !param2) return kIOReturnBadArgument;
        *(const mtk_core_ops_v6 **)param1 = &kOpsV6;
        *(void **)param2 = this;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_OPS_V1)) {
        if (!param1 || !param2) return kIOReturnBadArgument;
        *(const mtk_core_ops **)param1 = &kOps;
        *(void **)param2 = this;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_OPS_V2)) {
        if (!param1 || !param2) return kIOReturnBadArgument;
        *(const mtk_core_ops_v2 **)param1 = &kOpsV2;
        *(void **)param2 = this;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_OPS_V3)) {
        if (!param1 || !param2) return kIOReturnBadArgument;
        *(const mtk_core_ops_v3 **)param1 = &kOpsV3;
        *(void **)param2 = this;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_OPS_V4)) {
        if (!param1 || !param2) return kIOReturnBadArgument;
        *(const mtk_core_ops_v4 **)param1 = &kOpsV4;
        *(void **)param2 = this;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_OPS_V5)) {
        if (!param1 || !param2) return kIOReturnBadArgument;
        *(const mtk_core_ops_v5 **)param1 = &kOpsV5;
        *(void **)param2 = this;
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_FE_DECLINED)) {
        feDeclined = true;                      // the tick's frontEndService starts the Ethernet front end
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_FE_CLAIM)) {
        // usually before netStage: WTLWirelessNative probes as soon as start() publishes the core
        feClaimed = true;
        if (feFallbackCall) setNum("MtkFrontEndClaimMs", ticks - feWantedAt);
        else setProperty("MtkFrontEndClaimMs", "before the wait began");
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_AWDL_PEER)) {
        if (param1) noteAwdlPeer(static_cast<const uint8_t *>(param1), param2 != nullptr);
        return kIOReturnSuccess;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_SCAN_SSID)) {
        uintptr_t slen = reinterpret_cast<uintptr_t>(param2);
        uintptr_t ch = reinterpret_cast<uintptr_t>(param3);
        if (slen > 32) return kIOReturnBadArgument;
        int rc = coreScanSsid(static_cast<const uint8_t *>(param1), (uint8_t)slen, ch <= 165 ? (uint8_t)ch : 0);
        return rc == 0 ? kIOReturnSuccess : kIOReturnNotReady;
    }
    if (functionName && functionName->isEqualTo(MTK_CORE_ASSOC_HS_CAP)) {
        wantInstantHsCap = (uint8_t)(reinterpret_cast<uintptr_t>(param1) & 0xffu);
        return kIOReturnSuccess;
    }
    return IOService::callPlatformFunction(functionName, waitForFunction, param1, param2, param3, param4);
}

// Register or remove the front end under the gate, so a running tick never sees half a table. A v1 table
// (WTLWirelessEth) or a v2 table (scan_done / join_result added) is accepted.
int WTLWireless::opSetCallbacks(void *core, const mtk_fe_callbacks *cb) {
    WTLWireless *self = static_cast<WTLWireless *>(core);
    if (cb) {
        bool v1 = cb->version == MTK_CORE_API_V1 && cb->size >= sizeof(mtk_fe_callbacks);
        bool v2 = (cb->version == MTK_CORE_API_V2 || cb->version == MTK_CORE_API_V3 || cb->version == MTK_CORE_API_V4 ||
                   cb->version == MTK_CORE_API_V5 || cb->version == MTK_CORE_API_V6) &&
                  cb->size >= sizeof(mtk_fe_callbacks_v2);
        bool v3 = cb->version == MTK_CORE_API_V7 && cb->size >= sizeof(mtk_fe_callbacks_v3);
        bool v4 = cb->version == MTK_CORE_API_V8 && cb->size >= sizeof(mtk_fe_callbacks_v4);
        if ((!v1 && !v2 && !v3 && !v4) || !cb->rx_alloc || !cb->rx || !cb->rx_flush || !cb->link || !cb->tx_space) return -1;
    }
    if (!self->workLoop) return -1;
    return self->workLoop->runAction(&WTLWireless::gatedSetCallbacks, self, (void *)cb) == kIOReturnSuccess ? 0 : -1;
}

IOReturn WTLWireless::gatedSetCallbacks(OSObject *owner, void *arg, void *, void *, void *) {
    WTLWireless *self = static_cast<WTLWireless *>(owner);
    const mtk_fe_callbacks *cb = static_cast<const mtk_fe_callbacks *>(arg);
    if (cb) {
        if (self->fe.rx) return kIOReturnBusy;  // one front end at a time
        memcpy(&self->fe, cb, sizeof(self->fe));
        // how long the native front end took from the wait start: the margin the fallback window has to cover
        if (self->feNativeWanted && self->feFallbackCall && cb->version >= MTK_CORE_API_V3)
            self->setNum("MtkFrontEndBoundMs", self->ticks - self->feWantedAt);
        if (cb->version >= MTK_CORE_API_V2) {
            const mtk_fe_callbacks_v2 *v2 = reinterpret_cast<const mtk_fe_callbacks_v2 *>(cb);
            self->feScanDone = v2->scan_done;
            self->feJoinResult = v2->join_result;
        } else {
            self->feScanDone = nullptr;
            self->feJoinResult = nullptr;
        }
        if (cb->version >= MTK_CORE_API_V7 && cb->size >= sizeof(mtk_fe_callbacks_v3)) {
            const mtk_fe_callbacks_v3 *v3 = reinterpret_cast<const mtk_fe_callbacks_v3 *>(cb);
            self->feRxAction = v3->rx_action;
        } else {
            self->feRxAction = nullptr;
        }
        if (cb->version >= MTK_CORE_API_V8 && cb->size >= sizeof(mtk_fe_callbacks_v4)) {
            const mtk_fe_callbacks_v4 *v4 = reinterpret_cast<const mtk_fe_callbacks_v4 *>(cb);
            self->feRxAwdlData = v4->rx_awdl_data;
            self->feAwdlAfStatus = v4->awdl_af_status;
        } else {
            self->feRxAwdlData = nullptr;
            self->feAwdlAfStatus = nullptr;
        }
        return kIOReturnSuccess;
    }
    bzero(&self->fe, sizeof(self->fe));
    self->feScanDone = nullptr;
    self->feJoinResult = nullptr;
    self->feRxAction = nullptr;
    self->feRxAwdlData = nullptr;
    self->feAwdlAfStatus = nullptr;
    self->awdlOn = false;
    self->awdlRocActive = false;
    self->rxData.skipPartial = false;
    self->rxWa.skipPartial = false;
    self->awdlTxQReset();
    self->awdlDataQReset();
    self->awdlDataStalled = false;
    self->feMode = MTK_FE_ETHERNET;             // a front end that leaves hands the joins back to the manager
    self->feModeFlags = 0;
    self->ifEnabled = false;
    self->linkReported = false;
    self->rxQueued = false;
    return kIOReturnSuccess;
}

int WTLWireless::opTx(void *core, mbuf_t m) {
    return static_cast<WTLWireless *>(core)->txEthernet(m);
}

// v3 (gate held by the caller)
int WTLWireless::opSetMode(void *core, uint32_t mode, uint32_t flags) {
    WTLWireless *self = static_cast<WTLWireless *>(core);
    if (self->stopping || self->quiesced) return -2;
    if (mode != MTK_FE_ETHERNET && mode != MTK_FE_NATIVE) return -1;
    self->feMode = mode;
    self->feModeFlags = flags;
    if (mode == MTK_FE_NATIVE && !(flags & MTK_FE_KEEP_AUTOOPEN)) self->autoOpen = false;   // macOS drives the joins
    else if (!self->wantActive) self->autoOpen = self->autoAllowed();
    self->setProperty("MtkFrontEndActive", mode == MTK_FE_NATIVE ? (flags & MTK_FE_KEEP_AUTOOPEN ? "native (auto-open kept)" : "native")
                                                            : "ethernet");
    return 0;
}
int WTLWireless::opGetBss(void *core, uint32_t index, mtk_bss_info *out) { return static_cast<WTLWireless *>(core)->coreGetBss(index, out); }
int WTLWireless::opGetChannels(void *core, uint8_t *list, uint32_t max, uint32_t *count) {
    if (!list || !count) return -1;
    *count = static_cast<WTLWireless *>(core)->coreChannels(list, max);
    return 0;
}
int WTLWireless::opGetChannels2(void *core, mtk_chan *list, uint32_t max, uint32_t *count) {
    if (!list || !count) return -1;
    *count = static_cast<WTLWireless *>(core)->coreChannels2(list, max);
    return 0;
}

static_assert((int)MTK_CAP_2G == MTK_BAND_2G && (int)MTK_CAP_5G == MTK_BAND_5G && (int)MTK_CAP_6G == MTK_BAND_6G, "band bits");

// What the chip can do (its MtkChip row) next to what this driver does with it today
int WTLWireless::opGetChipInfo(void *core, mtk_chip_info *out) {
    WTLWireless *self = static_cast<WTLWireless *>(core);
    if (!out || out->size < 8 || !self->chip) return -1;
    const MtkChip *c = self->chip;
    mtk_chip_info r;
    bzero(&r, sizeof(r));
    r.chip_id = c->id;
    r.pci_device = self->pciDevice;
    strlcpy(r.name, c->name, sizeof(r.name));
    strlcpy(r.fw_version, self->fwVersion, sizeof(r.fw_version));
    r.hw_bands = c->bands;
    r.hw_nss = c->nss;
    r.hw_max_bw = c->maxBw;
    r.hw_he = c->he;
    r.hw_eht = c->eht;
    r.bands = c->bands & (MTK_CAP_2G | MTK_CAP_5G);                   // 6 GHz needs SAE
    r.nss = c->nss < 2 ? c->nss : 2;                                  // the rate tables stop at two streams
    r.max_bw = c->maxBw < MTK_BW_80 ? c->maxBw : (uint8_t)MTK_BW_80;  // joinChannel uses 160 as 80
    uint32_t n = out->size < sizeof(r) ? out->size : (uint32_t)sizeof(r);
    r.size = n;
    memcpy(out, &r, n);
    return 0;
}

int WTLWireless::opGetLinkChan(void *core, mtk_chan *out) {
    WTLWireless *self = static_cast<WTLWireless *>(core);
    if (!out) return -1;
    bzero(out, sizeof(*out));
    if (!self->linkUp) return -2;
    out->band = self->tgtCh > 14 ? MTK_CHAN_5G : MTK_CHAN_2G;         // no 6 GHz joins yet
    out->bw = self->htActive ? self->chBw : 0;
    out->chan = self->tgtCh;
    out->center = out->bw ? self->chCenter : self->tgtCh;
    if (out->band == MTK_CHAN_5G && self->tgtCh >= 52 && self->tgtCh <= 144) out->flags = MTK_CHAN_F_DFS;
    return 0;
}

int WTLWireless::opTxBytes(void *core, const uint8_t *frame, uint32_t len) {
    return static_cast<WTLWireless *>(core)->txEthernetBytes(frame, len);
}

// v4 (gate held by the caller): the station address the front end was given (macOS's private address per network)
int WTLWireless::opSetMac(void *core, const uint8_t m[6]) { return static_cast<WTLWireless *>(core)->coreSetMac(m); }
int WTLWireless::coreSetMac(const uint8_t m[6]) {
    if (stopping || quiesced || fwDead) return -2;
    if (!m || (m[0] & 1) || !(m[0] | m[1] | m[2] | m[3] | m[4] | m[5])) return -1;
    if (!memcmp(mac, m, 6)) return 0;
    if (joinState) joinTeardown(3);                 // reason 3, leaving; the manager rejoins the wanted network with the new address
    uint8_t old[6];
    memcpy(old, mac, 6);
    devInfo(false);
    memcpy(mac, m, 6);
    int rc = devInfo(true);
    if (rc) {
        memcpy(mac, old, 6);
        devInfo(true);
        setNum("MtkMacChangeRefused", (uint32_t)rc);
        return -2;
    }
    char s[18];
    snprintf(s, sizeof(s), "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    setProperty("MtkMacAddr", s);
    setNum("MtkMacChanges", ++macChanges);
    cmKick = true;
    return 0;
}

void WTLWireless::opSetEnabled(void *core, int enabled) {
    WTLWireless *self = static_cast<WTLWireless *>(core);
    if (self->stopping || self->quiesced) return;
    self->ifEnabled = enabled != 0;
    self->reportLink();
}

// 802.11 data rates in 100 kbit/s for one stream, 800 ns guard interval: HT/VHT MCS 0-9 at 20, 40, 80 MHz
static const uint16_t kRate20[10] = { 65, 130, 195, 260, 390, 520, 585, 650, 780, 867 };
static const uint16_t kRate40[10] = { 135, 270, 405, 540, 810, 1080, 1215, 1350, 1620, 1800 };
static const uint16_t kRate80[10] = { 293, 585, 878, 1170, 1755, 2340, 2633, 2925, 3510, 3900 };
// legacy rates in 100 kbit/s by hardware rate code: CCK 0-3 (4-7 short preamble), OFDM codes 8-15 (mt76 mt76_rates)
static const uint16_t kCck[4] = { 10, 20, 55, 110 };
static const uint16_t kOfdm[8] = { 480, 240, 120, 60, 540, 360, 180, 90 };

static uint32_t phyKbps(uint8_t mcs, uint8_t nss, uint8_t bw, bool sgi) {
    if (mcs > 9) mcs = 9;
    uint32_t r = (bw == 2 ? kRate80 : bw == 1 ? kRate40 : kRate20)[mcs] * 100u * (nss ? nss : 1);
    return sgi ? r * 10 / 9 : r;
}

// Rate of the last TX status (TXS0 rate: mode 9:6, nss 13:10, index 5:0; BW 31:29), else the negotiated maximum
void WTLWireless::rateInfo(mtk_rate_info *out) const {
    uint8_t bw = htActive ? chBw : 0;
    bool sgi = htActive && (bw == 2 ? (apVhtCap & 0x20) : bw == 1 ? (apHtCap & 0x40) : (apHtCap & 0x20));
    uint8_t maxMcs = 0;
    if (vhtActive) {
        uint8_t m = apVhtRx & 3;                  // the AP's 1-stream RX map: 0 = MCS 0-7, 1 = 0-8, 2 = 0-9
        maxMcs = m == 2 ? 9 : m == 1 ? 8 : 7;
        if (bw == 0 && maxMcs == 9) maxMcs = 8;   // VHT20 MCS 9 is not valid for one or two streams
    } else if (htActive) {
        maxMcs = 7;
    }
    uint8_t nss = htActive ? apNss : 1;
    out->ap_short_gi = sgi;
    out->max_mcs = maxMcs;
    out->max_kbps = htActive ? phyKbps(maxMcs, nss, bw, sgi) : 54000;
    uint32_t r = txsLast[0] & 0x3fff, mode = (r >> 6) & 0xf, idx = r & 0x3f;
    if (txsRecords && mode <= 4) {
        uint8_t txBw = (uint8_t)((txsLast[0] >> 29) & 7);
        if (txBw > 2) txBw = 2;
        out->from_txs = 1;
        out->bw_mhz = (uint16_t)(20u << txBw);
        out->short_gi = mode >= 2 && sgi;         // TXS carries no GI; the firmware uses short GI when both allow it
        if (mode <= 1) {
            out->phy = MTK_PHY_LEGACY;
            out->nss = 1;
            out->mcs = 0;
            out->tx_kbps = (mode == 0 ? kCck[idx & 3] : kOfdm[idx & 7]) * 100u;
            out->short_gi = 0;
            return;
        }
        if (mode == 4) {
            out->phy = MTK_PHY_VHT;
            out->mcs = (uint8_t)(idx & 0xf);
            out->nss = (uint8_t)(((r >> 10) & 0xf) + 1);
        } else {                                  // HT / HT greenfield: the index carries the stream count
            out->phy = MTK_PHY_HT;
            out->mcs = (uint8_t)(idx & 7);
            out->nss = (uint8_t)(idx / 8 + 1);
        }
        if (out->nss > 2) out->nss = 2;
        out->tx_kbps = phyKbps(out->mcs, out->nss, txBw, out->short_gi);
        return;
    }
    out->from_txs = 0;
    out->phy = vhtActive ? MTK_PHY_VHT : htActive ? MTK_PHY_HT : MTK_PHY_LEGACY;
    out->mcs = maxMcs;
    out->nss = nss;
    out->bw_mhz = (uint16_t)(20u << bw);
    out->short_gi = sgi;
    out->tx_kbps = out->max_kbps;
}

int WTLWireless::opGetRateInfo(void *core, mtk_rate_info *out) {
    WTLWireless *self = static_cast<WTLWireless *>(core);
    if (!out || out->size < 8) return -1;
    mtk_rate_info r;
    bzero(&r, sizeof(r));
    if (!self->linkUp) return -2;
    self->rateInfo(&r);
    uint32_t n = out->size < sizeof(r) ? out->size : (uint32_t)sizeof(r);
    r.size = n;
    memcpy(out, &r, n);
    return 0;
}

int WTLWireless::opSetCountry(void *core, const char alpha2[2]) {
    WTLWireless *self = static_cast<WTLWireless *>(core);
    if (!alpha2) return -1;
    char cc[3] = { alpha2[0], alpha2[1], 0 };
    if ((cc[0] == 'X' && cc[1] == 'Z') || (cc[0] == '0' && cc[1] == '0')) { cc[0] = '0'; cc[1] = '0'; }
    else if (cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z') return -1;
    if (!memcmp(cc, self->countryWanted, 2)) return 0;
    memcpy(self->countryWanted, cc, 3);
    self->countryPending = true;
    return 0;
}

// A new country goes to the firmware between scans and outside a join (domainStage sends three commands)
void WTLWireless::countryService() {
    if (!countryPending || fwDead) return;
    if (joinState && !(linkUp && portOpen)) return;
    if (scanStartedAt && !scanDone) return;
    countryPending = false;
    if (!memcmp(country, countryWanted, 2)) return;
    memcpy(country, countryWanted, 3);
    int rc = domainStage();
    char t[64];
    snprintf(t, sizeof(t), "country %s applied (rc %d)", country, rc);
    step(t);
}

int WTLWireless::opGetMac(void *core, uint8_t out[6]) {
    memcpy(out, static_cast<WTLWireless *>(core)->mac, 6);
    return 0;
}

int WTLWireless::opGetLinkInfo(void *core, mtk_link_info *out) {
    WTLWireless *self = static_cast<WTLWireless *>(core);
    bzero(out, sizeof(*out));
    out->up = self->linkUp;
    out->enabled = self->ifEnabled;
    memcpy(out->bssid, self->tgtBssid, 6);
    out->channel = self->tgtCh;
    out->bw = self->htActive ? self->chBw : 0;
    out->center = out->bw ? self->chCenter : self->tgtCh;
    out->nss = self->htActive ? self->apNss : 1;
    out->ht = self->htActive;
    out->vht = self->vhtActive;
    out->aid = self->aid;
    strlcpy(out->ssid, self->tgtSsid, sizeof(out->ssid));
    out->speed = self->linkUp && self->portOpen && self->ifEnabled ? LINK_SPEED : 0;
    return 0;
}

// v2 (gate held by the caller: a front end on the shared work loop, or runAction)
int WTLWireless::opScan(void *core) { return static_cast<WTLWireless *>(core)->coreScan(); }
int WTLWireless::opResults(void *core, mtk_scan_result *out, uint32_t max, uint32_t *count) {
    if (!out || !count) return -1;
    *count = static_cast<WTLWireless *>(core)->coreResults(out, max);
    return 0;
}
int WTLWireless::opJoin(void *core, const mtk_join_params *p) { return static_cast<WTLWireless *>(core)->coreJoin(p); }
int WTLWireless::opDisconnect(void *core) { return static_cast<WTLWireless *>(core)->coreDisconnect(); }
int WTLWireless::opStatus(void *core, mtk_status *out) {
    if (!out) return -1;
    static_cast<WTLWireless *>(core)->coreStatus(out);
    return 0;
}

// Ethernet -> 802.11 data: ToDS, A1 BSSID, A2 us, A3 DA, LLC/SNAP + ethertype, then the payload.
// The 0.7.0 outputPacket; the front end frees m unless the result is MTK_TX_STALL. Nothing leaves before the
// port is open; once the PTK is installed every frame goes out protected (hardware CCMP).
int WTLWireless::txEthernet(mbuf_t m) {
    uint32_t len = (uint32_t)mbuf_pkthdr_len(m);
    if (len < 14 || len > 1514) { txDrop++; return MTK_TX_DROPPED; }
    uint8_t eh[14];
    mbuf_copydata(m, 0, 14, eh);
    return txFrame(eh, len, m, nullptr);
}

// 0.10.0: the same frame as bytes (the native front end hands the Skywalk packet's buffer straight in)
int WTLWireless::txEthernetBytes(const uint8_t *frame, uint32_t len) {
    if (!frame || len < 14 || len > 1514) { txDrop++; return MTK_TX_DROPPED; }
    return txFrame(frame, len, nullptr, frame);
}

// eh = the 14-byte Ethernet header; the payload comes from the mbuf (m) or follows the header in bytes
int WTLWireless::txFrame(const uint8_t *eh, uint32_t len, mbuf_t m, const uint8_t *bytes) {
    if (!linkUp || !portOpen) {
        if (linkUp && !portOpen) txPortDrop++;
        txDrop++;
        return MTK_TX_DROPPED;
    }
    if (awdlRocActive) {
        txStall++;
        txStalled = true;
        return MTK_TX_STALL;
    }
    if (!txSlotReady(false)) {
        txStall++;
        txStalled = true;
        return MTK_TX_STALL;
    }
    uint8_t *f = txData.bufs.va + txData.head * txData.bufSize + 128;
    bool qos = htActive;                        // WMM was negotiated with the HT association
    bool protect = ptkInstalled;
    uint32_t h = qos ? 26 : 24;
    f[0] = qos ? 0x88 : 0x08;                   // QoS data / data
    f[1] = (uint8_t)(0x01 | (protect ? 0x40 : 0));   // ToDS, Protected once the keys are in the card
    f[2] = f[3] = 0;
    memcpy(f + 4, tgtBssid, 6);
    memcpy(f + 10, mac, 6);
    memcpy(f + 16, eh, 6);
    f[22] = f[23] = 0;
    if (qos) f[24] = f[25] = 0;                 // QoS control: TID 0, normal ack
    memcpy(f + h, kSnap, 6);
    f[h + 6] = eh[12];
    f[h + 7] = eh[13];
    if (m) mbuf_copydata(m, 14, len - 14, f + h + 8);
    else memcpy(f + h + 8, bytes + 14, len - 14);
    bool mc = eh[0] & 1;
    if (!mc) lastInfraTrafficAt = ticks;
    uint8_t rate = mc ? RATE_IDX_OFDM12 : (dataRate ? dataRate : htActive ? 0 : RATE_IDX_OFDM24);
    bool sample = !mc && (++txsSampleSeq & 63) == 0;
    // TXD3 BCM stays clear: addr1 is the AP (mt7925_mac_write_txwi derives it from addr1), only the rate follows the DA
    txQueue(h + 8 + len - 14, LMAC_AC_BE, 2, qos ? 8 : 0, rate, false, sample, h, 0, protect);
    txPackets++;
    return MTK_TX_OK;
}

// ---------------------------------------------------------------- AWDL Stage 2 (ops v7)

int WTLWireless::awdlSetSniffer(bool enable) {
    uint8_t req[12] = {};
    req[6] = 8;                                 // UNI_SNIFFER_ENABLE tag 0, len 8
    req[8] = enable ? 1 : 0;
    awdlSnifRc = uniCmd(0x24 /* MCU_UNI_CMD_SNIFFER */, req, sizeof(req), false, nullptr, 0, nullptr);
    if (awdlSnifRc == 0) awdlSnifferOn = enable;
    return awdlSnifRc;
}

int WTLWireless::awdlSetRxFilter(bool promisc) {
    uint8_t flt[72] = {};
    put16(flt + 4, 0x0c);                       // UNI_BAND_CONFIG_SET_MAC80211_RX_FILTER
    put16(flt + 6, 68);
    static const uint32_t kBssidBits = (1u << 17) | (1u << 11) | (1u << 10) | (1u << 9);
    if ((awdlTuneFlt == 5 || awdlTuneFlt == 6 || awdlTuneFlt == 7) && promisc) {
        flt[8] = 0;                             // mode 0 = use fif (FILTER_ENABLE | CONTROL | OTHER_BSS)
        put32(flt + 12, (1u << 31) | (1u << 5) | (1u << 6));
        uniCmd(UNI_BAND_CONFIG, flt, sizeof(flt), false, nullptr, 0, nullptr);
        bzero(flt + 8, sizeof(flt) - 8);
    }
    flt[8] = 1;                                 // mode 1 = bitmap update (fif == 0)
    uint32_t bits = 0;
    uint8_t op = 0;
    if (awdlTuneFlt == 1) {
        bits = (1u << 18) | kBssidBits;
        op = 2;                                 // always promisc
    } else if (awdlTuneFlt == 2) {
        bits = kBssidBits;                      // never clear DROP_OTHER_UC
        op = promisc ? 2 : 1;
    } else if (awdlTuneFlt >= 3) {
        bits = promisc ? ((1u << 18) | kBssidBits | (1u << 8) | (1u << 19)) : (1u << 18);
        op = promisc ? 2 : 1;
    } else {
        bits = promisc ? ((1u << 18) | kBssidBits) : (1u << 18);
        op = promisc ? 2 : 1;
    }
    if (!promisc && awdlSnifferOn) awdlSetSniffer(false);
    put32(flt + 16, bits);
    flt[20] = op;
    awdlFltRc = uniCmd(UNI_BAND_CONFIG, flt, sizeof(flt), false, nullptr, 0, nullptr);
    if ((awdlTuneFlt == 4 || awdlTuneFlt == 5) && promisc && !awdlSnifferOn) awdlSetSniffer(true);
    if (awdlTuneFlt == 7 && promisc) wr(0x820e5004, 0);
    setNum("MtkAwdlRfcr", rr(0x820e5000));
    awdlRfcr1 = rr(0x820e5004);
    return awdlFltRc;
}

void WTLWireless::awdlChanBw(uint8_t ch, uint8_t reqBw, uint8_t &bwOut, uint8_t &centerOut, uint8_t &scoOut) const {
    if (ch <= 14 || reqBw == 0) {
        bwOut = 0; centerOut = ch; scoOut = 0;
        return;
    }
    uint8_t bw = reqBw > 2 ? 2 : reqBw;
    uint8_t center = ch;
    if (bw == 1) {
        if (ch >= 149 && ch <= 157) center = (uint8_t)(((ch - 149) & 4) ? ch - 2 : ch + 2);
        else if (ch >= 36 && ch <= 48) center = (uint8_t)(((ch - 36) & 4) ? ch - 2 : ch + 2);
    } else if (bw == 2) {
        if (ch >= 149 && ch <= 161) center = 155;
        else if (ch >= 36 && ch <= 48) center = 42;
    }
    if (center == ch) bw = 0;
    bwOut = bw;
    centerOut = center;
    scoOut = (bw && ch < center) ? 1 : ((bw && ch > center) ? 3 : 0);
}

int WTLWireless::awdlDevInfo(bool enable) {
    uint8_t dev[16] = {};
    dev[0] = AWDL_OM_IDX;
    dev[1] = (awdlTuneMode & 16) ? 0xff : 0;
    put16(dev + 4, 0);                          // DEV_INFO_ACTIVE
    put16(dev + 6, 12);
    dev[8] = enable ? 1 : 0;
    dev[9] = AWDL_BSS_IDX;                      // link_idx
    memcpy(dev + 10, awdlMac, 6);

    uint8_t bss[4 + 32 + 8 + 16 + 8 + 20 + 20 + 16] = {};
    uint8_t rlmCh = (awdlSocialCh > 14) ? awdlSocialCh : ((awdlRocCh > 14) ? awdlRocCh : 149);
    bool is5g = rlmCh > 14;
    bss[0] = AWDL_BSS_IDX;
    uint8_t *b = bss + 4;
    put16(b + 0, 0);                            // UNI_BSS_INFO_BASIC
    put16(b + 2, 32);
    b[4] = enable ? 1 : 0;                      // active
    b[5] = AWDL_OM_IDX;                         // omac_idx
    b[6] = AWDL_OM_IDX;                         // hw_bss_idx
    b[7] = (chip->quirks & MTK_Q_BAND_IDX) ? (is5g ? 1 : 0) : ((awdlTuneMode & 16) ? 0xff : 0);
    put32(b + 8, (awdlStaConnMode >= 2) ? 0x10001u : 0x40004u);   // CONNECTION_INFRA_STA : CONNECTION_IBSS_ADHOC
    b[12] = enable ? ((awdlTuneMode & 4) ? 1 : 0) : 1;   // conn_state: 0 connected so OMAC1 stays active
    b[13] = 1;                                  // wmm_idx
    memcpy(b + 14, kAwdlBssid, 6);
    put16(b + 20, AWDL_BMC_WCID);
    put16(b + 22, 100);                         // bcn_interval
    b[24] = 1;                                  // dtim_period
    b[25] = is5g ? 0x31 : 0x3d;                 // 5G: A | AN | AC (matches infra bssInfo)
    put16(b + 26, AWDL_BMC_WCID);
    put16(b + 28, is5g ? 3 : 1);                // nonht_basic_phy: OFDM (5G) / ERP (2G)
    b[31] = AWDL_BSS_IDX;                       // link_idx

    if (enable) {
        awdlDevRc = uniCmd(UNI_DEV_INFO_UPDATE, dev, sizeof(dev), false, nullptr, 0, nullptr);
        uint8_t *s = b + 32;
        put16(s + 0, 16); put16(s + 2, 8);      // UNI_BSS_INFO_SEC (open, unencrypted)
        s[5] = 1;
        uint8_t *r = s + 8;
        put16(r + 0, 11); put16(r + 2, 16);     // UNI_BSS_INFO_RATE
        put16(r + 6, (1 << 6) | (1 << 8) | (1 << 10));
        r[12] = 0;                              // matches infra bssInfo
        r[13] = RATE_IDX_OFDM6;
        r[14] = RATE_IDX_OFDM6;
        uint8_t *q = r + 16;
        put16(q + 0, 15); put16(q + 2, 8);      // UNI_BSS_INFO_QBSS
        q[4] = 1;
        uint8_t *ml = q + 8;
        put16(ml + 0, 26); put16(ml + 2, 20);   // UNI_BSS_INFO_MLD
        ml[4] = 0xff;
        ml[5] = AWDL_BSS_IDX + 32;
        memcpy(ml + 6, awdlMac, 6);
        ml[12] = 0xff;
        ml[13] = 0xff;
        uint8_t *ifs = ml + 20;
        put16(ifs + 0, 23); put16(ifs + 2, 20); // UNI_BSS_INFO_IFS_TIME (9 us slot time, matches bssInfo)
        ifs[4] = 1;
        put16(ifs + 8, 9);
        uint32_t bssLen = (uint32_t)(ifs + 20 - bss);
        if (!(awdlTuneMode & 32)) {
            uint8_t *rl = ifs + 20;
            uint8_t bw = 0, center = rlmCh, sco = 0;
            if (is5g) awdlChanBw(rlmCh, awdlDataBw, bw, center, sco);
            put16(rl + 0, 2); put16(rl + 2, 16); // UNI_BSS_INFO_RLM
            rl[4] = rlmCh;
            rl[5] = center;
            rl[7] = bw;
            rl[8] = rl[9] = 2;                   // 2x2 streams
            rl[10] = bw ? 4 : 0;
            rl[11] = sco;
            rl[12] = is5g ? 2 : 1;               // band: 5G / 2G
            bssLen = sizeof(bss);
        }
        awdlBssRc = uniCmd(UNI_BSS_INFO_UPDATE, bss, bssLen, false, nullptr, 0, nullptr);
        edca(AWDL_BSS_IDX);
        rmw(WTBL_UPDATE, 0xfff | (1u << 14), AWDL_BMC_WCID | (1u << 14));
        pollMsec(WTBL_UPDATE, 1u << 31, 0, 50, 1);
        {
            uint8_t flt[72] = {};
            put16(flt + 4, 0x0c);                       // UNI_BAND_CONFIG_SET_MAC80211_RX_FILTER (AWDL multicast + probe req)
            put16(flt + 6, 68);
            put32(flt + 12, (1u << 31) | (1u << 1) | (1u << 6) | (1u << 7));
            uniCmd(UNI_BAND_CONFIG, flt, sizeof(flt), false, nullptr, 0, nullptr);
        }
        awdlSetRxFilter(false);
        awdlPromiscOn = false;
        awdlVifUp = enable && (awdlFltRc == 0);
        return awdlFltRc;
    }

    awdlClearPeers(true);
    {
        uint8_t flt[72] = {};
        put16(flt + 4, 0x0c);                           // Restore upstream infra-only RX filter when AWDL shuts down
        put16(flt + 6, 68);
        put32(flt + 12, (1u << 31) | (1u << 6));
        uniCmd(UNI_BAND_CONFIG, flt, sizeof(flt), false, nullptr, 0, nullptr);
    }
    awdlSetRxFilter(false);
    awdlPromiscOn = false;
    awdlBssRc = uniCmd(UNI_BSS_INFO_UPDATE, bss, 4 + 32, false, nullptr, 0, nullptr);
    awdlDevRc = uniCmd(UNI_DEV_INFO_UPDATE, dev, sizeof(dev), false, nullptr, 0, nullptr);
    awdlVifUp = false;
    return awdlFltRc;
}

int WTLWireless::opAwdlSetState(void *core, int enabled, const uint8_t mac[6], uint8_t socialCh) {
    WTLWireless *self = static_cast<WTLWireless *>(core);
    bool on = enabled != 0;
    if (self->stopping || self->quiesced || self->fwDead) {
        if (!on) {
            self->awdlOn = false;
            self->awdlVifUp = false;
            self->awdlRocActive = false;
            self->awdlRocAborting = false;
            self->awdlRocGrantSeen = false;
            self->awdlKeepPmForSwitch = false;
            self->awdlPromiscOn = false;
            self->awdlSnifferOn = false;
            self->awdlPmState = 0;
            self->rxData.skipPartial = false;
            self->rxWa.skipPartial = false;
            self->awdlTxQReset();
            self->awdlDataQReset();
            self->awdlDataStalled = false;
            return 0;
        }
        return -2;
    }
    if (on && mac) memcpy(self->awdlMac, mac, 6);
    if (socialCh && socialCh != self->awdlSocialCh) {
        self->awdlSocialCh = socialCh;
        if (self->awdlVifUp) self->awdlDevDirty = true;
    }
    if (on && socialCh == 6) {
        self->awdlNextDwellAt = self->ticks;
        self->awdlSyncAlignUntil = 0;
        if (self->scanRunning) self->scanCancelWanted = true;
    }
    if (on) {
        if (!self->awdlTxQ) {
            self->awdlTxQ = (AwdlTxItem *)IOMalloc(sizeof(AwdlTxItem) * kAwdlTxQ);
            if (!self->awdlTxQ) {
                IOLog("WTLWireless: failed to allocate awdlTxQ (%zu bytes)\n",
                      sizeof(AwdlTxItem) * kAwdlTxQ);
                self->setProperty("MtkAwdlTxQAllocFail", true);
                return -1;
            }
            self->awdlTxQReset();
        }
        if (!self->awdlDataTxQ) {
            self->awdlDataTxQ = (AwdlDataTxItem *)IOMalloc(sizeof(AwdlDataTxItem) * kAwdlDataTxQ);
            if (!self->awdlDataTxQ) {
                IOLog("WTLWireless: failed to allocate awdlDataTxQ (%zu bytes)\n",
                      sizeof(AwdlDataTxItem) * kAwdlDataTxQ);
                self->setProperty("MtkAwdlDataQAllocFail", true);
                return -1;
            }
            self->awdlDataQReset();
        } else if (!self->awdlDataQInited) {
            self->awdlDataQReset();
        }
        if (!self->awdlTxQInited) self->awdlTxQReset();
        if (!self->awdlVifUp && !self->scanRunning && (self->joinState == 0 || self->joinState == 5))
            self->awdlDevInfo(true);
    } else {
        self->awdlAbortNow(true);
        self->awdlClearPeers(true);
        if (self->awdlVifUp) self->awdlDevInfo(false);
        self->rxData.skipPartial = false;
        self->rxWa.skipPartial = false;
        self->awdlTxQReset();
        self->awdlDataQReset();
        self->awdlDataStalled = false;
        self->awdlSyncConsecAlign = 0;
        self->awdlUnicastActiveUntil = 0;
        self->awdlRxBaStopAll(false);
    }
    self->awdlOn = on;
    return 0;
}

int WTLWireless::opAwdlTxAction(void *core, const uint8_t *frame, uint32_t len, uint8_t channel) {
    WTLWireless *self = static_cast<WTLWireless *>(core);
    if (self->stopping || self->quiesced || self->fwDead || !self->awdlOn || !self->awdlTxQ || !frame || len > sizeof(AwdlTxItem::f)) return -1;
    bool isBa = len >= 28 && frame[24] == 3;
    if (!isBa && len < 40) return -1;
    if ((len >= 40 && frame[24] == 0x7f && frame[30] == 0x03) || !(frame[4] & 1)) {
        self->awdlDataActiveUntil = self->ticks + 2000u;
        if (!self->awdlDataActiveUntil) self->awdlDataActiveUntil = 1u;
        if (self->linkUp && self->joinState == 5 && self->scanRunning && self->scanActiveCh == 0 &&
            !self->scanCancelWanted)
            self->scanCancelWanted = true;
        if (!(frame[4] & 1)) {
            self->noteAwdlPeer(frame + 4, true);
            if (!isBa) {
                self->awdlUnicastActiveUntil = self->ticks + 2000u;
                if (!self->awdlUnicastActiveUntil) self->awdlUnicastActiveUntil = 1u;
            }
        }
        if (!self->awdlRocActive && (int32_t)(self->awdlNextDwellAt - self->ticks) > 40)
            self->awdlNextDwellAt = self->ticks;
    }
    // Coalesce stale periodic broadcast PSFs in-place so they cannot overflow awdlTxQ or evict MIF frames.
    if (!self->awdlTxQInited) self->awdlTxQReset();
    if (!isBa && frame[24] == 0x7f && frame[30] == 0x00 && (frame[4] & 1)) {
        for (uint8_t idx = self->awdlTxTail; idx != self->awdlTxHead; idx = (uint8_t)((idx + 1) & (kAwdlTxQ - 1))) {
            AwdlTxItem &cur = self->awdlTxQ[self->awdlTxIdx[idx]];
            if (cur.ch == channel && cur.len >= 40 && cur.f[24] == 0x7f && cur.f[30] == 0x00 && (cur.f[4] & 1)) {
                cur.len = (uint16_t)len;
                memcpy(cur.f, frame, len);
                return 0;
            }
        }
    }
    uint8_t next = (uint8_t)((self->awdlTxHead + 1) & (kAwdlTxQ - 1));
    if (next == self->awdlTxTail) {
        self->awdlTxQRelease(self->awdlTxIdx[self->awdlTxTail]);
        self->awdlTxTail = (uint8_t)((self->awdlTxTail + 1) & (kAwdlTxQ - 1));
        self->awdlTxDrop++;
    }
    int slot = self->awdlTxQAlloc();
    if (slot < 0) {
        self->awdlTxDrop++;
        return -1;
    }
    AwdlTxItem &item = self->awdlTxQ[slot];
    item.queuedAt = self->ticks;
    item.len = (uint16_t)len;
    item.ch = channel;
    memcpy(item.f, frame, len);
    self->awdlTxIdx[self->awdlTxHead] = (uint8_t)slot;
    self->awdlTxHead = next;
    return 0;
}

int WTLWireless::opAwdlTxData(void *core, const uint8_t *ethFrame, uint32_t len) {
    WTLWireless *self = static_cast<WTLWireless *>(core);
    return self ? self->enqueueAwdlTxData(ethFrame, len, false) : MTK_TX_DROPPED;
}

int WTLWireless::opLlwTxData(void *core, const uint8_t *ethFrame, uint32_t len) {
    WTLWireless *self = static_cast<WTLWireless *>(core);
    return self ? self->enqueueAwdlTxData(ethFrame, len, true) : MTK_TX_DROPPED;
}

int WTLWireless::enqueueAwdlTxData(const uint8_t *ethFrame, uint32_t len, bool snap) {
    if (stopping || quiesced || fwDead || !awdlOn || !awdlDataTxQ || !ethFrame || len < 14 || len > 1514) {
        awdlDataTxDrop++;
        return MTK_TX_DROPPED;
    }
    bool wasEmpty = (awdlDataTxHead == awdlDataTxTail);
    uint16_t next = (uint16_t)((awdlDataTxHead + 1) & (kAwdlDataTxQ - 1));
    if (next == awdlDataTxTail) {
        awdlDataStalled = true;
        return MTK_TX_STALL;
    }
    int slot = awdlDataQAlloc();
    if (slot < 0) {
        awdlDataStalled = true;
        return MTK_TX_STALL;
    }
    AwdlDataTxItem &item = awdlDataTxQ[slot];
    item.queuedAt = ticks;
    item.len = (uint16_t)len;
    item.snap = snap ? 1 : 0;
    memcpy(item.f, ethFrame, len);
    awdlDataTxIdx[awdlDataTxHead] = (uint16_t)slot;
    awdlDataTxHead = next;
    if (snap) awdlLlwLastTxTick = ticks ? ticks : 1u;
    if (!(ethFrame[0] & 1)) {
        noteAwdlPeer(ethFrame, true);
        awdlUnicastActiveUntil = ticks + 4000u;
        if (!awdlUnicastActiveUntil) awdlUnicastActiveUntil = 1u;
    }
    // Boost ROC dwell on all AWDL data TX (including mDNS/NDP discovery) for fast AirDrop connect.
    awdlDataActiveUntil = ticks + 2000u;
    if (!awdlDataActiveUntil) awdlDataActiveUntil = 1u;
    if (!awdlRocActive && (int32_t)(awdlNextDwellAt - ticks) > 40)
        awdlNextDwellAt = ticks;
    if (linkUp && joinState == 5 && scanRunning && scanActiveCh == 0 && !scanCancelWanted)
        scanCancelWanted = true;
    uint16_t qDepth = (uint16_t)((awdlDataTxHead - awdlDataTxTail) & (kAwdlDataTxQ - 1));
    bool canDrainHome = (linkUp && tgtCh > 14 && !awdlRocActive && txInFlight < 96u);
    bool canDrainUnassoc = (!linkUp && awdlRocActive && awdlRocGrantSeen && !awdlRocAborting && awdlRocCh > 14 && txInFlight < 64u);
    if (awdlVifUp && (canDrainHome || canDrainUnassoc) && !scanRunning &&
        !awdlPmState && !deauthPending && awdlFollowPeerCh && !awdlLastSlotGated &&
        ((wasEmpty && ticks != awdlLastDataDrainTick) || qDepth >= 8u)) {
        awdlDrainData();
    }
    return MTK_TX_OK;
}

uint64_t WTLWireless::opAwdlTimeUs(void *) {
    uint64_t t = 0, ns = 0;
    clock_get_uptime(&t);
    absolutetime_to_nanoseconds(t, &ns);
    return ns / 1000ull;
}

void WTLWireless::rxAwdlCheck(const uint8_t *p, uint32_t len, uint32_t rxd1, const uint8_t *f, uint32_t flen) {
    awdlActionRaw++;
    uint8_t logCh = (awdlRocActive || awdlScanRunning) ? awdlRocCh : (linkUp && tgtCh ? tgtCh : awdlSocialCh);
    uint8_t sub = (f[0] >> 4) & 0xf;
    if (sub == 13) {
        snprintf(awdlLastSub13, sizeof(awdlLastSub13),
                 "ch %u fl %u fc %02x%02x a1 %02x:%02x:%02x sa %02x:%02x:%02x bss %02x:%02x:%02x %02x %02x %02x %02x %02x %02x",
                 logCh, flen, f[0], f[1], f[4], f[5], f[6], f[10], f[11], f[12], f[16], f[17], f[18],
                 flen > 24 ? f[24] : 0, flen > 25 ? f[25] : 0, flen > 26 ? f[26] : 0,
                 flen > 27 ? f[27] : 0, flen > 28 ? f[28] : 0, flen > 29 ? f[29] : 0);
        if (flen > 24 && f[24] != 3 && f[24] != 0)
            snprintf(awdlLastNonBa13, sizeof(awdlLastNonBa13), "%s", awdlLastSub13);
    }
    if (flen > 24 && (f[24] == 0x7f || awdlLastActionHex[0] == 0)) {
        uint32_t n = flen - 24;
        if (n > 16) n = 16;
        uint32_t k = 0;
        for (uint32_t i = 0; i < n && k + 3 < sizeof(awdlLastActionHex); i++)
            k += (uint32_t)snprintf(awdlLastActionHex + k, sizeof(awdlLastActionHex) - k, "%s%02x", i ? " " : "", f[24 + i]);
    }
    uint32_t voff = 0;
    for (uint32_t o = 24; o + 5 <= flen && o <= 40; o++) {
        if (f[o] == 0x7f && f[o + 1] == 0x00 && f[o + 2] == 0x17 && f[o + 3] == 0xf2 && f[o + 4] == 0x08) {
            voff = o;
            break;
        }
    }
    if (!voff && flen >= 30 && f[24] == 0x7f) {
        snprintf(awdlVendorHex, sizeof(awdlVendorHex),
                 "sub %u ch %u sa %02x:%02x:%02x:%02x:%02x:%02x %02x %02x %02x %02x %02x %02x",
                 sub, logCh, f[10], f[11], f[12], f[13], f[14], f[15],
                 f[24], f[25], f[26], f[27], f[28], f[29]);
    }
    if (!voff) return;
    snprintf(awdlVendorHex, sizeof(awdlVendorHex),
             "off %u sub %u ch %u sa %02x:%02x:%02x %02x %02x %02x %02x %02x %02x",
             voff, sub, logCh, f[10], f[11], f[12],
             f[voff], f[voff + 1], f[voff + 2], f[voff + 3], f[voff + 4], f[voff + 5]);
    if (!awdlOn || !feRxAction || flen < voff + 16) return;
    if (!memcmp(f + 10, awdlMac, 6)) return;
    if (!awdlPeerRxHex[0]) {
        int k = snprintf(awdlPeerRxHex, sizeof(awdlPeerRxHex), "c%u l%u s%u %02x%02x:",
                         logCh, flen - voff, f[voff + 6], f[10], f[11]);
        for (uint32_t o = voff + 16; o + 3 <= flen && k > 0 && (size_t)k + 8 < sizeof(awdlPeerRxHex);) {
            uint16_t tl = le16(f + o + 1);
            k += snprintf(awdlPeerRxHex + k, sizeof(awdlPeerRxHex) - (size_t)k, " %02x:%u", f[o], tl);
            if (o + 3u + tl > flen) break;
            o += 3u + tl;
        }
    }
    bool hasG2 = false;
    uint32_t g2[4] = {};
    if (rxd1 & (1u << 17)) {
        uint32_t g2off = 32 + ((rxd1 & (1u << 19)) ? 16 : 0) + ((rxd1 & (1u << 16)) ? 16 : 0);
        if (g2off + 16 <= len) {
            for (int i = 0; i < 4; i++) g2[i] = le32(p + g2off + 4 * i);
            hasG2 = g2[0] != 0;
        }
    }
    uint32_t nowUs = (uint32_t)opAwdlTimeUs(this);
    if (hasG2) {
        uint32_t d = nowUs - g2[0];
        if (!awdlG2OffsetValid) {
            awdlG2OffsetUs = d;
            awdlG2WindowMin = d;
            awdlG2WindowCnt = 1;
            awdlG2OffsetValid = true;
        } else {
            int32_t delta = (int32_t)(d - awdlG2OffsetUs);
            if (delta < -50000 || delta > 50000) {
                awdlG2OffsetUs = d;
                awdlG2WindowMin = d;
                awdlG2WindowCnt = 1;
            } else {
                if (delta < 0) awdlG2OffsetUs = d;
                if (awdlG2WindowCnt == 0 || (int32_t)(d - awdlG2WindowMin) < 0) awdlG2WindowMin = d;
                if (++awdlG2WindowCnt >= 32) {
                    awdlG2OffsetUs = awdlG2WindowMin;
                    awdlG2WindowCnt = 0;
                }
            }
        }
    }
    uint32_t phyTx = le32(f + voff + 8);
    uint8_t afType = f[voff + 6];
    uint8_t ch = logCh ? logCh : 6;
    int8_t rssi = rxRssi(p, len, rxd1);
    if (rssi == -127) rssi = -60;
    noteAwdlPeer(f + 10, true, ch, rssi);
    int pIdx = awdlPeerIndex(f + 10);
    if (pIdx >= 0) {
        AwdlPeer &ap = awdlPeers[pIdx];
        if (ch == 149) ap.lastRxCh149Tick = ticks ? ticks : 1u;
        else if (linkUp && tgtCh > 14 && ch == tgtCh) ap.lastRxHomeTick = ticks ? ticks : 1u;
        else if (ch > 14) { ap.lastRxPeerCh = ch; ap.lastRxPeerChTick = ticks ? ticks : 1u; }
        if (flen >= voff + 16) {
            for (uint32_t o = voff + 16; o + 3 <= flen;) {
                uint8_t t = f[o];
                uint16_t tl = le16(f + o + 1);
                if (o + 3u + tl > flen) break;
                const uint8_t *v = f + o + 3;
                if (t == 0x04 && tl >= 33) {
                    uint16_t newTxDown = le16(v + 1);
                    uint8_t newPres = (v[27] >= 1 && v[27] <= 8) ? v[27] : 4;
                    if (ap.schedPres && ((hasG2 && ap.schedG2Valid && g2[0] != ap.schedG2[0]) ||
                                         (!hasG2 && ap.schedRxLocalUs && nowUs > ap.schedRxLocalUs))) {
                        uint32_t slotUs = 16u * newPres * 1024u;
                        uint32_t curRef = hasG2 ? g2[0] : nowUs;
                        uint32_t prevRef = hasG2 ? ap.schedG2[0] : ap.schedRxLocalUs;
                        uint32_t nextB = curRef + (uint32_t)newTxDown * 1024u;
                        uint32_t prevB = prevRef + (uint32_t)ap.schedTxDownTu * 1024u;
                        uint32_t rem = (nextB - prevB) % slotUs;
                        int32_t errUs = rem > (slotUs / 2u) ? (int32_t)rem - (int32_t)slotUs : (int32_t)rem;
                        int32_t absErr = errUs < 0 ? -errUs : errUs;
                        awdlSyncPredSamples++;
                        if (absErr <= 3072) awdlSyncPredHits++;
                        else awdlSyncPredMiss++;
                        awdlSyncJitterSumUs += absErr;
                        if (absErr > awdlSyncJitterMaxUs) awdlSyncJitterMaxUs = absErr;
                    }
                    ap.schedRxTick = ticks;
                    ap.schedRxLocalUs = nowUs;
                    ap.schedPhyTxUs = phyTx;
                    ap.schedType = afType;
                    if (hasG2) {
                        memcpy(ap.schedG2, g2, sizeof(g2));
                        ap.schedG2Valid = true;
                    }
                    ap.schedTxDownTu = newTxDown;
                    ap.schedRemAwTu = le16(v + 15);
                    ap.schedPres = newPres;
                    ap.schedAwSeq = le16(v + 29);
                    if (tl >= 71) {
                        for (uint8_t i = 0; i < 16; i++) ap.schedCh[i] = v[39 + i * 2];
                    }
                } else if (t == 0x12 && tl >= 38) {
                    for (uint8_t i = 0; i < 16; i++) ap.schedCh[i] = v[6 + i * 2];
                } else if (t == 0x07 && tl > 0) {
                    uint8_t n = tl > sizeof(ap.schedHt) ? (uint8_t)sizeof(ap.schedHt) : (uint8_t)tl;
                    if (n != ap.schedHtLen || memcmp(ap.schedHt, v, n) != 0 || !ap.capApplied) {
                        ap.schedHtLen = n;
                        memcpy(ap.schedHt, v, n);
                        if (n >= 7) ap.pendingCap = true;
                    }
                } else if (t == 0x11 && tl > 0) {
                    uint8_t n = tl > sizeof(ap.schedVht) ? (uint8_t)sizeof(ap.schedVht) : (uint8_t)tl;
                    if (n != ap.schedVhtLen || memcmp(ap.schedVht, v, n) != 0 || !ap.capApplied) {
                        ap.schedVhtLen = n;
                        memcpy(ap.schedVht, v, n);
                        if (n >= 12) ap.pendingCap = true;
                    }
                }
                o += 3u + tl;
            }
        }
    }
    if ((afType == 0x03 || (!(f[4] & 1) && !memcmp(f + 4, awdlMac, 6))) &&
        !awdlRocActive && (int32_t)(awdlNextDwellAt - ticks) > 40)
        awdlNextDwellAt = ticks;
    if (!(f[4] & 1) && !memcmp(f + 4, awdlMac, 6)) {
        awdlDataActiveUntil = ticks + 2000u;
        if (!awdlDataActiveUntil) awdlDataActiveUntil = 1u;
    }
    awdlRxCount++;
    feRxAction(fe.ctx, f + 10, f + voff, flen - voff, ch, rssi);
}

void WTLWireless::rxAwdlDataPayload(const uint8_t *da, const uint8_t *sa, const uint8_t *msdu, uint32_t mlen) {
    // Apple Silicon Macs may wrap the 16-byte Apple AWDL LLC frame inside an 8-byte RFC1042 SNAP + 802.3 length header.
    if (mlen >= 24 && memcmp(msdu, kSnap, 6) == 0 &&
        memcmp(msdu + 8, kAwdlLlc, 8) == 0 && msdu[16] == 0x03 && msdu[17] == 0x04) {
        msdu += 8;
        mlen -= 8;
    }
    bool awdlLlc = (mlen >= 16 && memcmp(msdu, kAwdlLlc, 8) == 0 && msdu[8] == 0x03 && msdu[9] == 0x04);
    bool snapLlc = (!awdlLlc && mlen >= 8 && memcmp(msdu, kSnap, 6) == 0);
    if (!awdlLlc && !snapLlc) {
        if (!(da[0] & 1)) {
            awdlRxBadLlc++;
            if (mlen < 8) awdlRxBadShort++;
            else if (memcmp(msdu, kAwdlLlc, 8) != 0) awdlRxBadSnap++;
            else awdlRxBadType++;
            auto fmt = [&](char *dst, size_t cap) {
                int k = snprintf(dst, cap, "sa %02x%02x l %u fx %02x:", sa[4], sa[5], mlen, awdlRxCtxFlags);
                for (uint32_t i = 0; i < mlen && i < 24 && k > 0 && (size_t)k + 4 < cap; i++)
                    k += snprintf(dst + k, cap - (size_t)k, " %02x", msdu[i]);
            };
            if (!awdlBadLlcHex[0]) fmt(awdlBadLlcHex, sizeof(awdlBadLlcHex));
            if (mlen >= 200 && !awdlBadLlcBigHex[0]) fmt(awdlBadLlcBigHex, sizeof(awdlBadLlcBigHex));
        }
        return;
    }
    uint32_t hdrLen = awdlLlc ? 16u : 8u;
    uint32_t payLen = mlen - hdrLen;
    if (payLen > 1500) { awdlRxLongPay++; return; }
    const uint8_t *et = awdlLlc ? (msdu + 14) : (msdu + 6);
    const uint8_t *pay = msdu + hdrLen;
    if (snapLlc) {
        awdlRxSnapOk++;
        awdlLlwLastRxTick = ticks;
        if (et[0] == 0x86 && et[1] == 0xdd && payLen >= 40) {
            uint32_t ip6Want = 40u + (((uint32_t)pay[4] << 8) | pay[5]);
            if (payLen < ip6Want) awdlRxSnapShort++;
            else awdlRxSnapFull++;
            if (!awdlSnapDiagHex[0] || (payLen >= ip6Want && strncmp(awdlSnapDiagHex, "ok ", 3) != 0)) {
                snprintf(awdlSnapDiagHex, sizeof(awdlSnapDiagHex),
                         "%s sa %02x%02x da %02x%02x ml %u pay %u want %u nh %u fx %02x src %02x%02x",
                         (payLen >= ip6Want) ? "ok" : "sh", sa[4], sa[5], da[4], da[5],
                         mlen, payLen, ip6Want, pay[6], awdlRxCtxFlags, pay[8], pay[9]);
            }
        }
    }
    uint8_t curRxCh = (awdlRocActive || awdlScanRunning) ? awdlRocCh : tgtCh;
    if (curRxCh == 149u) awdlDataRx149++;
    else if (curRxCh == 153u) awdlDataRx153++;
    if (!(da[0] & 1)) {
        if (awdlLlc) {
            // Filter host/FW re-queued AWDL unicast duplicates that carry a fresh 802.11 SeqCtrl
            uint16_t aseq = le16(msdu + 10);
            uint32_t h = 2166136261u;
            for (uint32_t i = 14; i < mlen; i++) h = (h ^ msdu[i]) * 16777619u;
            for (int i = 0; i < kAwdlPayDupSlots; i++) {
                const AwdlPayDupSlot &s = awdlPayDupCache[i];
                if (s.used && (uint32_t)(ticks - s.ts) < 1000u && s.seq == aseq && s.mlen == (uint16_t)mlen &&
                    s.hash == h && !memcmp(s.sa, sa, 6)) {
                    awdlDataPayDup++;
                    return;
                }
            }
            AwdlPayDupSlot &dst = awdlPayDupCache[awdlPayDupNext];
            awdlPayDupNext = (awdlPayDupNext + 1) % kAwdlPayDupSlots;
            memcpy(dst.sa, sa, 6);
            dst.seq = aseq;
            dst.mlen = (uint16_t)mlen;
            dst.hash = h;
            dst.ts = ticks;
            dst.used = 1;
        }
        awdlDataActiveUntil = ticks + 2000u;
        if (!awdlDataActiveUntil) awdlDataActiveUntil = 1u;
        awdlUnicastActiveUntil = ticks + 4000u;
        if (!awdlUnicastActiveUntil) awdlUnicastActiveUntil = 1u;
        int pIdx = awdlPeerIndex(sa);
        if (pIdx >= 0) {
            AwdlPeer &ap = awdlPeers[pIdx];
            ap.lastRxDataTick = ticks ? ticks : 1u;
            if (curRxCh == 149) ap.lastRxCh149Tick = ticks ? ticks : 1u;
            else if (linkUp && tgtCh > 14 && curRxCh == tgtCh) ap.lastRxHomeTick = ticks ? ticks : 1u;
            else if (curRxCh > 14) { ap.lastRxPeerCh = curRxCh; ap.lastRxPeerChTick = ticks ? ticks : 1u; }
        }
    }
    uint8_t eth[1514];
    memcpy(eth, da, 6);
    memcpy(eth + 6, sa, 6);
    eth[12] = et[0];
    eth[13] = et[1];
    if (payLen) memcpy(eth + 14, pay, payLen);
    awdlDataRxCount++;
    awdlLastDataRxTick = ticks;
    if (!awdlLastDataHex[0])
        snprintf(awdlLastDataHex, sizeof(awdlLastDataHex),
                 "rx ch %u da %02x:%02x:%02x sa %02x:%02x:%02x et %02x%02x l %u",
                 curRxCh,
                 da[0], da[1], da[2], sa[0], sa[1], sa[2], eth[12], eth[13], 14 + payLen);
    if (feRxAwdlData) feRxAwdlData(fe.ctx, eth, 14 + payLen);
}

void WTLWireless::rxAwdlDeliver(const uint8_t *da, const uint8_t *sa, const uint8_t *payload, uint32_t plen, bool amsdu) {
    if (!amsdu) {
        rxAwdlDataPayload(da, sa, payload, plen);
        return;
    }
    uint32_t o = 0;
    while (o + 14 <= plen) {
        uint32_t slen = ((uint32_t)payload[o + 12] << 8) | payload[o + 13];
        if (slen < 8 || o + 14 + slen > plen) break;
        rxAwdlDataPayload(payload + o, payload + o + 6, payload + o + 14, slen);
        uint32_t step = (14 + slen + 3) & ~3u;
        if (step == 0 || o + step <= o) break;
        o += step;
    }
}

void WTLWireless::rxAwdlDataFrame(const uint8_t *f, uint32_t flen, uint8_t sub) {
    if (memcmp(f + 16, kAwdlBssid, 6) != 0) {
        if (!(f[4] & 1) && !memcmp(f + 4, awdlMac, 6)) awdlRxOtherBss++;
        return;
    }
    if (!(f[4] & 1) && memcmp(f + 4, awdlMac, 6) != 0) return;
    if (!memcmp(f + 10, awdlMac, 6)) return;
    uint32_t h = 24;
    bool amsdu = false;
    if (sub & 8) {
        if (flen < 26) { rxBad++; return; }
        amsdu = (f[24] & 0x80) != 0;
        h += 2;
        if (f[1] & 0x80) h += 4;
    }
    if (flen <= h) return;
    if ((f[1] & 0x04) || (le16(f + 22) & 0x0f)) awdlRxFragFrames++;
    bool uc = !(f[4] & 1);
    uint8_t tid = (sub & 8) ? (f[24] & 0x0f) : 0x10;
    bool wrappedAwdl = (flen >= h + 24 && memcmp(f + h, kSnap, 6) == 0 &&
                        memcmp(f + h + 8, kAwdlLlc, 8) == 0 && f[h + 16] == 0x03 && f[h + 17] == 0x04);
    if (uc && !awdlLlwRxWireHex[0] && !amsdu && !wrappedAwdl && flen >= h + 8 && memcmp(f + h, kSnap, 6) == 0) {
        uint8_t rxChNow = (awdlRocActive || awdlScanRunning) ? awdlRocCh : tgtCh;
        int k = snprintf(awdlLlwRxWireHex, sizeof(awdlLlwRxWireHex), "ch%u fl%u h%u t%u:", rxChNow, flen, h, tid);
        for (uint32_t i = 0; i < flen && i < 36 && k > 0 && (size_t)k + 4 < sizeof(awdlLlwRxWireHex); i++)
            k += snprintf(awdlLlwRxWireHex + k, sizeof(awdlLlwRxWireHex) - (size_t)k, " %02x", f[i]);
        if (flen > h + 8) {
            int k2 = snprintf(awdlLlwRxIpHex, sizeof(awdlLlwRxIpHex), "ip:");
            for (uint32_t i = h + 8; i < flen && i < h + 56 && k2 > 0 && (size_t)k2 + 4 < sizeof(awdlLlwRxIpHex); i++)
                k2 += snprintf(awdlLlwRxIpHex + k2, sizeof(awdlLlwRxIpHex) - (size_t)k2, " %02x", f[i]);
        }
    }
    if (uc && (sub & 8) && (tid == 0 || tid == 7) && awdlRxBaIndex(f + 10, tid) >= 0) {
        awdlRxCtxFlags = (uint8_t)((sub << 4) | (amsdu ? 1u : 0u) | ((f[1] & 0x80) ? 2u : 0u) | 4u);
        if (awdlRxBaReorder(f + 10, tid, le16(f + 22) >> 4, f + 4, f + 10, f + h, flen - h, amsdu))
            return;
    }
    awdlRxCtxFlags = (uint8_t)((sub << 4) | (amsdu ? 1u : 0u) | ((f[1] & 0x80) ? 2u : 0u));
    // IEEE 802.11 10.3.2.13 duplicate filtering for non-BA frames
    if (uc) {
        uint16_t sc = le16(f + 22);
        bool retry = (f[1] & 0x08) != 0;
        int slot = -1;
        for (int i = 0; i < kAwdlDupSlots; i++) {
            if (awdlDupCache[i].used && awdlDupCache[i].tid == tid && !memcmp(awdlDupCache[i].sa, f + 10, 6)) {
                if (retry && awdlDupCache[i].sc == sc) {
                    awdlDataRxDup++;
                    return;
                }
                slot = i;
                break;
            }
        }
        if (slot < 0) {
            slot = awdlDupNext;
            awdlDupNext = (awdlDupNext + 1) % kAwdlDupSlots;
            memcpy(awdlDupCache[slot].sa, f + 10, 6);
            awdlDupCache[slot].tid = tid;
            awdlDupCache[slot].used = 1;
        }
        awdlDupCache[slot].sc = sc;
    }
    rxAwdlDeliver(f + 4, f + 10, f + h, flen - h, amsdu);
}

int WTLWireless::awdlPeerIndex(const uint8_t peerMac[6]) const {
    if (!peerMac) return -1;
    for (int i = 0; i < kAwdlMaxPeers; i++)
        if (awdlPeers[i].used && !memcmp(awdlPeers[i].mac, peerMac, 6)) return i;
    return -1;
}

void WTLWireless::noteAwdlPeer(const uint8_t peerMac[6], bool add, uint8_t ch, int8_t rssi) {
    if (!peerMac || (peerMac[0] & 1) || !(peerMac[0] | peerMac[1] | peerMac[2] | peerMac[3] | peerMac[4] | peerMac[5])) return;
    if (!memcmp(peerMac, awdlMac, 6)) return;
    int idx = awdlPeerIndex(peerMac);
    if (!add) {
        if (idx >= 0) {
            awdlPeers[idx].pendingAdd = false;
            if (awdlPeers[idx].active || awdlPeers[idx].pendingEvict) awdlPeers[idx].pendingDel = true;
            else memset(&awdlPeers[idx], 0, sizeof(awdlPeers[idx]));
        }
        return;
    }
    if (idx < 0) {
        int freeIdx = -1, oldest = 0;
        for (int i = 0; i < kAwdlMaxPeers; i++) {
            if (!awdlPeers[i].used) { freeIdx = i; break; }
            if ((int32_t)(awdlPeers[i].lastSeen - awdlPeers[oldest].lastSeen) < 0) oldest = i;
        }
        idx = (freeIdx >= 0) ? freeIdx : oldest;
        uint8_t evictOldMac[6] = {};
        bool evictDeferred = false, evictOldTxBa = false, evictOldTxBa7 = false;
        if (awdlPeers[idx].used && awdlPeers[idx].pendingEvict) {
            memcpy(evictOldMac, awdlPeers[idx].evictMac, 6);
            evictOldTxBa = awdlPeers[idx].evictTxBa;
            evictOldTxBa7 = awdlPeers[idx].evictTxBa7;
            evictDeferred = true;
        } else if (awdlPeers[idx].used && awdlPeers[idx].active) {
            if (!fwDead && !quiesced && !inDispatch) {
                awdlRxBaDisablePeer(awdlPeers[idx].mac, awdlPeers[idx].wcid, false);
                if (awdlPeers[idx].txBaState == 2)
                    staBaFor(1, awdlPeers[idx].wcid, 1, 0, 0, 0, true, false);
                if (awdlPeers[idx].txBa7State == 2)
                    staBaFor(1, awdlPeers[idx].wcid, 1, 7, 0, 0, true, false);
                awdlStaRec(awdlPeers[idx].wcid, awdlPeers[idx].mac, false);
            } else if (inDispatch) {
                for (int s = 0; s < kAwdlRxBaSlots; s++) {
                    if (awdlRxBa[s].active &&
                        (awdlRxBa[s].wcid == awdlPeers[idx].wcid || !memcmp(awdlRxBa[s].peer, awdlPeers[idx].mac, 6)))
                        awdlRxBaStopSlot(s, false);
                }
                memcpy(evictOldMac, awdlPeers[idx].mac, 6);
                evictOldTxBa = (awdlPeers[idx].txBaState == 2);
                evictOldTxBa7 = (awdlPeers[idx].txBa7State == 2);
                evictDeferred = true;
            }
        }
        memset(&awdlPeers[idx], 0, sizeof(awdlPeers[idx]));
        awdlPeers[idx].used = true;
        awdlPeers[idx].gen = ++awdlPeerGenSeq ? awdlPeerGenSeq : ++awdlPeerGenSeq;
        awdlPeers[idx].wcid = (uint16_t)(kAwdlPeerBaseWcid + idx);
        awdlPeers[idx].staRc = -1;
        memcpy(awdlPeers[idx].mac, peerMac, 6);
        awdlPeers[idx].pendingAdd = true;
        if (evictDeferred) {
            awdlPeers[idx].pendingEvict = true;
            awdlPeers[idx].evictTxBa = evictOldTxBa;
            awdlPeers[idx].evictTxBa7 = evictOldTxBa7;
            memcpy(awdlPeers[idx].evictMac, evictOldMac, 6);
        }
    }
    AwdlPeer &ap = awdlPeers[idx];
    ap.lastSeen = ticks;
    ap.pendingDel = false;
    if (ch) ap.ch = ch;
    if (rssi != -127) ap.rssi = rssi;
    if (!ap.active) ap.pendingAdd = true;
}

void WTLWireless::awdlEnsurePeers() {
    if (!awdlVifUp || fwDead || quiesced || stopping || scanRunning || inDispatch) return;
    for (int i = 0; i < kAwdlMaxPeers; i++) {
        AwdlPeer &ap = awdlPeers[i];
        if (!ap.used) continue;
        if (ap.pendingDel) {
            if (ap.pendingEvict) {
                ap.pendingEvict = false;
                awdlRxBaDisablePeer(ap.evictMac, ap.wcid, false);
                if (ap.evictTxBa) staBaFor(1, ap.wcid, 1, 0, 0, 0, true, false);
                if (ap.evictTxBa7) staBaFor(1, ap.wcid, 1, 7, 0, 0, true, false);
                awdlStaRec(ap.wcid, ap.evictMac, false);
                ap.evictTxBa = ap.evictTxBa7 = false;
            }
            if (ap.active) {
                awdlRxBaDisablePeer(ap.mac, ap.wcid, false);
                if (ap.txBaState == 2)
                    staBaFor(1, ap.wcid, 1, 0, 0, 0, true, false);
                if (ap.txBa7State == 2)
                    staBaFor(1, ap.wcid, 1, 7, 0, 0, true, false);
                awdlStaRec(ap.wcid, ap.mac, false);
            }
            memset(&ap, 0, sizeof(ap));
        } else if (ap.pendingEvict || (ap.pendingAdd && !ap.active) ||
                   (ap.active && ap.pendingCap && (ap.schedHtLen >= 7 || ap.schedVhtLen >= 12))) {
            if (ap.pendingEvict) {
                ap.pendingEvict = false;
                awdlRxBaDisablePeer(ap.evictMac, ap.wcid, false);
                if (ap.evictTxBa) staBaFor(1, ap.wcid, 1, 0, 0, 0, true, false);
                if (ap.evictTxBa7) staBaFor(1, ap.wcid, 1, 7, 0, 0, true, false);
                awdlStaRec(ap.wcid, ap.evictMac, false);
                ap.evictTxBa = ap.evictTxBa7 = false;
            }
            bool newly = !ap.active;
            ap.pendingAdd = false;
            ap.pendingCap = false;
            int rc = awdlStaRec(ap.wcid, ap.mac, true, newly,
                                ap.schedHtLen ? ap.schedHt : nullptr, ap.schedHtLen,
                                ap.schedVhtLen ? ap.schedVht : nullptr, ap.schedVhtLen);
            if (newly) {
                ap.staRc = rc;
                ap.active = (rc == 0);
            }
            if (rc == 0 && ap.schedHtLen >= 7) {
                ap.capApplied = true;
                ap.qosOn = true;
            }
        }
    }
    if (awdlRaFixedDirty) {
        awdlRaFixedDirty = false;
        uint8_t effRa = awdlEffRaFixed();
        for (int i = 0; i < kAwdlMaxPeers; i++) {
            AwdlPeer &ap = awdlPeers[i];
            if (ap.used && ap.active && ap.capApplied)
                awdlRaFixedRc = (int16_t)awdlSendRaFixed(ap.wcid, effRa);
        }
    }
}

void WTLWireless::awdlClearPeers(bool sendRemove) {
    awdlRxBaStopAll(false);
    for (int i = 0; i < kAwdlMaxPeers; i++) {
        AwdlPeer &ap = awdlPeers[i];
        if (!ap.used) continue;
        if (sendRemove && !fwDead && !quiesced && !inDispatch) {
            if (ap.active) {
                staBaFor(1, ap.wcid, 1, 0, 0, 0, false, false);
                staBaFor(1, ap.wcid, 1, 7, 0, 0, false, false);
                if (ap.txBaState == 2) staBaFor(1, ap.wcid, 1, 0, 0, 0, true, false);
                if (ap.txBa7State == 2) staBaFor(1, ap.wcid, 1, 7, 0, 0, true, false);
                awdlStaRec(ap.wcid, ap.mac, false);
            } else if (ap.pendingEvict) {
                staBaFor(1, ap.wcid, 1, 0, 0, 0, false, false);
                staBaFor(1, ap.wcid, 1, 7, 0, 0, false, false);
                if (ap.evictTxBa) staBaFor(1, ap.wcid, 1, 0, 0, 0, true, false);
                if (ap.evictTxBa7) staBaFor(1, ap.wcid, 1, 7, 0, 0, true, false);
                awdlStaRec(ap.wcid, ap.evictMac, false);
            }
        }
        if (sendRemove) {
            memset(&ap, 0, sizeof(ap));
        } else {
            ap.active = false;
            ap.pendingDel = false;
            ap.pendingEvict = false;
            ap.evictTxBa = false;
            ap.evictTxBa7 = false;
            ap.pendingAdd = true;
            ap.pendingCap = (ap.schedHtLen >= 7 || ap.schedVhtLen >= 12);
            ap.capApplied = false;
            ap.qosOn = false;
            ap.txBaState = 0;
            ap.txBaReqs = 0;
            ap.txBaNextTick = 0;
            ap.txBa7State = 0;
            ap.txBa7Reqs = 0;
            ap.txBa7NextTick = 0;
            ap.hasTxsSeq = false;
            ap.hasLlwTxsSeq = false;
            ap.lastTxsSeq = 0;
            ap.lastLlwTxsSeq = 0;
            ap.txUcCount = 0;
            ap.txLlwCount = 0;
            ap.txDataSeen = false;
            ap.txLlwSeen = false;
        }
    }
}

void WTLWireless::awdlTxBaStopAll() {
    if (!awdlVifUp || fwDead) return;
    for (int i = 0; i < kAwdlMaxPeers; i++) {
        AwdlPeer &ap = awdlPeers[i];
        if (ap.used && ap.active && ap.txBaState == 2) {
            staBaFor(1, ap.wcid, 1, 0, 0, 0, true, false);
            ap.txBaState = 0;
            ap.txBaReqs = 0;
        }
        if (ap.used && ap.active && ap.txBa7State == 2) {
            staBaFor(1, ap.wcid, 1, 7, 0, 0, true, false);
            ap.txBa7State = 0;
            ap.txBa7Reqs = 0;
        }
    }
}

void WTLWireless::awdlApplyLevel(uint8_t lvl) {
    if (lvl > 6) lvl = 0;
    awdlLevel = lvl;
    awdlDataRateMode = 0; awdlDataFixedRate = 0; awdlDataOfdmMask = 0; awdlDataHtMcsMask = 0;
    awdlDataBw = 0; awdlDataNss = 0; awdlDataSgi = 0; awdlDataLdpc = 0; awdlDataStbc = 0;
    awdlDataQos = 0; awdlDataTid = 0; awdlDataRetries = 15;
    awdlDataRxBa = true; awdlDataTxBa = false; awdlDataTxAgg = 0;
    awdlTuneTx = 7;
    if (lvl == 1) {
        awdlDataRateMode = 1; awdlDataFixedRate = RATE_IDX_OFDM24;
        awdlDataQos = 1; awdlDataRetries = 6; awdlDataRxBa = false;
    } else if (lvl == 2) {
        awdlDataRateMode = 2; awdlDataOfdmMask = (uint16_t)(0xf0u << 6); awdlDataHtMcsMask = 0x0018u;
        awdlDataNss = 1; awdlDataSgi = 1; awdlDataLdpc = 1; awdlDataStbc = 1;
        awdlDataQos = 2; awdlDataRetries = 7; awdlDataRxBa = false;
    } else if (lvl == 3) {
        awdlDataRateMode = 2; awdlDataOfdmMask = (uint16_t)(0xf0u << 6); awdlDataHtMcsMask = 0x00ffu;
        awdlDataNss = 1; awdlDataSgi = 1; awdlDataLdpc = 1; awdlDataStbc = 1;
        awdlDataQos = 2; awdlDataRetries = 7; awdlDataRxBa = false;
    } else if (lvl == 4) {
        awdlDataRateMode = 2; awdlDataOfdmMask = (uint16_t)(0xf0u << 6); awdlDataHtMcsMask = 0x00ffu;
        awdlDataNss = 1; awdlDataSgi = 1; awdlDataLdpc = 1; awdlDataStbc = 1;
        awdlDataQos = 2; awdlDataRetries = 4; awdlDataRxBa = true;
    } else if (lvl == 5) {
        awdlDataRateMode = 2; awdlDataOfdmMask = (uint16_t)(0xf0u << 6); awdlDataHtMcsMask = 0x00ffu;
        awdlDataNss = 1; awdlDataSgi = 1; awdlDataLdpc = 1; awdlDataStbc = 1;
        awdlDataQos = 2; awdlDataRetries = 4; awdlDataRxBa = true; awdlDataTxBa = true; awdlDataTxAgg = 16; awdlTuneTx = 0;
    } else if (lvl == 6) {
        awdlDataRateMode = 2; awdlDataOfdmMask = (uint16_t)(0xf0u << 6); awdlDataHtMcsMask = 0xffffu;
        awdlDataBw = 2; awdlDataNss = 2; awdlDataQos = 2; awdlDataRetries = 7; awdlDataRxBa = true;
        awdlDataTxBa = true; awdlDataTxAgg = 64; awdlTuneTx = 0;
    }
    if (!awdlDataTxBa) awdlTxBaStopAll();
    if (!awdlDataRxBa && awdlVifUp && !fwDead)
        awdlRxBaDisableAll(true);
}

static bool awdlIsLegacyBasicRate(uint8_t rate) {
    return rate == RATE_IDX_OFDM6 || rate == RATE_IDX_OFDM12 || rate == RATE_IDX_OFDM24;
}

static bool awdlIsControlData(const uint8_t *ethFrame, uint32_t len, bool peerReady, uint32_t txUcCount, uint8_t warmupPkts) {
    if (!ethFrame || len < 14) return true;
    if ((ethFrame[0] & 1) != 0) return true;                          // broadcast / multicast
    if (!peerReady || txUcCount < warmupPkts) return true;              // pre-STA_REC or initial handshake frames
    uint16_t et = (uint16_t)((ethFrame[12] << 8) | ethFrame[13]);
    if (et == 0x0806u) return true;                                     // ARP
    if (et == 0x86ddu && len >= 54) {
        uint8_t nh = ethFrame[14 + 6];
        if (nh == 58) return true;                                      // IPv6 ICMPv6 / NDP
        if (nh == 17 && len >= 58) {
            uint16_t sp = (uint16_t)((ethFrame[54] << 8) | ethFrame[55]);
            uint16_t dp = (uint16_t)((ethFrame[56] << 8) | ethFrame[57]);
            if (sp == 5353u || dp == 5353u) return true;                // mDNS
        }
    } else if (et == 0x0800u && len >= 34) {
        uint8_t ihl = (uint8_t)((ethFrame[14] & 0x0fu) * 4u);
        if (ihl >= 20 && ethFrame[14 + 9] == 17 && len >= (uint32_t)(14 + ihl + 4)) {
            uint32_t u = 14u + ihl;
            uint16_t sp = (uint16_t)((ethFrame[u] << 8) | ethFrame[u + 1]);
            uint16_t dp = (uint16_t)((ethFrame[u + 2] << 8) | ethFrame[u + 3]);
            if (sp == 5353u || dp == 5353u) return true;                // mDNS
        }
    }
    return false;
}

static void awdlTxParams(uint8_t mode, bool data, bool mc, uint16_t peerWcid, uint16_t &wcid, uint8_t &ownMac, uint8_t &qIdx, uint8_t &rate) {
    uint8_t fixed = data ? (mc ? RATE_IDX_OFDM12 : RATE_IDX_OFDM24) : RATE_IDX_OFDM6;
    if (mode == 1) { wcid = BMC_WCID; ownMac = 0; qIdx = 0x10; rate = fixed; }
    else if (mode == 2) { wcid = AWDL_BMC_WCID; ownMac = AWDL_OM_IDX; qIdx = 0x10; rate = fixed; }
    else if (mode == 3) { wcid = AWDL_BMC_WCID; ownMac = AWDL_OM_IDX; qIdx = 0x10; rate = 0; }
    else if (mode == 4) { wcid = (!mc && peerWcid) ? peerWcid : AWDL_BMC_WCID; ownMac = AWDL_OM_IDX; qIdx = (data && !mc) ? LMAC_AC_BE : 0x10; rate = data ? (mc ? RATE_IDX_OFDM12 : (peerWcid ? RATE_IDX_OFDM54 : RATE_IDX_OFDM24)) : RATE_IDX_OFDM6; }
    else if (mode == 5) { wcid = AWDL_BMC_WCID; ownMac = AWDL_OM_IDX; qIdx = LMAC_AC_BE; rate = fixed; }
    else if (mode == 6) { wcid = (!mc && peerWcid) ? peerWcid : AWDL_BMC_WCID; ownMac = AWDL_OM_IDX; qIdx = LMAC_AC_BE; rate = (!mc && peerWcid) ? 0 : fixed; }
    else if (!data) { wcid = (!mc && peerWcid) ? peerWcid : AWDL_BMC_WCID; ownMac = AWDL_OM_IDX; qIdx = 0x10; rate = RATE_IDX_OFDM6; }
    else if (mc) { wcid = AWDL_BMC_WCID; ownMac = AWDL_OM_IDX; qIdx = 0x10; rate = RATE_IDX_OFDM6; }
    else if (peerWcid) { wcid = peerWcid; ownMac = AWDL_OM_IDX; qIdx = LMAC_AC_BE; rate = 0; }
    else { wcid = AWDL_BMC_WCID; ownMac = AWDL_OM_IDX; qIdx = LMAC_AC_BE; rate = RATE_IDX_OFDM24; }
}

bool WTLWireless::txAwdlDataFrame(const uint8_t *ethFrame, uint32_t len, bool snap) {
    if (!ethFrame || len < 14 || len > 1514) return false;
    uint32_t payLen = len - 14;
    bool mc = (ethFrame[0] & 1) != 0;
    int pIdx = !mc ? awdlPeerIndex(ethFrame) : -1;
    bool peerReadyPre = (pIdx >= 0 && awdlPeers[pIdx].active && awdlPeers[pIdx].staRc == 0);
    bool onHome5g = (!awdlRocActive && !awdlScanRunning && linkUp && tgtCh > 14u && !awdlPmState);
    bool onUnassoc5g = (!linkUp && awdlRocActive && awdlRocGrantSeen && !awdlRocAborting && awdlRocCh > 14u && !scanRunning && !awdlPmState);
    uint32_t cap = awdlTxInflightCap >= 8 ? awdlTxInflightCap : 32u;
    bool txBaOk = peerReadyPre && (snap ? (awdlPeers[pIdx].txBa7State == 2) : (awdlPeers[pIdx].txBaState == 2));
    if (!mc && txBaOk && awdlTxInflightCap == 32u) {
        if (onHome5g) cap = 96u;
        else if (onUnassoc5g) cap = 64u;
    }
    uint32_t maxInFlight = (!mc && txBaOk && cap > 32u) ? (cap <= txCapBa ? cap : txCapBa) : (cap < 32u ? cap : 32u);
    if (txInFlight >= maxInFlight || !txSlotReady(false, maxInFlight)) return false;
    if (!mc) noteAwdlPeer(ethFrame, true);
    pIdx = !mc ? awdlPeerIndex(ethFrame) : -1;
    bool peerReady = (pIdx >= 0 && awdlPeers[pIdx].active && awdlPeers[pIdx].staRc == 0);
    uint16_t pWcid = peerReady ? awdlPeers[pIdx].wcid : 0;
    bool ctrl = (!snap || !peerReady || !awdlPeers[pIdx].qosOn) &&
                awdlIsControlData(ethFrame, len, peerReady, pIdx >= 0 ? awdlPeers[pIdx].txUcCount : 0, awdlCtrlWarmupPkts);
    bool qos = false;
    if (!ctrl && peerReady) {
        if (awdlDataQos == 1) qos = false;
        else if (awdlDataQos == 2) qos = true;
        else qos = (awdlTuneTx != 8) && (awdlPeers[pIdx].qosOn || awdlTuneTx == 6);
    }
    if (!mc && peerReady) {
        awdlPeers[pIdx].txUcCount++;
        if (snap) {
            awdlPeers[pIdx].txLlwCount++;
            if (qos) awdlPeers[pIdx].txLlwSeen = true;
        } else if (qos) {
            awdlPeers[pIdx].txDataSeen = true;
        }
    }
    uint16_t wcid = mc ? AWDL_BMC_WCID : (pWcid ? pWcid : AWDL_BMC_WCID);
    uint8_t ownMac = AWDL_OM_IDX, qIdx = 0x10, rate = RATE_IDX_OFDM6, retries = 15, tid = 0;
    bool mcastTx = mc;
    if (ctrl) {
        qIdx = 0x10; rate = RATE_IDX_OFDM6; retries = 15; qos = false; tid = 0;
        if (qIdx != 0x10 || !awdlIsLegacyBasicRate(rate) || retries != 15 || qos || (mc && !mcastTx)) {
            awdlCtrlViolation++;
            IOLog("WTLWireless: MtkAwdlCtrlViolation data q=%x r=%u ret=%u qos=%u (#%u)\n",
                  qIdx, rate, retries, qos ? 1u : 0u, awdlCtrlViolation);
            setNum("MtkAwdlCtrlViolation", awdlCtrlViolation);
            qIdx = 0x10; rate = RATE_IDX_OFDM6; retries = 15; qos = false; tid = 0;
        }
    } else {
        if (awdlTuneTx != 7 && awdlTuneTx != 8) {
            awdlTxParams(awdlTuneTx, true, false, pWcid, wcid, ownMac, qIdx, rate);
            if (awdlDataRateMode == 1 && awdlDataFixedRate && peerReady) rate = awdlDataFixedRate;
        } else {
            wcid = pWcid; ownMac = AWDL_OM_IDX; qIdx = snap ? LMAC_AC_VO : LMAC_AC_BE;
            rate = (awdlDataRateMode == 1 && awdlDataFixedRate) ? awdlDataFixedRate : 0;
        }
        if (snap && qos && peerReady) qIdx = LMAC_AC_VO;
        tid = qos ? (snap ? 7u : (awdlDataTid & 7u)) : 0;
        retries = awdlEffDataRetries();
    }
    uint32_t macHdrLen = qos ? 26u : 24u;
    uint32_t llcLen = snap ? 8u : 16u;
    uint32_t flen = macHdrLen + llcLen + payLen;
    if (flen + 128 > txData.bufSize) return false;
    uint8_t *f = txData.bufs.va + txData.head * txData.bufSize + 128;
    f[0] = qos ? 0x88 : 0x08;                   // 802.11 QoS Data / Data (ToDS=0, FromDS=0)
    f[1] = 0x00;
    f[2] = f[3] = 0;
    memcpy(f + 4, ethFrame, 6);                 // A1 = DA
    memcpy(f + 10, awdlMac, 6);                 // A2 = SA
    memcpy(f + 16, kAwdlBssid, 6);              // A3 = 00:25:00:ff:94:73
    put16(f + 22, awdlSeqZero ? 0 : (uint16_t)((awdlData80211Seq++ & 0x0fffu) << 4));
    if (qos) { put16(f + 24, tid); }
    if (snap) {
        memcpy(f + macHdrLen, kSnap, 6);        // aa aa 03 00 00 00 (LLW RFC 1042)
    } else {
        memcpy(f + macHdrLen, kAwdlLlc, 8);     // aa aa 03 00 17 f2 08 00
        f[macHdrLen + 8] = 0x03; f[macHdrLen + 9] = 0x04;     // AWDL_DATA_HEAD = 0x0403
        put16(f + macHdrLen + 10, awdlDataSeq++);             // seq
        f[macHdrLen + 12] = 0x00; f[macHdrLen + 13] = 0x00;   // AWDL_DATA_PAD
    }
    f[macHdrLen + llcLen - 2] = ethFrame[12];
    f[macHdrLen + llcLen - 1] = ethFrame[13];
    if (payLen) memcpy(f + macHdrLen + llcLen, ethFrame + 14, payLen);
    bool wantTxs = snap
        ? ((!mc && peerReady) ? (!awdlPeers[pIdx].hasLlwTxsSeq || awdlPeers[pIdx].txLlwCount <= 8u || (awdlPeers[pIdx].txLlwCount & 31u) == 0)
                              : true)
        : ((!mc && peerReady) ? (!awdlPeers[pIdx].hasTxsSeq || (awdlPeers[pIdx].txUcCount & 127) == 0)
                              : (awdlDataTxCount < 32 || (awdlDataTxCount & 3) == 0));
    uint8_t curTxCh = (awdlRocActive || awdlScanRunning) ? awdlRocCh : (linkUp && tgtCh ? tgtCh : awdlSocialCh);
    fillAwdlTxsSlotMeta(txData.head, mc, pIdx, curTxCh);
    uint8_t txBw = (!ctrl && !mc && rate && awdlDataBw <= 2) ? awdlDataBw : 0;
    if (snap && curTxCh == 149u) txBw = 0; // keep ch 149 LLW on 20MHz so adjacent ch 153 interference stays out; AirDrop (!snap) keeps awdlDataBw
    if (snap && !awdlLlwTxWireHex[0]) {
        int k = snprintf(awdlLlwTxWireHex, sizeof(awdlLlwTxWireHex),
                         "w%u q%x r%u qos%u c%u ch%u fl%u:",
                         wcid, qIdx, rate, qos ? 1u : 0u, ctrl ? 1u : 0u, curTxCh, flen);
        for (uint32_t i = 0; i < flen && i < 36 && k > 0 && (size_t)k + 4 < sizeof(awdlLlwTxWireHex); i++)
            k += snprintf(awdlLlwTxWireHex + k, sizeof(awdlLlwTxWireHex) - (size_t)k, " %02x", f[i]);
        uint32_t ipOff = macHdrLen + 8u;
        if (flen > ipOff) {
            int k2 = snprintf(awdlLlwTxIpHex, sizeof(awdlLlwTxIpHex), "ip:");
            for (uint32_t i = ipOff; i < flen && i < ipOff + 52u && k2 > 0 && (size_t)k2 + 4 < sizeof(awdlLlwTxIpHex); i++)
                k2 += snprintf(awdlLlwTxIpHex + k2, sizeof(awdlLlwTxIpHex) - (size_t)k2, " %02x", f[i]);
        }
    }
    txQueue(flen, qIdx, 2 /* data */, qos ? 8 : 0, rate, mcastTx, wantTxs, macHdrLen, tid, false, wcid, ownMac, retries, snap ? 5 : 4, txBw);
    awdlDataTxCount++;
    return true;
}

void WTLWireless::fillAwdlTxsSlotMeta(uint16_t qSlot, bool mc, int pIdx, uint8_t curTxCh) {
    bool peer149Now = (curTxCh == 149) || (awdlFollowPeerCh && linkUp && curTxCh == tgtCh);
    bool next149Now = true;
    uint16_t remMsNow = 65u;
    if (!mc && pIdx >= 0 && (uint32_t)(ticks - awdlPeers[pIdx].schedRxTick) <= 2500u) {
        uint8_t sl = 0; uint32_t inUs = 0, remUs = 0;
        if (awdlPeerSlotAt(pIdx, awdlG2NowUs(), sl, inUs, remUs)) {
            uint8_t matchCh = (awdlFollowPeerCh && curTxCh) ? curTxCh : 149u;
            peer149Now = (awdlPeers[pIdx].schedCh[sl] == matchCh);
            next149Now = (awdlPeers[pIdx].schedCh[(sl + 1u) & 15u] == matchCh);
            remMsNow = (uint16_t)(remUs / 1000u);
        }
    }
    txBusyPeer149[qSlot] = peer149Now;
    txBusyEnqNext149[qSlot] = next149Now;
    txBusyPeerIdx[qSlot] = (!mc && pIdx >= 0 && pIdx < kAwdlMaxPeers) ? (int8_t)pIdx : (int8_t)-1;
    txBusyPeerGen[qSlot] = (!mc && pIdx >= 0 && pIdx < kAwdlMaxPeers) ? awdlPeers[pIdx].gen : 0u;
    txBusyEnqRemMs[qSlot] = remMsNow;
    txBusyEnqInF[qSlot] = (uint8_t)(txInFlight < 255u ? txInFlight : 255u);
    txBusyEnqRocId[qSlot] = awdlRocCount;
    txBusyEnqRocAge[qSlot] = awdlRocGrantSeen ? (uint32_t)(ticks - awdlRocStartAt) : 0u;
    txBusyEnqRoc[qSlot] = awdlRocActive;
    txBusyEnqCh[qSlot] = curTxCh;
}

bool WTLWireless::txAwdlFrame(const uint8_t *frame, uint32_t len) {
    if (!frame || len > sizeof(AwdlTxItem::f) || txInFlight >= 32 || !txSlotReady(false)) return false;
    bool isBa = len >= 28 && frame[24] == 3;
    if (!isBa && len < 40) return false;
    uint8_t *dst = txData.bufs.va + txData.head * txData.bufSize + 128;
    memcpy(dst, frame, len);
    uint8_t curCh = (awdlRocActive || awdlScanRunning) ? awdlRocCh : (linkUp && tgtCh ? tgtCh : awdlSocialCh);
    if (len >= 40 && dst[24] == 0x7f && dst[25] == 0x00 && dst[26] == 0x17 && dst[27] == 0xf2 && dst[28] == 0x08) {
        uint32_t nowUs = (uint32_t)opAwdlTimeUs(this);
        put32(dst + 32, nowUs);
        put32(dst + 36, nowUs - 50);
        if (dst[30] == 0x00 && len >= 76 && dst[40] == 0x04 && le16(dst + 41) >= 33) {
            uint8_t pres = (dst[70] >= 1 && dst[70] <= 8) ? dst[70] : 4;
            uint32_t nowTu = nowUs >> 10;
            uint32_t eawTu = 16u * pres;
            uint16_t txDown = (uint16_t)(eawTu - (nowTu % eawTu));
            uint16_t remAw = txDown > (eawTu - 16u) ? (uint16_t)(txDown - (eawTu - 16u)) : 0;
            uint16_t curAw = (uint16_t)(nowTu / 16u);
            put16(dst + 44, txDown);
            put16(dst + 58, remAw);
            put16(dst + 72, curAw);
            put16(dst + 74, curAw);
            if (curCh && le16(dst + 41) == 73 && len >= 184) {
                uint8_t seqCh = (curCh <= 14 && awdlSocialCh > 14) ? awdlSocialCh : curCh;
                bool all5g = true;
                uint8_t first5g = 0, distinct5g = 0;
                for (uint32_t i = 0; i < 16; i++) {
                    uint8_t c = dst[82 + i * 2];
                    if (c <= 14) { all5g = false; break; }
                    if (!first5g) { first5g = c; distinct5g = 1; }
                    else if (c != first5g) distinct5g = 2;
                }
                if (awdlFollowPeerCh && all5g && distinct5g >= 2) {
                    awdlRtgUntil = ticks + 1500u;
                    if (!awdlRtgUntil) awdlRtgUntil = 1u;
                    for (uint32_t i = 0; i < 16; i++) awdlHostRtgCh[i] = dst[82 + i * 2];
                    uint8_t nextSlotCh = awdlHostRtgCh[((curAw / pres) + 1u) & 15u];
                    dst[43] = nextSlotCh > 14 ? nextSlotCh : seqCh;
                    dst[46] = (awdlSocialCh > 14) ? awdlSocialCh : 149u;
                } else {
                    uint8_t op = seqCh <= 14 ? 0x51 : 0x80;
                    dst[43] = seqCh;                // next AW channel
                    dst[46] = seqCh;                // master channel
                    for (uint32_t i = 0; i < 16; i++) {
                        dst[82 + i * 2] = seqCh;
                        dst[82 + i * 2 + 1] = op;
                    }
                    if (dst[140] == 0x12 && le16(dst + 141) == 41) {
                        for (uint32_t i = 0; i < 16; i++) {
                            dst[149 + i * 2] = seqCh;
                            dst[149 + i * 2 + 1] = op;
                        }
                    }
                }
            }
        }
    }
    bool mc = (dst[4] & 1) != 0;
    int pIdx = !mc ? awdlPeerIndex(dst + 4) : -1;
    uint16_t pWcid = (pIdx >= 0 && awdlPeers[pIdx].active && awdlPeers[pIdx].staRc == 0) ? awdlPeers[pIdx].wcid : 0;
    uint16_t wcid = (!mc && pWcid) ? pWcid : AWDL_BMC_WCID;
    uint8_t ownMac = AWDL_OM_IDX, qIdx = 0x10, rate = RATE_IDX_OFDM6, retries = 15;
    if (isBa) {
        qIdx = LMAC_AC_BE; rate = RATE_IDX_OFDM6;
    } else if (qIdx != 0x10 || !awdlIsLegacyBasicRate(rate) || retries != 15) {
        awdlCtrlViolation++;
        IOLog("WTLWireless: MtkAwdlCtrlViolation mgmt q=%x r=%u ret=%u (#%u)\n", qIdx, rate, retries, awdlCtrlViolation);
        setNum("MtkAwdlCtrlViolation", awdlCtrlViolation);
        qIdx = 0x10; rate = RATE_IDX_OFDM6; retries = 15;
    }
    if (!awdlLastTxHex[0] || curCh == 149)
        snprintf(awdlLastTxHex, sizeof(awdlLastTxHex),
                 "ch %u fl %u w%u o%u q%x r%u t4:%u %02x%02x %02x%02x%02x",
                 curCh, len, wcid, ownMac, qIdx, rate,
                 len >= 43 ? le16(dst + 41) : 0, dst[24], dst[30],
                 len >= 67 ? dst[64] : 0, len >= 67 ? dst[65] : 0, len >= 67 ? dst[66] : 0);
    bool trackAf = !isBa && !mc && len >= 40 && dst[24] == 0x7f && dst[30] == 0x03;
    bool wantTxs = (isBa || trackAf) ? true : ((awdlTxCount & 7) == 0);
    uint8_t tid = (isBa && dst[25] == 0) ? 2 : 0;
    txBusyAwdlAf[txData.head] = trackAf;
    if (trackAf) memcpy(txBusyAwdlAfPeer[txData.head], dst + 4, 6);
    fillAwdlTxsSlotMeta(txData.head, mc, pIdx, curCh);
    txQueue(len, qIdx, 0 /* mgmt */, 13 /* action */, rate, mc,
            wantTxs, 24, tid, false, wcid, ownMac, retries, 3);
    awdlTxCount++;
    return true;
}

int WTLWireless::awdlRoc(bool acquire, uint8_t ch, uint32_t dwellMs) {
    uint8_t req[4 + 24] = {};
    uint8_t *t = req + 4;
    if (acquire) {
        awdlRocGrant = false;
        awdlRocStatus = 0xff;
        awdlRocTok = (uint8_t)(0x80u | ((awdlRocTok + 1) & 0x7fu));
        uint8_t bw = 0, center = ch, sco = 0;
        if (awdlRocBwEn && ch != 149u && !(awdlTuneMode & 32)) awdlChanBw(ch, awdlDataBw, bw, center, sco);
        put16(t, 0);                            // UNI_ROC_ACQUIRE
        put16(t + 2, 24);
        t[4] = 0;                               // BSS_IDX 0 (matches Linux mt7925_remain_on_channel)
        t[5] = awdlRocTok;
        t[6] = ch;
        t[7] = sco;
        t[8] = ch > 14 ? 2 : 1;
        t[9] = bw;
        t[10] = center;
        t[12] = bw;
        t[13] = center;
        t[15] = ((awdlTuneMode & 3) == 2) ? 0 : 1; // reqtype 1 = MT7925_ROC_REQ_ROC, 2 = tune mode reqtype 0
        put32(t + 16, dwellMs);
        t[20] = 0xff;
        return uniCmd(UNI_ROC, req, sizeof(req), false, nullptr, 0, nullptr);
    }
    put16(t, 1);                                // UNI_ROC_ABORT
    put16(t + 2, 12);
    t[4] = 0;
    t[5] = awdlRocTok;
    t[6] = 0xff;
    return uniCmd(UNI_ROC, req, 4 + 12, false, nullptr, 0, nullptr);
}

void WTLWireless::awdlAbortNow(bool sendAbort) {
    if (!fwDead && (awdlPromiscOn || awdlSnifferOn)) {
        awdlSetRxFilter(false);
        awdlPromiscOn = false;
    }
    if (awdlRocActive && sendAbort && !fwDead && !awdlRocAborting)
        awdlAbRc = awdlRoc(false, awdlRocCh, 0);
    awdlKeepPmForSwitch = false;
    if (!awdlRocActive) return;
    awdlRocActive = false;
    awdlRocAborting = false;
    awdlRocGrantSeen = false;
    if (txStalled && fe.tx_space && fe.ctx) {
        txStalled = false;
        fe.tx_space(fe.ctx);
    }
}

int WTLWireless::awdlScanStart(uint8_t ch) {
    static uint8_t sc[4 + 20 + 368 + 16 + 136 + 12];
    bzero(sc, sizeof(sc));
    scanSeq = (uint8_t)((scanSeq % 0x7f) + 1);
    uint8_t *w = sc;
    w[0] = (uint8_t)(0x80 | scanSeq);
    awdlScanActiveSeq = w[0];
    w += 4;
    put16(w, 1); put16(w + 2, 20);                // UNI_SCAN_REQ
    w[4] = 0;                                     // passive
    w[5] = 0;                                     // 0 probe requests
    w[6] = 1u << 5;                               // SCAN_FUNC_SPLIT_SCAN
    put16(w + 8, 120);                            // channel_min_dwell_time
    put16(w + 10, 150);                           // channel_dwell_time
    w += 20;
    put16(w, 10); put16(w + 2, 368);              // UNI_SCAN_SSID
    w[4] = 0;
    w += 368;
    put16(w, 11); put16(w + 2, 16);               // UNI_SCAN_BSSID
    memset(w + 4, 0xff, 6);
    w += 16;
    put16(w, 12); put16(w + 2, 136);              // UNI_SCAN_CHANNEL
    w[4] = 4;                                     // specified channels
    w[5] = 1;                                     // 1 channel
    w[8] = ch > 14 ? 2 : 1;
    w[9] = ch;
    w += 136;
    put16(w, 14); put16(w + 2, 12);               // UNI_SCAN_MISC
    awdlScanDone = false;
    return uniCmd(0x16 /* UNI_SCAN_REQ */, sc, sizeof(sc), false, nullptr, 0, nullptr);
}

uint32_t WTLWireless::awdlG2NowUs() const {
    return (uint32_t)opAwdlTimeUs(nullptr) - awdlG2OffsetUs;
}

bool WTLWireless::awdlPeerSlotAt(int pIdx, uint32_t g2Us, uint8_t &slotOut, uint32_t &intoUs, uint32_t &remUs) const {
    if (pIdx < 0 || pIdx >= kAwdlMaxPeers) return false;
    const AwdlPeer &ap = awdlPeers[pIdx];
    if (!ap.used || !ap.active || !ap.schedPres || !ap.schedG2Valid || !awdlG2OffsetValid) return false;
    if ((uint32_t)(ticks - ap.schedRxTick) > 15000u) return false;
    uint32_t slotUs = 16u * ap.schedPres * 1024u;
    uint32_t elapsed = g2Us - ap.schedG2[0];
    if (elapsed > 15000000u) return false;
    uint32_t toRefEnd = (uint32_t)ap.schedTxDownTu * 1024u;
    uint32_t baseSlot = ap.schedAwSeq / ap.schedPres;
    if (elapsed < toRefEnd) {
        slotOut = (uint8_t)(baseSlot & 15u);
        remUs = toRefEnd - elapsed;
        intoUs = remUs <= slotUs ? (slotUs - remUs) : 0u;
    } else {
        uint32_t after = elapsed - toRefEnd;
        uint32_t adv = 1u + (after / slotUs);
        slotOut = (uint8_t)((baseSlot + adv) & 15u);
        intoUs = after % slotUs;
        remUs = slotUs - intoUs;
    }
    return true;
}

bool WTLWireless::awdlPeerHasCh(int pIdx, uint8_t targetCh) const {
    if (pIdx < 0 || pIdx >= kAwdlMaxPeers || !targetCh) return false;
    const AwdlPeer &ap = awdlPeers[pIdx];
    if (!ap.used || !ap.active || !ap.schedPres || !ap.schedG2Valid) return false;
    if ((uint32_t)(ticks - ap.schedRxTick) > 15000u) return false;
    for (uint8_t s = 0; s < 16; s++)
        if (ap.schedCh[s] == targetCh) return true;
    return false;
}

bool WTLWireless::awdlPeerAllCh(int pIdx, uint8_t targetCh) const {
    if (pIdx < 0 || pIdx >= kAwdlMaxPeers || !targetCh) return false;
    const AwdlPeer &ap = awdlPeers[pIdx];
    if (!ap.used || !ap.active || !ap.schedPres || !ap.schedG2Valid) return false;
    for (uint8_t s = 0; s < 16; s++)
        if (ap.schedCh[s] != targetCh) return false;
    return true;
}

bool WTLWireless::awdlPeerNextCh(int pIdx, uint32_t g2Us, uint8_t targetCh, uint32_t &waitUsOut, uint32_t &spanUsOut, uint32_t capMsOverride) const {
    uint8_t slot = 0;
    uint32_t intoUs = 0, remUs = 0;
    if (!targetCh || !awdlPeerSlotAt(pIdx, g2Us, slot, intoUs, remUs)) return false;
    const AwdlPeer &ap = awdlPeers[pIdx];
    uint32_t slotUs = 16u * ap.schedPres * 1024u;
    uint32_t capMs = capMsOverride ? capMsOverride : (awdlRocDwellCapMs ? (uint32_t)awdlRocDwellCapMs : 128u);
    uint32_t capUs = capMs * 1000u;
    uint8_t maxK = (capMs > 320u) ? 10u : (awdlRocDwellCapMs ? 8u : 3u);
    bool nextMatches = ap.schedCh[(slot + 1u) & 15u] == targetCh;
    if (ap.schedCh[slot] == targetCh && (remUs >= 4000u || (nextMatches && remUs >= 2000u))) {
        waitUsOut = 0;
        uint32_t span = remUs;
        for (uint8_t k = 1; k < maxK && ap.schedCh[(slot + k) & 15u] == targetCh; k++) span += slotUs;
        spanUsOut = span > capUs ? capUs : span;
        return true;
    }
    for (uint8_t k = 1; k < 16; k++) {
        uint8_t s = (uint8_t)((slot + k) & 15u);
        if (ap.schedCh[s] != targetCh) continue;
        waitUsOut = remUs + (uint32_t)(k - 1) * slotUs;
        uint32_t span = slotUs;
        for (uint8_t m = 1; m < maxK && ap.schedCh[(s + m) & 15u] == targetCh; m++) span += slotUs;
        spanUsOut = span > capUs ? capUs : span;
        return true;
    }
    return false;
}

bool WTLWireless::awdlBestSyncCh149(uint32_t g2Us, uint32_t &waitUsOut, uint32_t &spanUsOut, uint32_t *intoUsOut,
                                    uint32_t maxPeakWaitUs) const {
    bool hasActive = false, hasStrong = false;
    for (int i = 0; i < kAwdlMaxPeers; i++) {
        const AwdlPeer &ap = awdlPeers[i];
        if (!ap.used || !ap.active || !ap.schedPres || !ap.schedG2Valid) continue;
        if ((uint32_t)(ticks - ap.schedRxTick) > 15000u) continue;
        if (ap.lastRxCh149Tick != 0 && (uint32_t)(ticks - ap.lastRxCh149Tick) <= 8000u) hasActive = true;
        if (ap.rssi >= -66) hasStrong = true;
    }
    int8_t minRssi = (!hasActive && hasStrong) ? -66 : -127;
    auto peerEligible = [&](const AwdlPeer &ap) {
        if (!ap.used || !ap.active || ap.rssi < minRssi) return false;
        if ((uint32_t)(ticks - ap.schedRxTick) > 15000u) return false;
        bool recent149 = ap.lastRxCh149Tick != 0 && (uint32_t)(ticks - ap.lastRxCh149Tick) <= 8000u;
        if (hasActive && !recent149 && ap.rssi < -66) return false;
        return true;
    };
    uint32_t eligibleCount = 0, nowHits = 0, nowSpan = 0, nowInto = 0xffffffffu;
    for (int i = 0; i < kAwdlMaxPeers; i++) {
        const AwdlPeer &ap = awdlPeers[i];
        if (!peerEligible(ap)) continue;
        if (awdlPeerHasCh(i, 149u)) eligibleCount++;
        uint8_t sSelf = 0;
        uint32_t iSelf = 0, rSelf = 0;
        if (!awdlPeerSlotAt(i, g2Us, sSelf, iSelf, rSelf)) continue;
        if (ap.schedCh[sSelf] != 149 || rSelf < 10000u) continue;
        nowHits++;
        if (iSelf < nowInto) nowInto = iSelf;
        if (rSelf > nowSpan) nowSpan = rSelf;
    }
    if (!nowHits) nowInto = 0;
    uint32_t bestHits = nowHits, bestWait = nowHits ? 0u : 0xffffffffu, bestSpan = nowSpan, bestInto = nowInto;
    if (nowHits == 0 || (maxPeakWaitUs > 0u && nowHits < eligibleCount)) {
        uint32_t maxDeferUs = (nowHits == 0) ? 550000u : maxPeakWaitUs;
        for (int i = 0; i < kAwdlMaxPeers; i++) {
            const AwdlPeer &ap = awdlPeers[i];
            if (!peerEligible(ap)) continue;
            uint32_t wUs = 0, sUs = 0;
            if (!awdlPeerNextCh149(i, g2Us, wUs, sUs)) continue;
            if (wUs == 0 || wUs > maxDeferUs) continue;
            uint32_t hits = 0;
            uint32_t probeUs = g2Us + wUs + 8000u;
            for (int j = 0; j < kAwdlMaxPeers; j++) {
                const AwdlPeer &bp = awdlPeers[j];
                if (!peerEligible(bp)) continue;
                uint8_t sJ = 0;
                uint32_t iJ = 0, rJ = 0;
                if (awdlPeerSlotAt(j, probeUs, sJ, iJ, rJ) && bp.schedCh[sJ] == 149) hits++;
            }
            if (hits > bestHits || (bestWait > 0 && hits == bestHits && wUs < bestWait)) {
                bestHits = hits;
                bestWait = wUs;
                bestSpan = sUs;
                bestInto = 0u;
            }
        }
    }
    if (!bestHits) return false;
    waitUsOut = bestWait;
    spanUsOut = bestSpan;
    if (intoUsOut) *intoUsOut = bestInto;
    return true;
}

bool WTLWireless::awdlShouldHoldForPeerCh(uint8_t targetCh, const uint8_t peer[6], uint32_t g2Us, uint32_t qAge,
                                          uint32_t *remUsOut, bool *nextMatchOut) const {
    if (remUsOut) *remUsOut = 0;
    if (nextMatchOut) *nextMatchOut = true;
    int pIdx = awdlPeerIndex(peer);
    if (pIdx < 0) return false;
    uint32_t recentTick = (targetCh == 149u)
                              ? awdlPeers[pIdx].lastRxCh149Tick
                              : ((linkUp && tgtCh > 14 && targetCh == tgtCh)
                                     ? awdlPeers[pIdx].lastRxHomeTick
                                     : ((targetCh > 14 && awdlPeers[pIdx].lastRxPeerCh == targetCh)
                                            ? awdlPeers[pIdx].lastRxPeerChTick
                                            : 0u));
    bool recentlyHeard = recentTick != 0 && (uint32_t)(ticks - recentTick) <= 15u;
    bool freshSched = (uint32_t)(ticks - awdlPeers[pIdx].schedRxTick) <= 2500u;
    if (!freshSched || qAge > 550u) return false;
    uint8_t pSlot = 0;
    uint32_t pInto = 0, pRem = 0, pWaitUs = 0, pSpanUs = 0;
    if (!awdlPeerSlotAt(pIdx, g2Us, pSlot, pInto, pRem)) return false;
    if (targetCh == 149u && (!awdlPeerNextCh149(pIdx, g2Us, pWaitUs, pSpanUs) || pWaitUs > 550000u)) {
        if (awdlFollowPeerCh && qAge <= 250u && awdlPeers[pIdx].schedCh[pSlot] > 14u &&
            awdlPeers[pIdx].schedCh[pSlot] != 149u)
            return true;
        return false;
    }
    bool curMatch = awdlPeers[pIdx].schedCh[pSlot] == targetCh;
    bool prevMatch = awdlPeers[pIdx].schedCh[(pSlot + 15u) & 15u] == targetCh;
    bool nextMatch = awdlPeers[pIdx].schedCh[(pSlot + 1u) & 15u] == targetCh;
    if (remUsOut) *remUsOut = pRem;
    if (nextMatchOut) *nextMatchOut = nextMatch;
    bool sameChHome = (!awdlRocActive && !awdlScanRunning && linkUp && tgtCh > 14u && targetCh == tgtCh && !awdlPmState);
    uint32_t effGuard = awdlEffSlotGuardUs();
    uint32_t headGuard = (txInFlight <= 4u) ? 800u : 1500u;
    uint32_t defTail = (sameChHome && effGuard == 4000u) ? 3000u : (effGuard ? effGuard : 4000u);
    uint32_t tailGuard = (txInFlight <= 4u) ? 2000u : defTail;
    if (!curMatch) return true;
    if (!prevMatch && pInto < headGuard) return true;
    if (!nextMatch && pRem < tailGuard) return true;
    if (effGuard) {
        if (recentlyHeard || txInFlight <= 4u) return false;
        return !nextMatch && pRem < (sameChHome && effGuard == 4000u ? 3500u : 5500u);
    }
    if (recentlyHeard && (nextMatch || pRem >= 3000u)) return false;
    return !nextMatch && pRem < 5500u;
}

bool WTLWireless::awdlShouldHoldBcast149(uint32_t g2Us, uint32_t qAge, uint32_t maxHoldMs,
                                         bool &checked, bool &shouldHold) const {
    if (qAge > maxHoldMs) return false;
    if (!checked) {
        checked = true;
        uint32_t waitUs = 0, spanUs = 0, intoUs = 0;
        uint32_t peakWaitUs = (maxHoldMs >= 30u) ? 30000u : (maxHoldMs * 1000u);
        shouldHold = awdlBestSyncCh149(g2Us, waitUs, spanUs, &intoUs, peakWaitUs) &&
                     ((waitUs > 0 && waitUs <= maxHoldMs * 1000u) || (waitUs == 0 && intoUs < 1500u));
    }
    return shouldHold;
}

void WTLWireless::awdlDrainData() {
    if (!awdlDataTxQ || awdlDataTxHead == awdlDataTxTail) return;
    awdlLastDataDrainTick = ticks;
    bool freedData = false, stalled = false, anyGated = false, anyUngated = false;
    uint32_t g2Now = awdlG2NowUs();
    bool mcChecked = false, mcSyncedOther = false;
    uint16_t n = (uint16_t)((awdlDataTxHead - awdlDataTxTail) & (kAwdlDataTxQ - 1));
    uint16_t w = awdlDataTxTail;
    for (uint16_t k = 0; k < n; k++) {
        uint16_t r = (uint16_t)((awdlDataTxTail + k) & (kAwdlDataTxQ - 1));
        uint16_t slot = awdlDataTxIdx[r];
        const AwdlDataTxItem &item = awdlDataTxQ[slot];
        bool mc = (item.f[0] & 1) != 0;
        if (!mc && (uint32_t)(ticks - item.queuedAt) > 1800u) {
            awdlDataTxExpired++;
            awdlDataQRelease(slot);
            freedData = true;
            continue;
        }
        uint8_t curCh = (awdlRocActive || awdlScanRunning) ? awdlRocCh : (linkUp && tgtCh ? tgtCh : awdlSocialCh);
        bool offCh = !mc && curCh <= 14 && awdlSocialCh > 14;
        bool gated = false, next149 = true;
        uint32_t remUs = 0;
        bool checkPeerFollow = awdlFollowPeerCh && !mc && curCh > 14 && curCh != 149;
        if (!offCh && (curCh == 149 || checkPeerFollow)) {
            uint32_t qAge = (uint32_t)(ticks - item.queuedAt);
            bool offHomeBcast = linkUp && tgtCh > 14u && tgtCh != 149u &&
                                !(awdlUnicastActiveUntil != 0 && (int32_t)(awdlUnicastActiveUntil - ticks) > 0);
            gated = mc ? awdlShouldHoldBcast149(g2Now, qAge, offHomeBcast ? 520u : 65u, mcChecked, mcSyncedOther)
                       : awdlShouldHoldForPeerCh(curCh, item.f, g2Now, qAge, &remUs, &next149);
        }
        if (gated) anyGated = true;
        else if (!offCh) anyUngated = true;
        bool sameChHome = (!awdlRocActive && !awdlScanRunning && linkUp && tgtCh > 14u && curCh == tgtCh && !awdlPmState);
        bool unassoc5g = (!linkUp && awdlRocActive && awdlRocGrantSeen && !awdlRocAborting && curCh > 14u && !scanRunning && !awdlPmState);
        uint32_t maxCap = sameChHome
            ? (awdlTxInflightCap == 32u ? 96u : (awdlTxInflightCap >= 8u ? awdlTxInflightCap : 32u))
            : (unassoc5g
                   ? (awdlTxInflightCap == 32u ? 64u : (awdlTxInflightCap >= 8u ? awdlTxInflightCap : 32u))
                   : ((awdlTxInflightCap >= 8 && awdlTxInflightCap <= 24) ? awdlTxInflightCap : (awdlTxInflightCap > 32 ? awdlTxInflightCap : 24u)));
        uint32_t slotCap = maxCap;
        if (!mc && !next149 && awdlNearEndCap) {
            uint32_t effGuard = awdlEffSlotGuardUs();
            if (sameChHome) {
                uint32_t guardUs = (effGuard == 4000u) ? 3000u : (effGuard ? effGuard : 3000u);
                uint32_t budget = (remUs > guardUs) ? ((remUs - guardUs) / 100u) : 0u;
                slotCap = budget < maxCap ? budget : maxCap;
            } else if (unassoc5g) {
                uint32_t guardUs = effGuard ? effGuard : 4000u;
                uint32_t budget = (remUs > guardUs) ? ((remUs - guardUs) / 250u) : 0u;
                slotCap = budget < maxCap ? budget : maxCap;
            } else {
                uint32_t guardUs = effGuard ? effGuard : 4000u;
                uint32_t budget = (remUs > guardUs) ? ((remUs - guardUs) / 1000u) : 0u;
                if (budget > awdlNearEndCap && remUs < 10000u) budget = awdlNearEndCap;
                slotCap = budget < maxCap ? budget : maxCap;
            }
        }
        bool nearEndCapHit = !mc && !next149 && awdlNearEndCap && txInFlight >= slotCap;
        if (!stalled && !offCh && !gated && !nearEndCapHit) {
            if (txAwdlDataFrame(item.f, item.len, item.snap != 0)) {
                awdlDataQRelease(slot);
                freedData = true;
                continue;
            }
            stalled = true;
        } else if (gated) {
            awdlDataTxHeld++;
        }
        if (w != r) awdlDataTxIdx[w] = slot;
        w = (uint16_t)((w + 1) & (kAwdlDataTxQ - 1));
    }
    awdlDataTxHead = w;
    bool reopened = awdlLastSlotGated && anyUngated;
    awdlLastSlotGated = anyGated && !anyUngated;
    if ((freedData && awdlDataStalled) || reopened) {
        awdlDataStalled = false;
        if (fe.tx_space && fe.ctx) fe.tx_space(fe.ctx);
    }
}

void WTLWireless::awdlWatchdogService() {
    if ((int32_t)(ticks - awdlWdNextTick) < 0) return;
    awdlWdNextTick = ticks + 500u;
    uint32_t dTx = awdlDataTxCount - awdlWdLastDataTx;
    uint32_t dTf = tfStatOnAwdl - awdlWdLastTfErr;
    uint32_t dFail = awdlTxFailTotal - awdlWdLastFail;
    uint32_t dTxTo = awdlTxTimeoutCount - awdlWdLastTxTo;
    uint32_t dBaTo = awdlBaTimeout - awdlWdLastBaTo;
    uint32_t dSyncS = awdlSyncPredSamples - awdlWdLastSyncSamples;
    uint32_t dSyncH = awdlSyncPredHits - awdlWdLastSyncHits;
    awdlWdLastDataTx = awdlDataTxCount;
    awdlWdLastTfErr = tfStatOnAwdl;
    awdlWdLastFail = awdlTxFailTotal;
    awdlWdLastTxTo = awdlTxTimeoutCount;
    awdlWdLastBaTo = awdlBaTimeout;
    awdlWdLastSyncSamples = awdlSyncPredSamples;
    awdlWdLastSyncHits = awdlSyncPredHits;
    awdlBaToRing[awdlBaToIdx & 3u] = dBaTo;
    awdlBaToIdx = (uint8_t)((awdlBaToIdx + 1u) & 3u);
    uint32_t baTo2s = awdlBaToRing[0] + awdlBaToRing[1] + awdlBaToRing[2] + awdlBaToRing[3];
    if (awdlRaResetOnWin && dTx == 0 && awdlLastDataRxTick && (uint32_t)(ticks - awdlLastDataRxTick) > 500u) {
        for (int i = 0; i < kAwdlMaxPeers; i++)
            if (awdlPeers[i].used && awdlPeers[i].active) awdlPeers[i].pendingCap = true;
    }
    if (!awdlCongestGuard) {
        if (awdlCongestActive) {
            awdlCongestActive = false;
            awdlCongestBadWins = 0;
            awdlCongestCleanWins = 0;
            awdlRaFixedDirty = true;
        }
    } else if (awdlLevel == 6) {
        uint32_t dErr = dFail + dTxTo;
        if (!awdlCongestActive) {
            bool burstBad = (dTxTo >= 4u) || (dTx >= 20u && dErr >= 8u && dErr * 20u >= dTx);
            bool mildBad = (dTxTo >= 1u) || (dTx >= 20u && dErr >= 3u && dErr * 100u >= dTx * 2u);
            if (burstBad || (mildBad && ++awdlCongestBadWins >= 2u)) {
                awdlCongestActive = true;
                awdlCongestCount++;
                awdlCongestUntil = ticks + 8000u;
                awdlCongestBadWins = 0;
                awdlCongestCleanWins = 0;
                awdlRaFixedDirty = true;
            } else if (!mildBad) {
                awdlCongestBadWins = 0;
            }
        } else {
            bool stillBad = (dTxTo > 0u) || (dTx >= 10u && (dErr >= 2u || dErr * 100u >= dTx));
            if (stillBad) {
                awdlCongestCleanWins = 0;
                awdlCongestUntil = ticks + 4000u;
            } else if ((int32_t)(ticks - awdlCongestUntil) >= 0) {
                if (++awdlCongestCleanWins >= 12u ||
                    (dTx == 0 && awdlLastDataDrainTick && (uint32_t)(ticks - awdlLastDataDrainTick) > 15000u)) {
                    awdlCongestActive = false;
                    awdlCongestCleanWins = 0;
                    awdlCongestBadWins = 0;
                    awdlRaFixedDirty = true;
                }
            }
        }
    }
    if (!awdlAutoLevel) return;
    uint32_t txsErr16 = 0;
    for (uint8_t i = 0; i < 16; i++)
        if (awdlTxsHistMask & (1u << i)) txsErr16++;
    const char *fb = nullptr;
    if (awdlLevel > 1) {
        if (awdlTxsHistCount >= 16 && txsErr16 > 4u) fb = "txs-err";
        else if (dTx >= 32u && dTf * 4u > dTx) fb = "s1-burst";
        else if (baTo2s >= 3u) fb = "ba-to";
        else if (dSyncS >= 16u && dSyncH * 2u < dSyncS) fb = "sync-drop";
        else if (dTx >= 16u && awdlLastDataRxTick && (uint32_t)(ticks - awdlLastDataRxTick) > 3000u) fb = "rx-silent";
    }
    if (fb) {
        awdlApplyLevel(1);
        awdlFallbackCount++;
        awdlLastFallbackTick = ticks;
        awdlHoldL1Until = ticks + 10000u;
        awdlCleanWindows = 0;
        snprintf(awdlLastLevelReason, sizeof(awdlLastLevelReason), "%s", fb);
        for (int i = 0; i < kAwdlMaxPeers; i++)
            if (awdlPeers[i].used && awdlPeers[i].active) awdlPeers[i].pendingCap = true;
        return;
    }
    if ((int32_t)(ticks - awdlHoldL1Until) >= 0 && awdlLevel < awdlAutoMaxLevel) {
        bool clean = dTx >= 16u && dBaTo == 0 && (dTf * 20u <= dTx) && (awdlTxsHistCount < 16 || txsErr16 == 0);
        if (clean) {
            if (++awdlCleanWindows >= 3u) {
                awdlCleanWindows = 0;
                awdlApplyLevel((uint8_t)(awdlLevel + 1u));
                snprintf(awdlLastLevelReason, sizeof(awdlLastLevelReason), "auto-up");
                for (int i = 0; i < kAwdlMaxPeers; i++)
                    if (awdlPeers[i].used && awdlPeers[i].active) awdlPeers[i].pendingCap = true;
            }
        } else if (dTx >= 16u) {
            awdlCleanWindows = 0;
        }
    }
}

void WTLWireless::awdlDrainTx(uint8_t curCh, bool checkChannel) {
    if (!awdlTxQ) { awdlDrainData(); return; }
    uint8_t n = (uint8_t)((awdlTxHead - awdlTxTail) & (kAwdlTxQ - 1));
    uint8_t w = awdlTxTail;
    bool stalled = false;
    uint32_t g2Now = awdlG2NowUs();
    bool active = (awdlDataActiveUntil != 0 && (int32_t)(awdlDataActiveUntil - ticks) > 0) ||
                  (awdlUnicastActiveUntil != 0 && (int32_t)(awdlUnicastActiveUntil - ticks) > 0);
    bool psfChecked = false, psfHold = false;
    for (uint8_t k = 0; k < n; k++) {
        uint8_t r = (uint8_t)((awdlTxTail + k) & (kAwdlTxQ - 1));
        uint8_t slot = awdlTxIdx[r];
        const AwdlTxItem &item = awdlTxQ[slot];
        if (item.len >= 40 && item.f[24] == 0x7f && (uint32_t)(ticks - item.queuedAt) > 1200u) {
            if (item.f[30] == 0x03 && !(item.f[4] & 1) && feAwdlAfStatus && fe.ctx)
                feAwdlAfStatus(fe.ctx, item.f + 4, 0xdau);
            awdlTxQRelease(slot);
            continue;
        }
        bool canTx = !stalled && (!checkChannel || !item.ch || item.ch == curCh);
        bool gated = false;
        bool checkPeerFollow = awdlFollowPeerCh && !(item.f[4] & 1) && curCh > 14 && curCh != 149;
        if (canTx && (curCh == 149 || checkPeerFollow) && awdlG2OffsetValid &&
            ((item.len >= 28 && item.f[24] == 3) || item.len >= 40)) {
            uint32_t qAge = (uint32_t)(ticks - item.queuedAt);
            if (!(item.f[4] & 1))
                gated = awdlShouldHoldForPeerCh(curCh, item.f + 4, g2Now, qAge);
            else if (curCh == 149 && (active || (linkUp && tgtCh > 14u && tgtCh != 149u)) &&
                     item.len >= 40 && item.f[24] == 0x7f && (item.f[30] == 0x00 || item.f[30] == 0x03))
                gated = awdlShouldHoldBcast149(g2Now, qAge, 550u, psfChecked, psfHold);
        }
        if (canTx && !gated) {
            uint8_t rem = (uint8_t)(n - k + ((w - awdlTxTail) & (kAwdlTxQ - 1)));
            if (rem > 2 && item.len >= 40 && item.f[24] == 0x7f && item.f[30] == 0x00) {
                awdlTxQRelease(slot);
                continue;
            }
            if (txAwdlFrame(item.f, item.len)) {
                awdlTxQRelease(slot);
                continue;
            }
            stalled = true;
        }
        if (w != r) awdlTxIdx[w] = slot;
        w = (uint8_t)((w + 1) & (kAwdlTxQ - 1));
    }
    awdlTxHead = w;
    awdlDrainData();
}

bool WTLWireless::awdlShouldDeferScan() const {
    bool unicastActive = awdlUnicastActiveUntil != 0 && (int32_t)(awdlUnicastActiveUntil - ticks) > 0;
    bool rtgActive = awdlRtgUntil != 0 && (int32_t)(awdlRtgUntil - ticks) > 0;
    bool llwActive = awdlLlwRecent(4000u);
    bool assistDisc = linkUp && awdlOn && awdlSocialCh == 6u;
    bool anyDataActive = unicastActive || rtgActive || llwActive || assistDisc ||
                         (awdlDataActiveUntil != 0 && (int32_t)(awdlDataActiveUntil - ticks) > 0);
    if (!anyDataActive) return false;
    uint32_t limit = (unicastActive || rtgActive || llwActive) ? 120000u : (assistDisc ? 15000u : 20000u);
    return !scanDeferAt || (uint32_t)(ticks - scanDeferAt) < limit;
}

void WTLWireless::awdlService() {
    if (!awdlOn || fwDead || scanRunning || (joinState != 0 && joinState != 5)) {
        awdlAbortNow(!fwDead && scanRunning);
        return;
    }
    awdlWatchdogService();
    if (!awdlVifUp) {
        if ((int32_t)(ticks - awdlNextDwellAt) >= 0) {
            if (awdlDevInfo(true) != 0) awdlNextDwellAt = ticks + 1000;
        }
        return;
    }
    if (awdlTuneMode == 1) {
        awdlAbortNow(true);
        return;
    }
    bool dataActive = awdlDataActiveUntil != 0 && (int32_t)(awdlDataActiveUntil - ticks) > 0;
    if (!dataActive) awdlDataActiveUntil = 0;
    bool unicastActive = awdlUnicastActiveUntil != 0 && (int32_t)(awdlUnicastActiveUntil - ticks) > 0;
    if (!unicastActive) awdlUnicastActiveUntil = 0;
    bool rtgActive = awdlFollowPeerCh && awdlRtgUntil != 0 && (int32_t)(awdlRtgUntil - ticks) > 0;
    if (!rtgActive) awdlRtgUntil = 0;
    bool hasData = awdlDataTxQ && awdlDataTxHead != awdlDataTxTail;
    int ucPeer = -1;
    if (hasData) {
        uint16_t n = (uint16_t)((awdlDataTxHead - awdlDataTxTail) & (kAwdlDataTxQ - 1));
        for (uint16_t k = 0; k < n; k++) {
            const AwdlDataTxItem &item = awdlDataTxQ[awdlDataTxIdx[(awdlDataTxTail + k) & (kAwdlDataTxQ - 1)]];
            if (item.f[0] & 1) continue;
            int pIdx = awdlPeerIndex(item.f);
            if (pIdx >= 0 && awdlPeers[pIdx].schedPres && awdlPeers[pIdx].schedG2Valid &&
                (uint32_t)(ticks - awdlPeers[pIdx].schedRxTick) <= 2500u) {
                ucPeer = pIdx;
                break;
            }
        }
    }
    if (ucPeer < 0 && awdlTxQ) {
        for (uint8_t idx = awdlTxTail; idx != awdlTxHead; idx = (uint8_t)((idx + 1) & (kAwdlTxQ - 1))) {
            const AwdlTxItem &item = awdlTxQ[awdlTxIdx[idx]];
            if (item.len < 24 || (item.f[4] & 1)) continue;
            int pIdx = awdlPeerIndex(item.f + 4);
            if (pIdx >= 0 && awdlPeers[pIdx].schedPres && awdlPeers[pIdx].schedG2Valid &&
                (uint32_t)(ticks - awdlPeers[pIdx].schedRxTick) <= 2500u) {
                ucPeer = pIdx;
                break;
            }
        }
    }
    if (ucPeer < 0) {
        uint32_t bestRx = 0;
        for (int i = 0; i < kAwdlMaxPeers; i++) {
            const AwdlPeer &ap = awdlPeers[i];
            if (!ap.used || !ap.active || !ap.schedPres || !ap.schedG2Valid) continue;
            if ((uint32_t)(ticks - ap.schedRxTick) > 2500u) continue;
            bool activePeer = (ap.lastRxDataTick != 0 && (uint32_t)(ticks - ap.lastRxDataTick) <= 2500u) ||
                              ((ap.txDataSeen || ap.txLlwSeen) && (uint32_t)(ticks - ap.lastSeen) <= 2500u);
            if (!activePeer) continue;
            uint32_t tMark = ap.lastRxDataTick ? ap.lastRxDataTick : ap.lastSeen;
            if (ucPeer < 0 || (int32_t)(tMark - bestRx) > 0) {
                ucPeer = i;
                bestRx = tMark;
            }
        }
    }
    bool infraBusy = lastInfraTrafficAt != 0 && (uint32_t)(ticks - lastInfraTrafficAt) < 150u;
    bool llwStreamingNow = awdlLlwRecent(1500u);
    if (ucPeer >= 0 && (llwStreamingNow || rtgActive) && !awdlPeers[ucPeer].txLlwSeen) {
        int llwPeer = -1;
        uint32_t bestRx = 0;
        for (int i = 0; i < kAwdlMaxPeers; i++) {
            const AwdlPeer &ap = awdlPeers[i];
            if (!ap.used || !ap.active || !ap.txLlwSeen || !ap.schedPres || !ap.schedG2Valid) continue;
            if ((uint32_t)(ticks - ap.schedRxTick) > 2500u) continue;
            uint32_t tMark = ap.lastRxDataTick ? ap.lastRxDataTick : ap.lastSeen;
            if ((uint32_t)(ticks - tMark) > 2500u) continue;
            if (llwPeer < 0 || (int32_t)(tMark - bestRx) > 0) {
                llwPeer = i;
                bestRx = tMark;
            }
        }
        if (llwPeer >= 0) ucPeer = llwPeer;
    }
    if (!hasData && unicastActive && !llwStreamingNow && !rtgActive) {
        int dataPeer = -1;
        uint32_t bestRx = 0;
        for (int i = 0; i < kAwdlMaxPeers; i++) {
            const AwdlPeer &ap = awdlPeers[i];
            if (!ap.used || !ap.active || !ap.schedPres || !ap.schedG2Valid) continue;
            if ((uint32_t)(ticks - ap.schedRxTick) > 2500u) continue;
            bool activeDataPeer = (ap.lastRxDataTick != 0 && (uint32_t)(ticks - ap.lastRxDataTick) <= 2500u) ||
                                  (ap.txDataSeen && (uint32_t)(ticks - ap.lastSeen) <= 2500u);
            if (!activeDataPeer) continue;
            uint32_t tMark = ap.lastRxDataTick ? ap.lastRxDataTick : ap.lastSeen;
            if (dataPeer < 0 || (int32_t)(tMark - bestRx) > 0) {
                dataPeer = i;
                bestRx = tMark;
            }
        }
        if (dataPeer >= 0) ucPeer = dataPeer;
    }
    uint32_t homeHoldLimit = (llwStreamingNow || unicastActive || rtgActive)
                                 ? (txStalled ? 150u : (infraBusy ? 260u : 900u))
                                 : 0u;
    if (!awdlRocActive && !scanRunning && !awdlKeepPmForSwitch) awdlLastHomeTick = ticks;
    bool unassocActive = !linkUp && (llwStreamingNow || unicastActive || rtgActive || dataActive || hasData);
    uint32_t activeDwell = ((llwStreamingNow || unicastActive || rtgActive) && awdlTuneDwell == 96u)
                               ? (unassocActive ? 2000u : (infraBusy ? 200u : 465u))
                               : ((dataActive && awdlTuneDwell == 96u) ? (unassocActive ? 1000u : (infraBusy ? 112u : 160u)) : awdlTuneDwell);
    bool hasNonPsfTx = false;
    if (awdlTxQ) {
        for (uint8_t idx = awdlTxTail; idx != awdlTxHead; idx = (uint8_t)((idx + 1) & (kAwdlTxQ - 1))) {
            const AwdlTxItem &item = awdlTxQ[awdlTxIdx[idx]];
            bool isBcastPsf = (item.f[4] & 1) && item.len >= 40 && item.f[24] == 0x7f && item.f[30] == 0x00;
            if (!isBcastPsf) { hasNonPsfTx = true; break; }
    }
    }
    bool awdlIdleOffHome = linkUp && tgtCh > 14u && awdlSocialCh != 6u &&
                           !dataActive && !unicastActive && !llwStreamingNow && !rtgActive &&
                           !hasData && !hasNonPsfTx && ucPeer < 0;
    bool awdlDeepIdle = awdlIdleOffHome &&
                        (!awdlLastDataRxTick || (uint32_t)(ticks - awdlLastDataRxTick) > 10000u) &&
                        (!awdlLastDataDrainTick || (uint32_t)(ticks - awdlLastDataDrainTick) > 10000u) &&
                        (!awdlLlwLastRxTick || (uint32_t)(ticks - awdlLlwLastRxTick) > 10000u) &&
                        (!awdlLlwLastTxTick || (uint32_t)(ticks - awdlLlwLastTxTick) > 10000u);
    uint32_t activeCd = (awdlTuneCooldown == 40u)
                            ? ((llwStreamingNow || unicastActive)
                                   ? (txStalled ? 12u : 8u)
                                   : (awdlIdleOffHome
                                          ? (awdlDeepIdle ? (infraBusy ? 460u : 380u) : (infraBusy ? 200u : 160u))
                                          : (dataActive ? (infraBusy ? 18u : 20u) : 40u)))
                            : awdlTuneCooldown;
    if (awdlRocActive) {
        uint32_t baseDwell = awdlRocDwell ? awdlRocDwell : activeDwell;
        uint32_t curDwell = (linkUp && tgtCh > 14 && awdlRocCh <= 14 && awdlSocialCh != 6u && baseDwell > 60) ? 60 : baseDwell;
        if (!awdlRocAborting && !awdlRocGrantSeen &&
            awdlRocGrant && awdlRocGrantTok == awdlRocTok && awdlRocStatus != 0) {
            if (awdlPromiscOn || awdlSnifferOn) {
                awdlSetRxFilter(false);
                awdlPromiscOn = false;
            }
            awdlRocActive = false;
            awdlRocAborting = false;
            awdlRocGrantSeen = false;
            awdlKeepPmForSwitch = false;
            awdlRocEndAt = ticks;
            awdlNextDwellAt = ticks + activeCd;
            if (txStalled && fe.tx_space && fe.ctx) {
                txStalled = false;
                fe.tx_space(fe.ctx);
            }
            return;
        }
        if (!awdlRocAborting && !awdlRocGrantSeen &&
            awdlRocGrant && awdlRocGrantTok == awdlRocTok && awdlRocStatus == 0) {
            awdlRocGrantSeen = true;
            if (awdlGrantAtTick) {
                uint32_t gMs = (uint32_t)(ticks - awdlGrantAtTick);
                awdlGrantMsSum += gMs;
                if (gMs > awdlGrantMsMax) awdlGrantMsMax = gMs;
                awdlGrantAtTick = 0;
            }
            awdlRocStartAt = ticks;
            awdlRocEndAt = ticks + curDwell;
            if (!awdlPromiscOn) {
                awdlSetRxFilter(true);
                awdlPromiscOn = true;
            }
        }
        bool llwStreaming = awdlLlwRecent(1000u);
        bool offHome149 = (awdlRocCh == 149u && linkUp && tgtCh > 14u && tgtCh != 149u);
        uint32_t baseGuard = awdlRocTxGuardMs ? awdlRocTxGuardMs : 10u;
        uint32_t txGuard = (curDwell <= 24u) ? 6u
                         : ((offHome149 && curDwell <= 40u && (awdlCongestActive || llwStreaming))
                                ? (baseGuard > 6u ? 6u : baseGuard)
                                : baseGuard);
        if (txGuard >= curDwell / 2u) txGuard = curDwell / 2u;
        uint32_t txWin = curDwell > txGuard + 2u ? curDwell - txGuard : curDwell;
        bool earlyDone = false;
        bool peerOnOtherCh = false;
        if (awdlRocGrantSeen && !awdlRocAborting &&
            ((scanWanted && !awdlShouldDeferScan()) || deauthPending)) {
            earlyDone = true;
        } else if (awdlRocGrantSeen && !awdlRocAborting &&
            (uint32_t)(ticks - awdlRocStartAt) >= ((llwStreaming || offHome149) ? 12u : 16u) &&
            awdlFollowPeerCh && linkUp && tgtCh > 14 && awdlG2OffsetValid && ucPeer >= 0) {
            uint8_t sl = 0; uint32_t inUs = 0, remUs = 0;
            if (awdlPeerSlotAt(ucPeer, awdlG2NowUs(), sl, inUs, remUs)) {
                uint8_t pCh = awdlPeers[ucPeer].schedCh[sl];
                uint8_t pNext = awdlPeers[ucPeer].schedCh[(sl + 1u) & 15u];
                bool activeFlow = (llwStreaming || unicastActive || rtgActive || hasData);
                bool restrictStreamCh = (llwStreaming || rtgActive) &&
                                        (awdlPeerHasCh(ucPeer, 149u) || awdlPeerHasCh(ucPeer, tgtCh));
                bool preSwitch = activeFlow && pCh == awdlRocCh && pNext != awdlRocCh &&
                                 pNext > 14u && pNext != tgtCh && (!restrictStreamCh || pNext == 149u) && remUs <= 2500u;
                bool wantPeerSwitch = preSwitch ||
                                      (pCh != awdlRocCh && pNext != awdlRocCh &&
                                       (pCh == tgtCh ||
                                        (activeFlow && !restrictStreamCh && pCh > 14u && pCh == pNext && remUs >= 12000u) ||
                                        offHome149)) ||
                                      (!offHome149 && (llwStreaming || unicastActive || rtgActive) && pCh == 149u && remUs >= 20000u);
                if (wantPeerSwitch) {
                    peerOnOtherCh = true;
                    if (preSwitch ? (remUs <= 1200u) : (txInFlight == 0 || inUs >= 8000u))
                        earlyDone = true;
                }
            }
        } else if (!linkUp && awdlRocGrantSeen && !awdlRocAborting &&
                   (uint32_t)(ticks - awdlRocStartAt) >= 16u) {
            if ((scanWanted && !awdlShouldDeferScan()) || deauthPending) {
                earlyDone = true;
            } else if (awdlRocCh <= 14u && unassocActive && awdlSocialCh > 14u) {
                peerOnOtherCh = true;
                earlyDone = true;
            } else if (awdlFollowPeerCh && awdlG2OffsetValid && ucPeer >= 0) {
                uint8_t sl = 0; uint32_t inUs = 0, remUs = 0;
                if (awdlPeerSlotAt(ucPeer, awdlG2NowUs(), sl, inUs, remUs)) {
                    uint8_t pCh = awdlPeers[ucPeer].schedCh[sl];
                    uint8_t pNext = awdlPeers[ucPeer].schedCh[(sl + 1u) & 15u];
                    bool preSwitch = unassocActive && pCh == awdlRocCh && pNext != awdlRocCh &&
                                     pNext > 14u && remUs <= 2500u;
                    bool wantPeerSwitch = preSwitch ||
                                          (pCh > 14u && pCh != awdlRocCh && pNext != awdlRocCh &&
                                           ((unassocActive && pCh == pNext && remUs >= 12000u) ||
                                            (pCh == 149u && remUs >= 20000u)));
                    if (wantPeerSwitch) {
                        peerOnOtherCh = true;
                        if (preSwitch ? (remUs <= 1200u) : (txInFlight == 0 || inUs >= 8000u))
                            earlyDone = true;
                    }
                }
            }
        }
        if (awdlRocGrantSeen && !awdlRocAborting && !peerOnOtherCh && !earlyDone &&
            (int32_t)(ticks - awdlRocStartAt) < (int32_t)txWin)
            awdlDrainTx(awdlRocCh, true);
        uint32_t expireAt = (!awdlRocAborting && awdlRocGrantSeen) ? (awdlRocStartAt + curDwell) : awdlRocEndAt;
        if ((int32_t)(ticks - expireAt) >= 0 || earlyDone) {
            if (!awdlRocAborting) {
                uint32_t waitLim = txGuard + 8u;
                if (!earlyDone && txInFlight > 0 && (int32_t)(ticks - expireAt) < (int32_t)waitLim) return;
                bool willDirectSwitch = linkUp && portOpen && tgtCh > 14u && awdlPmState == 2 &&
                                        (llwStreamingNow || unicastActive || rtgActive) &&
                                        awdlFollowPeerCh && ucPeer >= 0 && !scanWanted && !deauthPending &&
                                        homeHoldLimit != 0u && (uint32_t)(ticks - awdlLastHomeTick) < homeHoldLimit;
                bool unassocFastRearm = !linkUp && unassocActive && !scanWanted && !deauthPending;
                if (!willDirectSwitch && !unassocFastRearm && awdlPromiscOn) {
                    awdlSetRxFilter(false);
                    awdlPromiscOn = false;
                }
                awdlAbRc = awdlRoc(false, awdlRocCh, 0);
                awdlRocAborting = true;
                awdlRocEndAt = ticks + ((willDirectSwitch || unassocFastRearm) ? 1u : 4u);
            } else {
                if (awdlRocCh == 149) awdlLast149RocTick = ticks;
                awdlRocActive = false;
                awdlRocAborting = false;
                awdlRocGrantSeen = false;
                awdlRocEndAt = ticks;
                bool directSwitch = linkUp && portOpen && tgtCh > 14u && awdlPmState == 2 &&
                                    (llwStreamingNow || unicastActive || rtgActive) &&
                                    awdlFollowPeerCh && ucPeer >= 0 && !scanWanted && !deauthPending &&
                                    homeHoldLimit != 0u && (uint32_t)(ticks - awdlLastHomeTick) < homeHoldLimit;
                bool unassocFastRearm = !linkUp && unassocActive && !scanWanted && !deauthPending;
                if (directSwitch) {
                    awdlKeepPmForSwitch = true;
                    awdlNextDwellAt = ticks;
                    bool dataHasRoom = awdlDataStalled && awdlDataTxQ &&
                                       ((uint16_t)((awdlDataTxHead + 1) & (kAwdlDataTxQ - 1)) != awdlDataTxTail);
                    if (dataHasRoom) {
                        awdlDataStalled = false;
                        if (fe.tx_space && fe.ctx) fe.tx_space(fe.ctx);
                    }
                } else if (unassocFastRearm) {
                    awdlKeepPmForSwitch = false;
                    awdlNextDwellAt = ticks;
                    bool dataHasRoom = awdlDataStalled && awdlDataTxQ &&
                                       ((uint16_t)((awdlDataTxHead + 1) & (kAwdlDataTxQ - 1)) != awdlDataTxTail);
                    if (dataHasRoom) awdlDataStalled = false;
                    if ((txStalled || dataHasRoom) && fe.tx_space && fe.ctx) {
                        txStalled = false;
                        fe.tx_space(fe.ctx);
                    }
                } else {
                    if (awdlPromiscOn) {
                        awdlSetRxFilter(false);
                        awdlPromiscOn = false;
                    }
                    awdlKeepPmForSwitch = false;
                    uint32_t remCd = activeCd > 4u ? (activeCd - 4u) : 1u;
                    awdlNextDwellAt = ticks + remCd;
                    bool dataHasRoom = awdlDataStalled && awdlDataTxQ &&
                                       ((uint16_t)((awdlDataTxHead + 1) & (kAwdlDataTxQ - 1)) != awdlDataTxTail);
                    if (dataHasRoom) awdlDataStalled = false;
                    if ((txStalled || dataHasRoom) && fe.tx_space && fe.ctx) {
                        txStalled = false;
                        fe.tx_space(fe.ctx);
                    }
                }
            }
        }
        return;
    }
    bool deferScan = awdlShouldDeferScan();
    if ((scanWanted && !deferScan) || deauthPending) {
        if (awdlPromiscOn) {
            awdlSetRxFilter(false);
            awdlPromiscOn = false;
        }
        if (awdlKeepPmForSwitch || awdlPmState != 0) {
            if (linkUp && portOpen && !fwDead) sendNullPm(false);
            awdlPmState = 0;
            awdlKeepPmForSwitch = false;
        }
        return;
    }
    if (awdlDevDirty && awdlVifUp && !scanRunning && (joinState == 0 || joinState == 5)) {
        awdlDevDirty = false;
        awdlDevInfo(true);
    }
    awdlEnsurePeers();
    uint8_t socCh = (awdlSocialCh == 44 || awdlSocialCh == 149) ? awdlSocialCh : (awdlSocialCh == 6 ? 6 : 149);
    bool rtgOnInfra = !awdlTuneCh && linkUp && tgtCh > 14 && socCh == tgtCh;
    uint8_t wantCh = awdlTuneCh ? awdlTuneCh
                                : (rtgOnInfra ? (((awdlDwellPhase & 3) == 3) ? 149 : tgtCh)
                                              : ((linkUp && tgtCh > 14)
                                                     ? ((!dataActive && (awdlDwellPhase & 15) == 15) ? 6 : socCh)
                                                     : ((!dataActive && !unicastActive && !hasData && (awdlDwellPhase & 3) == 3) ? 6 : socCh)));
    if (!awdlTuneCh && !rtgOnInfra && (dataActive || unicastActive || hasData) && socCh > 14 && wantCh <= 14) wantCh = socCh;
    if (awdlFollowPeerCh && !awdlTuneCh && socCh != 6u &&
        (!rtgOnInfra || llwStreamingNow || rtgActive || unicastActive) &&
        linkUp && tgtCh > 14 && awdlG2OffsetValid && ucPeer >= 0) {
        uint32_t g2Now = awdlG2NowUs();
        uint8_t sl = 0; uint32_t inUs = 0, remUs = 0;
        if (awdlPeerSlotAt(ucPeer, g2Now, sl, inUs, remUs)) {
            const AwdlPeer &ap = awdlPeers[ucPeer];
            uint8_t pCh = ap.schedCh[sl];
            uint8_t pNext = ap.schedCh[(sl + 1u) & 15u];
            uint32_t since149 = awdlLast149RocTick ? (uint32_t)(ticks - awdlLast149RocTick) : 1000u;
            bool followUcCh = rtgActive || hasData || unicastActive || llwStreamingNow ||
                              (awdlDataActiveUntil != 0 && (int32_t)(awdlDataActiveUntil - ticks) > 0);
            bool streamHomeOr149 = (llwStreamingNow || rtgActive) &&
                                   (awdlPeerHasCh(ucPeer, 149u) || awdlPeerHasCh(ucPeer, tgtCh));
            if (pCh == tgtCh && (pNext == tgtCh || remUs >= 4000u)) {
                wantCh = tgtCh;
            } else if (pCh == 149u && (pNext == 149u || remUs >= 5500u)) {
                wantCh = 149u;
            } else if (followUcCh && !streamHomeOr149 && pCh > 14u && pCh != tgtCh && pCh != 149u &&
                       (pNext == pCh || remUs > 6000u)) {
                wantCh = pCh;
            } else if (pNext == 149u && remUs <= 6000u && pCh != tgtCh) {
                wantCh = 149u;
            } else if (followUcCh && !streamHomeOr149 && pNext > 14u && pNext != tgtCh && pNext != 149u && remUs <= 6000u) {
                wantCh = pNext;
            } else if (pNext == tgtCh && remUs <= 10000u) {
                wantCh = tgtCh;
            } else {
                bool llwStreaming = awdlLlwRecent(1000u);
                uint32_t wHome = 0xffffffffu, sHome = 0, w149 = 0xffffffffu, s149 = 0;
                bool hasHome = awdlPeerNextCh(ucPeer, g2Now, tgtCh, wHome, sHome);
                bool has149 = awdlPeerNextCh(ucPeer, g2Now, 149u, w149, s149);
                uint8_t soonestCh = 0;
                for (uint8_t step = 1; step < 16u; step++) {
                    uint8_t c = ap.schedCh[(sl + step) & 15u];
                    if (c > 14u && (!streamHomeOr149 || c == tgtCh || c == 149u)) { soonestCh = c; break; }
                }
                if (hasHome && (!has149 || llwStreaming || (tgtCh != 149u && since149 < 450u) ||
                                (wHome < w149 && wHome <= 24000u && (hasData || since149 < 220u))))
                    wantCh = tgtCh;
                else if (followUcCh && !streamHomeOr149 && soonestCh && soonestCh != tgtCh && (hasData || awdlTxHead != awdlTxTail))
                    wantCh = soonestCh;
                else if (has149)
                    wantCh = 149u;
                else if (hasHome)
                    wantCh = tgtCh;
            }
        }
    } else if (!linkUp && awdlFollowPeerCh && !awdlTuneCh && socCh != 6u && awdlG2OffsetValid && ucPeer >= 0) {
        uint32_t g2Now = awdlG2NowUs();
        uint8_t sl = 0; uint32_t inUs = 0, remUs = 0;
        bool followUcCh = rtgActive || hasData || unicastActive || llwStreamingNow || dataActive;
        if (followUcCh && awdlPeerSlotAt(ucPeer, g2Now, sl, inUs, remUs)) {
            const AwdlPeer &ap = awdlPeers[ucPeer];
            uint8_t pCh = ap.schedCh[sl];
            uint8_t pNext = ap.schedCh[(sl + 1u) & 15u];
            bool stream149Only = (llwStreamingNow || rtgActive) && awdlPeerHasCh(ucPeer, 149u);
            if (stream149Only) {
                wantCh = 149u;
            } else if (pCh > 14u && (pNext == pCh || remUs >= 5500u)) {
                wantCh = pCh;
            } else if (pNext > 14u && remUs <= 6000u) {
                wantCh = pNext;
            } else {
                uint8_t soonestCh = 0;
                for (uint8_t step = 1; step < 16u; step++) {
                    uint8_t c = ap.schedCh[(sl + step) & 15u];
                    if (c > 14u) { soonestCh = c; break; }
                }
                if (soonestCh) wantCh = soonestCh;
                else wantCh = 149u;
            }
        }
    }
    if (linkUp && tgtCh == wantCh) {
        if (awdlKeepPmForSwitch || awdlPmState != 0) {
            if (portOpen && !fwDead) sendNullPm(false);
            awdlPmState = 0;
            awdlKeepPmForSwitch = false;
            awdlLastHomeTick = ticks;
        }
        // Keep AWDL RX filter/sniffer enabled on Home when Home == active AWDL channel (e.g. ch 149)
        // because this path never enters awdlRoc().
        if (!awdlPromiscOn && !scanWanted && !deauthPending) {
            awdlSetRxFilter(true);
            awdlPromiscOn = true;
        }
        awdlDrainTx(wantCh, false);
        if ((int32_t)(ticks - awdlNextDwellAt) >= 0) {
            awdlNextDwellAt = ticks + ((awdlFollowPeerCh && ucPeer >= 0) ? 16u : 160u);
            awdlDwellPhase++;
        }
        return;
    }
    if (awdlKeepPmForSwitch && homeHoldLimit != 0u && (uint32_t)(ticks - awdlLastHomeTick) >= homeHoldLimit) {
        if (awdlPromiscOn) {
            awdlSetRxFilter(false);
            awdlPromiscOn = false;
        }
        if (linkUp && portOpen && !fwDead) sendNullPm(false);
        awdlPmState = 0;
        awdlKeepPmForSwitch = false;
        awdlLastHomeTick = ticks;
        awdlHomeEvicts++;
        uint32_t homeCd = (!infraBusy && activeCd > 4u) ? 4u : activeCd;
        awdlNextDwellAt = ticks + homeCd;
        if (txStalled && fe.tx_space && fe.ctx) {
            txStalled = false;
            fe.tx_space(fe.ctx);
        }
        return;
    }
    bool foundSync = false;
    bool hasUrgentAf = false;
    if (awdlTxQ) {
        for (uint8_t idx = awdlTxTail; idx != awdlTxHead; idx = (uint8_t)((idx + 1) & (kAwdlTxQ - 1))) {
            const AwdlTxItem &item = awdlTxQ[awdlTxIdx[idx]];
            bool isBcastAwdlAf = (item.f[4] & 1) && item.len >= 40 && item.f[24] == 0x7f &&
                                 (item.f[30] == 0x00 || item.f[30] == 0x03);
            if ((!item.ch || item.ch == wantCh) && !isBcastAwdlAf) {
                hasUrgentAf = true;
                break;
    }
        }
    }
    bool hasUcastData = false;
    if (hasData) {
        uint16_t dn = (uint16_t)((awdlDataTxHead - awdlDataTxTail) & (kAwdlDataTxQ - 1));
        for (uint16_t k = 0; k < dn; k++) {
            const AwdlDataTxItem &item = awdlDataTxQ[awdlDataTxIdx[(awdlDataTxTail + k) & (kAwdlDataTxQ - 1)]];
            if (!(item.f[0] & 1)) { hasUcastData = true; break; }
        }
    }
    bool hasTx = (awdlTxQ && awdlTxHead != awdlTxTail) || hasData;
    bool offHome149 = (wantCh == 149u && linkUp && tgtCh > 14u && tgtCh != 149u);
    bool passiveSync149 = offHome149 && !hasTx && ucPeer < 0;
    bool activeUcast = unicastActive || hasUcastData || hasUrgentAf || ucPeer >= 0;
    bool offHomeBcastAlign = offHome149 && !activeUcast;
    if (!hasTx && !passiveSync149) awdlSyncConsecAlign = 0;
    bool holdAligned = awdlSyncAlignUntil != 0 && (int32_t)(ticks - awdlSyncAlignUntil) < 0;
    bool urgentReady = hasUrgentAf && (!holdAligned || (int32_t)(awdlSyncAlignUntil - ticks) > 80);
    bool waitHold = holdAligned && (!hasUcastData || awdlSyncAlignForData) && !urgentReady;
    if (scanCancelGuardUntil != 0) {
        if ((int32_t)(ticks - scanCancelGuardUntil) < 0) return;
        scanCancelGuardUntil = 0;
    }
    if (awdlKeepPmForSwitch || (int32_t)(ticks - awdlNextDwellAt) >= 0 ||
        (!waitHold && !awdlIdleOffHome && (hasTx || (awdlFollowPeerCh && ucPeer >= 0)) && (int32_t)(ticks - awdlRocEndAt) >= (int32_t)activeCd)) {
        awdlSyncAlignUntil = 0;
        awdlSyncAlignForData = false;
        uint32_t rocDwell = (wantCh == 6 && linkUp && tgtCh > 14) ? (awdlSocialCh == 6u ? 120u : 80u)
                                                                  : ((!linkUp && wantCh <= 14u) ? awdlTuneDwell : activeDwell);
        if (rtgOnInfra && wantCh == 149u) rocDwell = 100;
        if (wantCh > 14u && (wantCh == 149u || (awdlFollowPeerCh && ucPeer >= 0)) &&
            (hasTx || ucPeer >= 0 || passiveSync149) && awdlG2OffsetValid) {
            bool hasMcastData = false;
            uint32_t minWaitUs = 0xffffffffu, matchSpanUs = 0;
            uint32_t g2Now = awdlG2NowUs();
            uint32_t oldestDataAge = hasData ? (uint32_t)(ticks - awdlDataTxQ[awdlDataTxIdx[awdlDataTxTail]].queuedAt) : 0u;
            uint32_t syncCapMs = (wantCh != 149u && (llwStreamingNow || unicastActive || rtgActive) && awdlTuneDwell == 96u)
                                     ? activeDwell
                                     : 0u;
            if (hasData) {
                uint16_t n = (uint16_t)((awdlDataTxHead - awdlDataTxTail) & (kAwdlDataTxQ - 1));
                for (uint16_t k = 0; k < n; k++) {
                    const AwdlDataTxItem &item = awdlDataTxQ[awdlDataTxIdx[(awdlDataTxTail + k) & (kAwdlDataTxQ - 1)]];
                    if (item.f[0] & 1) { hasMcastData = true; continue; }
                    int pIdx = awdlPeerIndex(item.f);
                    uint32_t wUs = 0, sUs = 0;
                    if (pIdx >= 0 && awdlPeerNextCh(pIdx, g2Now, wantCh, wUs, sUs, syncCapMs)) {
                        foundSync = true;
                        if (wUs < minWaitUs) { minWaitUs = wUs; matchSpanUs = sUs; }
                    }
                }
                if (wantCh == 149u && hasMcastData && !foundSync)
                    foundSync = awdlBestSyncCh149(g2Now, minWaitUs, matchSpanUs, nullptr,
                                                  offHomeBcastAlign ? 150000u : 35000u);
            } else {
                bool needBcastSync = false;
    if (awdlTxQ) {
                    for (uint8_t idx = awdlTxTail; idx != awdlTxHead; idx = (uint8_t)((idx + 1) & (kAwdlTxQ - 1))) {
                        const AwdlTxItem &item = awdlTxQ[awdlTxIdx[idx]];
                        if (item.len >= 24 && !(item.f[4] & 1)) {
                            int pIdx = awdlPeerIndex(item.f + 4);
                            uint32_t wUs = 0, sUs = 0;
                            if (pIdx >= 0 && awdlPeerNextCh(pIdx, g2Now, wantCh, wUs, sUs, syncCapMs)) {
                                foundSync = true;
                                if (wUs < minWaitUs) { minWaitUs = wUs; matchSpanUs = sUs; }
    }
                        }
                    }
                }
                if (!foundSync && ucPeer >= 0) {
                    uint32_t wUs = 0, sUs = 0;
                    if (awdlPeerNextCh(ucPeer, g2Now, wantCh, wUs, sUs, syncCapMs)) {
                        foundSync = true;
                        minWaitUs = wUs;
                        matchSpanUs = sUs;
                    }
                }
                if (wantCh == 149u && (needBcastSync || passiveSync149) && !foundSync)
                    foundSync = awdlBestSyncCh149(g2Now, minWaitUs, matchSpanUs, nullptr,
                                                  offHomeBcastAlign ? 150000u : ((activeUcast || dataActive) ? 35000u : 110000u));
            }
            const uint32_t leadUs = offHomeBcastAlign ? 18000u : ((linkUp && portOpen) ? 10000u : 6000u);
            const uint32_t maxAlignUs = offHomeBcastAlign ? 520000u : ((activeUcast || hasData || dataActive) ? 35000u : 220000u);
            if (foundSync) {
                // Never defer twice without running a ROC, never starve aged data, and never align-wait active unicast data.
                if (!awdlPmState && (!unicastActive || !hasData) && !unassocActive && awdlSyncConsecAlign == 0 && (!hasData || oldestDataAge < 500u) &&
                    !awdlKeepPmForSwitch &&
                    minWaitUs > (leadUs + 2000u) && minWaitUs <= maxAlignUs) {
                    uint32_t waitMs = (minWaitUs - leadUs) / 1000u;
                    if (waitMs < 1u) waitMs = 1u;
                    awdlNextDwellAt = ticks + waitMs;
                    awdlSyncAlignUntil = awdlNextDwellAt;
                    awdlSyncAlignForData = hasUcastData;
                    awdlSyncAlignWaits++;
                    awdlSyncConsecAlign++;
                    return;
                }
                if (awdlFollowPeerCh && ucPeer >= 0 && linkUp && (!awdlPeerAllCh(ucPeer, wantCh) || wantCh != 149u)) {
                    uint32_t waitPart = (minWaitUs <= (leadUs + 2000u)) ? minWaitUs : 0u;
                    uint32_t spanMs = (waitPart + matchSpanUs) / 1000u + 2u;
                    bool llwStreaming = awdlLlwRecent(1000u);
                    uint32_t minSpan = (llwStreaming && wantCh == 149u && tgtCh > 14u && tgtCh != 149u) ? 14u : 22u;
                    if (spanMs < minSpan) spanMs = minSpan;
                    rocDwell = spanMs;
                } else if (offHomeBcastAlign) {
                    uint32_t waitPart = (minWaitUs <= (leadUs + 2000u)) ? minWaitUs : 0u;
                    uint32_t spanMs = (waitPart + matchSpanUs) / 1000u + 16u;
                    if (spanMs < 36u) spanMs = 36u;
                    rocDwell = spanMs;
                } else if (matchSpanUs >= 48000u) {
                    uint32_t spanMs = matchSpanUs / 1000u;
                    if (spanMs > rocDwell) rocDwell = spanMs;
                }
                uint32_t maxDwell = awdlRocDwellCapMs
                                        ? (((llwStreamingNow || unicastActive || rtgActive || unassocActive) && awdlTuneDwell == 96u && activeDwell > awdlRocDwellCapMs) ? activeDwell : awdlRocDwellCapMs)
                                        : (((llwStreamingNow || unicastActive || rtgActive || unassocActive) && awdlTuneDwell == 96u) ? activeDwell : 160u);
                if (wantCh != 149u && infraBusy && !llwStreamingNow && !unicastActive && maxDwell > 64u) maxDwell = 64u;
                if (wantCh == 149u && linkUp && tgtCh > 14u && tgtCh != 149u && maxDwell > 74u) maxDwell = 74u;
                if (rocDwell > maxDwell) rocDwell = maxDwell;
            }
        }
        if (linkUp && portOpen) {
            if (awdlPmState == 0) {
                sendNullPm(true);
                awdlPmState = 1;
                awdlPmAt = ticks;
                return;
            }
            if (awdlPmState == 1 && (uint32_t)(ticks - awdlPmAt) < 2u) return;
            awdlPmState = 2;
        } else {
            awdlPmState = 0;
        }
        bool keptPm = awdlKeepPmForSwitch;
        awdlKeepPmForSwitch = false;
        uint32_t cap149 = foundSync ? 74u : 32u;
        if (offHome149 && rocDwell > cap149) rocDwell = cap149;
        awdlAcqRc = awdlRoc(true, wantCh, rocDwell + (offHome149 ? (foundSync ? 16u : 40u) : (rocDwell >= 360u ? 48u : 120u)));
        if (awdlAcqRc == 0) {
            awdlRocActive = true;
            awdlRocAborting = false;
            awdlRocGrantSeen = false;
            awdlGrantAtTick = ticks ? ticks : 1u;
            awdlRocCh = wantCh;
            awdlRocDwell = rocDwell;
            awdlRocStartAt = ticks;
            if (wantCh == 149u) { awdlLast149RocTick = ticks; awdlRoc149++; }
            else if (wantCh == 153u) awdlRoc153++;
            awdlRocEndAt = ticks + 600;
            awdlRocCount++;
            awdlDwellPhase++;
            awdlSyncConsecAlign = 0;
        } else {
            if (awdlPromiscOn) {
                awdlSetRxFilter(false);
                awdlPromiscOn = false;
            }
            if (keptPm && linkUp && portOpen && !fwDead) {
                sendNullPm(false);
                awdlPmState = 0;
                awdlLastHomeTick = ticks;
            }
            awdlNextDwellAt = ticks + (awdlAcqRc == -12 ? 1000u : activeCd);
            awdlSyncConsecAlign = 0;
        }
    }
}
