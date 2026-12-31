// <wtl> project: wtlwireless | file: tests/hwtrace/trace_main.cpp | author: watchthelight </wtl>
// Drives the real WTLWireless code against the fake MT7925 and writes the hardware trace.
// usage: hwtrace <trace.txt> [--cov <functions.txt>] [--props] [--pcidev hex] [--ops6] [--oldset]
//        [--chip 7925|7927] [--chipid hex] [--lnkctl hex] [--bootarg key=value]

#include "model.h"
#include <hw_shim.h>
#include <signal.h>
#if __has_include("WTLWireless.hpp")
#include "WTLWireless.hpp"
typedef WTLWireless Core;
#define CORE_SCOPE "WTLWireless::"
#else   // a tree from before the rename (compare.sh with an older ref)
#include "MtkWlan.hpp"
typedef MtkWlan Core;
#define CORE_SCOPE "MtkWlan::"
#endif

void hw_set_props(bool on);
const std::string &hw_trace_text();

namespace {
// built on first use: instrumented static initialisers in the driver call the hook before main
std::set<void *> &covSet() { static std::set<void *> *s = new std::set<void *>; return *s; }
const char *g_tracePath = nullptr;

void writeTrace() {
    if (!g_tracePath) return;
    FILE *f = fopen(g_tracePath, "w");
    if (!f) return;
    const std::string &s = hw_trace_text();
    fwrite(s.data(), 1, s.size(), f);
    fclose(f);
}

void onCrash(int sig) {
    hw_trace("CRASH signal %d", sig);
    writeTrace();
    _exit(3);
}

void writeCoverage(const char *path) {
    std::set<std::string> names;
    for (void *fn : covSet()) {
        Dl_info di;
        if (!dladdr(fn, &di) || !di.dli_sname) continue;
        int st = 0;
        char *dm = abi::__cxa_demangle(di.dli_sname, nullptr, nullptr, &st);
        std::string n = st == 0 && dm ? dm : di.dli_sname;
        free(dm);
        size_t p = n.find('(');
        if (p != std::string::npos && n.compare(0, 11, "(anonymous ") != 0) n.resize(p);
        if (n.compare(0, sizeof(CORE_SCOPE) - 1, CORE_SCOPE) == 0 || n.compare(0, 4, "mtk_") == 0 || n.compare(0, 11, "(anonymous ") == 0 ||
            n.compare(0, 5, "Msg::") == 0)
            names.insert(n);
    }
    FILE *f = fopen(path, "w");
    if (!f) return;
    for (const std::string &n : names) fprintf(f, "%s\n", n.c_str());
    fclose(f);
}

// Tick the driver until done() or n ticks have passed; returns the ticks used
template <class F> int tickUntil(Core *d, int n, F done) {
    int i = 0;
    while (i < n && !done()) { d->tick(); i++; }
    return i;
}
}

extern "C" {
__attribute__((no_instrument_function)) void __cyg_profile_func_enter(void *fn, void *) { covSet().insert(fn); }
__attribute__((no_instrument_function)) void __cyg_profile_func_exit(void *, void *) {}
}

// --ops6: the v6 calls against the older ones, while joined. Extra lines, so never part of the compared trace.
static bool g_ops6 = false;
static bool g_awdlStab = false;
static bool g_awdlReview = false;

static void checkAwdlReview(Core *d) {
    // 1. rocTok wrap stays in 1..0x7f so grants are never routed to AWDL
    d->coreDisconnect();
    tickUntil(d, 20, [] { return false; });
    d->rocTok = 127;
    d->awdlRocGrants = 0;
    mtk_join_params jp = {};
    jp.version = MTK_USER_API_VERSION;
    jp.key_type = MTK_KEY_NONE;
    jp.ssid_len = (uint8_t)strlen("WTL-OPEN-5G");
    memcpy(jp.ssid, "WTL-OPEN-5G", jp.ssid_len);
    if (d->coreJoin(&jp) != 0) hw_trace("UNEXPECTED awdl_review coreJoin");
    tickUntil(d, 3000, [&] { return d->joinState == 5 || (d->joinState == 0 && d->joinFailures); });
    if (d->joinState != 5 || d->rocTok != 1 || !d->rocGrant || d->awdlRocGrants != 0)
        hw_trace("UNEXPECTED awdl_review roctok state=%u tok=%u grant=%d awdl_grants=%u",
                 d->joinState, d->rocTok, d->rocGrant, d->awdlRocGrants);
    else
        hw_trace("AWDL_REVIEW roctok_wrap ok");

    // 2. rxFrame() rejects HDR_TRANS frames shorter than 14 bytes (10, 12, 13) with AWDL off and on
    for (int mode = 0; mode < 2; mode++) {
        d->awdlOn = (mode != 0);
        for (uint32_t flen : { 10u, 12u, 13u }) {
            uint8_t pkt[64] = {};
            uint32_t total = 32u + flen;
            pkt[0] = (uint8_t)total; pkt[1] = (uint8_t)(total >> 8);
            pkt[8] = 1u << 7;   // RXD2 HDR_TRANS
            d->rxCtrl = 1u << 30;
            uint32_t bad0 = d->rxBad, tr0 = d->rxTrans;
            d->rxFrame(pkt, total);
            if (d->rxBad != bad0 + 1 || d->rxTrans != tr0)
                hw_trace("UNEXPECTED awdl_review rx_short mode=%d flen=%u bad=%u/%u tr=%u/%u",
                         mode, flen, d->rxBad, bad0, d->rxTrans, tr0);
        }
    }
    d->awdlOn = false;
    hw_trace("AWDL_REVIEW rx_short ok");

    // Enable AWDL (allocates awdlTxQ and awdlDataTxQ on demand)
    const uint8_t awdlMac[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
    if (Core::opAwdlSetState(d, 1, awdlMac, 149) != 0 || !d->awdlTxQ || !d->awdlDataTxQ) {
        hw_trace("UNEXPECTED awdl_review setState/alloc");
        return;
    }

    // 3. awdlRxBaReorder() drops out-of-order A-MSDU > 1600 bytes instead of truncating
    const uint8_t peer0[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x10 };
    d->awdlRxBaStart(0, peer0, 2, 0, 10, 64);
    uint8_t bigPay[1700] = {};
    uint32_t buf0 = d->awdlBaBuf;
    bool handled = d->awdlRxBaReorder(peer0, 0, 11, awdlMac, peer0, bigPay, sizeof(bigPay), true);
    if (!handled || d->awdlRxBa[0].n != 0 || d->awdlBaBuf != buf0)
        hw_trace("UNEXPECTED awdl_review ba_oversize handled=%d n=%u buf=%u/%u",
                 handled, d->awdlRxBa[0].n, d->awdlBaBuf, buf0);
    else
        hw_trace("AWDL_REVIEW ba_oversize ok");
    d->awdlRxBaStopSlot(0, false);

    // 4. noteAwdlPeer() double eviction inside inDispatch preserves original evictMac and stops local RX BA
    for (int i = 0; i < Core::kAwdlMaxPeers; i++) {
        memset(&d->awdlPeers[i], 0, sizeof(d->awdlPeers[i]));
        d->awdlPeers[i].used = true;
        d->awdlPeers[i].active = true;
        d->awdlPeers[i].wcid = (uint16_t)(Core::kAwdlPeerBaseWcid + i);
        d->awdlPeers[i].lastSeen = (uint32_t)(100 + i);
        d->awdlPeers[i].mac[0] = 0x02;
        d->awdlPeers[i].mac[5] = (uint8_t)(0x10 + i);
    }
    d->awdlRxBaStart(0, peer0, 2, 0, 1, 64);
    const uint8_t new1[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0xfe };
    const uint8_t new2[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0xfd };
    d->inDispatch = true;
    d->noteAwdlPeer(new1, true);
    d->noteAwdlPeer(new2, true);
    d->inDispatch = false;
    if (d->awdlRxBa[0].active || !d->awdlPeers[0].pendingEvict ||
        memcmp(d->awdlPeers[0].evictMac, peer0, 6) != 0)
        hw_trace("UNEXPECTED awdl_review evict_defer rxba=%d pe=%d",
                 d->awdlRxBa[0].active, d->awdlPeers[0].pendingEvict);
    size_t evMark = hw_trace_text().size();
    d->awdlEnsurePeers();
    std::string evSeg = hw_trace_text().substr(evMark);
    size_t s1 = evSeg.find("MCU uni cid 0x03");
    size_t s2 = s1 == std::string::npos ? std::string::npos : evSeg.find("MCU uni cid 0x03", s1 + 1);
    if (d->awdlPeers[0].pendingEvict || s1 == std::string::npos || s2 == std::string::npos)
        hw_trace("UNEXPECTED awdl_review evict_apply pe=%d s1=%zu s2=%zu", d->awdlPeers[0].pendingEvict, s1, s2);
    else
        hw_trace("AWDL_REVIEW peer_evict ok");

    // 5. ADDBA channel follows awdlSocialCh (44) and stays on 149 for 153/153/149 when home is ch 36
    d->awdlTxHead = d->awdlTxTail = 0;
    d->awdlPeers[0].hasTxsSeq = true;
    d->awdlPeers[0].lastTxsSeq = 5;
    d->awdlPeers[0].schedPres = 4;
    for (int i = 0; i < 16; i++)
        d->awdlPeers[0].schedCh[i] = (i % 3 == 2) ? 149 : 153;
    d->awdlRocActive = false;
    d->awdlScanRunning = false;
    d->tgtCh = 36;
    d->awdlSocialCh = 44;
    d->awdlTxBaRequest(0, 0);
    uint8_t ch44 = (d->awdlTxHead != d->awdlTxTail) ? d->awdlTxQ[d->awdlTxIdx[d->awdlTxTail]].ch : 0;
    d->awdlTxHead = d->awdlTxTail = 0;
    d->awdlSocialCh = 149;
    d->awdlTxBaRequest(0, 0);
    uint8_t ch149 = (d->awdlTxHead != d->awdlTxTail) ? d->awdlTxQ[d->awdlTxIdx[d->awdlTxTail]].ch : 0;
    if (ch44 != 44 || ch149 != 149)
        hw_trace("UNEXPECTED awdl_review addba_ch ch44=%u ch149=%u", ch44, ch149);
    else
        hw_trace("AWDL_REVIEW addba_ch ok");
    d->awdlTxHead = d->awdlTxTail = 0;

    // 6. Deep-idle off-home ROC pacing vs recent-idle pacing
    for (int i = 0; i < Core::kAwdlMaxPeers; i++) memset(&d->awdlPeers[i], 0, sizeof(d->awdlPeers[i]));
    d->awdlDataActiveUntil = d->awdlUnicastActiveUntil = d->awdlRtgUntil = 0;
    d->awdlLastDataRxTick = d->awdlLastDataDrainTick = d->awdlLlwLastRxTick = d->awdlLlwLastTxTick = 0;
    d->awdlTuneCooldown = 40;
    d->awdlNextDwellAt = d->ticks;
    d->awdlRocActive = false;
    d->awdlPmState = 0;
    uint32_t deep0 = d->awdlRocCount;
    for (int i = 0; i < 1000; i++) {
        d->lastInfraTrafficAt = d->ticks;
        d->tick();
    }
    uint32_t deepRocs = d->awdlRocCount - deep0;
    d->awdlAbortNow(true);
    d->awdlLastDataRxTick = d->ticks;
    d->awdlNextDwellAt = d->ticks;
    d->awdlPmState = 0;
    uint32_t warm0 = d->awdlRocCount;
    for (int i = 0; i < 1000; i++) {
        d->lastInfraTrafficAt = d->ticks;
        d->tick();
    }
    uint32_t warmRocs = d->awdlRocCount - warm0;
    if (deepRocs == 0 || deepRocs > 3 || warmRocs <= deepRocs)
        hw_trace("UNEXPECTED awdl_review deep_idle deep=%u warm=%u", deepRocs, warmRocs);
    else
        hw_trace("AWDL_REVIEW deep_idle_pacing ok deep=%u warm=%u", deepRocs, warmRocs);

    // 7. Single UNI_ROC timeout (-12) backs off for 1 s
    d->awdlAbortNow(true);
    d->awdlPmState = 2;
    d->awdlNextDwellAt = d->ticks;
    uint32_t toTick = d->ticks;
    g_model->dropNextUniAck = true;
    d->awdlService();
    if (d->awdlAcqRc != -12 || (int32_t)(d->awdlNextDwellAt - toTick) < 900)
        hw_trace("UNEXPECTED awdl_review roc_backoff rc=%d delta=%d", d->awdlAcqRc, (int32_t)(d->awdlNextDwellAt - toTick));
    else
        hw_trace("AWDL_REVIEW roc_timeout_backoff ok delta=%d", (int32_t)(d->awdlNextDwellAt - toTick));
    d->uniCmdTimeouts = 0;
    d->fwDead = false;
    d->awdlPmState = 0;
    Core::opAwdlSetState(d, 0, awdlMac, 149);
}

static void checkAwdlStability(Core *d) {
    // 1. Idle off-home AWDL ROC pacing & PSF non-bypass
    const uint8_t awdlMac[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
    if (Core::opAwdlSetState(d, 1, awdlMac, 149) != 0 || !d->awdlOn || !d->awdlVifUp) {
        hw_trace("UNEXPECTED awdl_stab setState");
        return;
    }
    d->awdlDataActiveUntil = 0;
    d->awdlUnicastActiveUntil = 0;
    d->awdlRtgUntil = 0;
    d->awdlLlwLastRxTick = 0;
    d->awdlLlwLastTxTick = 0;
    uint8_t psf[48] = {};
    psf[0] = 0xd0;
    memset(psf + 4, 0xff, 6);
    memcpy(psf + 10, awdlMac, 6);
    psf[24] = 0x7f; psf[25] = 0x00; psf[26] = 0x17; psf[27] = 0xf2; psf[28] = 0x08; psf[29] = 0x10; psf[30] = 0x00;
    d->awdlNextDwellAt = d->ticks;
    uint32_t roc0 = d->awdlRocCount;
    for (int i = 0; i < 1000; i++) {
        if (i % 110 == 0) Core::opAwdlTxAction(d, psf, sizeof(psf), 149);
        d->lastInfraTrafficAt = d->ticks;
        d->tick();
    }
    uint32_t idleRocs = d->awdlRocCount - roc0;
    if (idleRocs == 0 || idleRocs > 6) hw_trace("UNEXPECTED awdl_stab idle_rocs %u (want 1..6)", idleRocs);
    // Queue MIF (0x03) while idle off-ROC cooldown > 40 ms -> must wake immediately
    d->awdlAbortNow(true);
    d->awdlNextDwellAt = d->ticks + 180;
    uint8_t mif[48] = {};
    memcpy(mif, psf, sizeof(mif));
    mif[30] = 0x03;
    Core::opAwdlTxAction(d, mif, sizeof(mif), 149);
    if ((int32_t)(d->awdlNextDwellAt - d->ticks) > 40)
        hw_trace("UNEXPECTED awdl_stab mif_wake next=%u ticks=%u", d->awdlNextDwellAt, d->ticks);
    // Clear MIF and activity windows for the remaining tests
    d->awdlTxHead = d->awdlTxTail = 0;
    d->awdlDataActiveUntil = 0;
    d->awdlUnicastActiveUntil = 0;
    hw_trace("AWDL_STAB idle_pacing ok rocs=%u", idleRocs);

    // 2. Refused ROC immediate exit
    d->awdlRocActive = true;
    d->awdlRocAborting = false;
    d->awdlRocGrantSeen = false;
    d->awdlRocGrant = false;
    d->awdlRocTok = 0x85;
    d->awdlRocCh = 149;
    d->awdlRocEndAt = d->ticks + 600;
    g_model->injectAwdlRocGrant(0x85, 1);
    d->tick();
    if (d->awdlRocActive) hw_trace("UNEXPECTED awdl_stab refused_roc still active");
    hw_trace("AWDL_STAB refused_roc ok");

    // 3. Scan <-> AWDL ROC clean handoff & sequenced EVENT_SCAN_DONE
    d->awdlRocActive = true;
    d->awdlRocGrantSeen = true;
    d->awdlRocAborting = false;
    d->awdlRocCh = 149;
    d->awdlRocTok = 0x86;
    d->awdlRocStartAt = d->ticks;
    d->awdlRocEndAt = d->ticks + 200;
    d->awdlPromiscOn = true;
    d->awdlSnifferOn = true;
    d->awdlPmState = 2;
    d->awdlDataActiveUntil = 0;
    d->awdlUnicastActiveUntil = 0;
    d->awdlRtgUntil = 0;
    d->awdlLlwLastRxTick = 0;
    d->awdlLlwLastTxTick = 0;
    d->lastFullScanOkAt = 0;
    d->scanRunning = false;
    d->scanDone = false;
    size_t mark = hw_trace_text().size();
    d->coreScan();
    tickUntil(d, 15, [&] { return d->scanRunning; });
    std::string seg = hw_trace_text().substr(mark);
    size_t pSnif = seg.find("MCU uni cid 0x24");
    size_t pBand = seg.find("MCU uni cid 0x08");
    size_t pRocAb = seg.find("MCU uni cid 0x27");
    size_t pScan = seg.find("MCU uni cid 0x16");
    if (pSnif == std::string::npos || pBand == std::string::npos || pRocAb == std::string::npos || pScan == std::string::npos ||
        !(pSnif < pRocAb && pBand < pRocAb && pRocAb < pScan))
        hw_trace("UNEXPECTED awdl_stab handoff order snif=%zu band=%zu rocab=%zu scan=%zu", pSnif, pBand, pRocAb, pScan);
    if (d->awdlSnifferOn || d->awdlPromiscOn || d->awdlPmState != 0)
        hw_trace("UNEXPECTED awdl_stab post_scan_state snif=%d prom=%d pm=%u", d->awdlSnifferOn, d->awdlPromiscOn, d->awdlPmState);
    uint32_t dlen = 0;
    while (d->rxPoll(d->rxMcu, &dlen)) d->rxRelease(d->rxMcu);
    // Test sequenced EVENT_SCAN_DONE rejection/accept
    d->scanRunning = true;
    d->scanDone = false;
    d->scanDoneAt = 0;
    d->scanStartedAt = d->ticks;
    d->scanActiveSeq = 0x85;
    uint32_t stale0 = d->scanStaleSeq;
    g_model->injectScanDone(0x84);
    d->tick();
    if (d->scanDone || d->scanStaleSeq != stale0 + 1)
        hw_trace("UNEXPECTED awdl_stab stale_scan_done done=%d stale=%u/%u", d->scanDone, d->scanStaleSeq, stale0);
    g_model->injectScanDone(0x85);
    d->tick();
    if (!d->scanDone) hw_trace("UNEXPECTED awdl_stab valid_scan_done rejected");
    d->scanRunning = false;
    d->scanDone = false;
    d->scanDoneAt = 0;
    d->scanWanted = false;
    d->userScanPending = false;
    hw_trace("AWDL_STAB handoff_and_seq ok stale=%u", d->scanStaleSeq);

    // 4. Active peer eviction inside inDispatch
    for (int i = 0; i < Core::kAwdlMaxPeers; i++) {
        memset(&d->awdlPeers[i], 0, sizeof(d->awdlPeers[i]));
        d->awdlPeers[i].used = true;
        d->awdlPeers[i].active = true;
        d->awdlPeers[i].wcid = (uint16_t)(Core::kAwdlPeerBaseWcid + i);
        d->awdlPeers[i].lastSeen = (uint32_t)(100 + i);
        d->awdlPeers[i].mac[0] = 0x02;
        d->awdlPeers[i].mac[5] = (uint8_t)(0x10 + i);
    }
    const uint8_t oldMac0[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x10 };
    const uint8_t newMac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0xfe };
    d->inDispatch = true;
    d->noteAwdlPeer(newMac, true);
    d->inDispatch = false;
    if (!d->awdlPeers[0].pendingEvict || memcmp(d->awdlPeers[0].evictMac, oldMac0, 6) != 0)
        hw_trace("UNEXPECTED awdl_stab evict_deferred flag=%d", d->awdlPeers[0].pendingEvict);
    size_t evMark = hw_trace_text().size();
    d->awdlEnsurePeers();
    std::string evSeg = hw_trace_text().substr(evMark);
    size_t s1 = evSeg.find("MCU uni cid 0x03");
    size_t s2 = s1 == std::string::npos ? std::string::npos : evSeg.find("MCU uni cid 0x03", s1 + 1);
    if (d->awdlPeers[0].pendingEvict || s1 == std::string::npos || s2 == std::string::npos)
        hw_trace("UNEXPECTED awdl_stab evict_apply pending=%d s1=%zu s2=%zu", d->awdlPeers[0].pendingEvict, s1, s2);
    hw_trace("AWDL_STAB peer_evict ok");

    // 5. fwDead after 2 uniCmd timeouts + fast reload without ticks % 1000 wait + post-mortem cid + state cleanup
    d->uniCmdTimeouts = 0;
    d->fwDead = false;
    uint8_t dummy[8] = {};
    g_model->dropNextUniAck = true;
    d->uniCmd(0x27, dummy, sizeof(dummy), false, nullptr, 0, nullptr);
    if (d->fwDead) hw_trace("UNEXPECTED awdl_stab fwDead after 1 timeout");
    g_model->dropNextUniAck = true;
    d->uniCmd(0x27, dummy, sizeof(dummy), false, nullptr, 0, nullptr);
    if (!d->fwDead || d->lastTimeoutCid != 0x27)
        hw_trace("UNEXPECTED awdl_stab fwDead=%d cid=0x%02x after 2 timeouts", d->fwDead, d->lastTimeoutCid);
    d->awdlSnifferOn = true;
    d->awdlPmState = 2;
    d->awdlRocActive = true;
    d->ticks = 123;
    d->stallService();
    if (d->fwDead || d->awdlSnifferOn || d->awdlPmState != 0 || d->awdlRocActive)
        hw_trace("UNEXPECTED awdl_stab fast_reload dead=%d snif=%d pm=%u roc=%d", d->fwDead, d->awdlSnifferOn, d->awdlPmState, d->awdlRocActive);
    if (hw_trace_text().find("PROP MtkStallPostMortem firmware unresponsive | cid 0x27") == std::string::npos)
        hw_trace("UNEXPECTED awdl_stab post_mortem missing cid 0x27");
    hw_trace("AWDL_STAB fwdead_reload ok");
}
#ifdef MTK_CORE_API_V6
static void checkOps6(Core *d) {
    const mtk_core_ops_v6 *o = &Core::kOpsV6;
    if (o->v5.v4.v3.v2.v1.version != MTK_CORE_API_V6 || o->v5.v4.v3.v2.v1.size != sizeof(*o)) hw_trace("UNEXPECTED ops6 header");
    mtk_chip_info ci;
    memset(&ci, 0xee, sizeof(ci));
    ci.size = sizeof(ci);
    int rc = o->get_chip_info(d, &ci);
    hw_trace("OPS6 chip rc %d %s id %04x pci %04x bands %u/%u nss %u/%u bw %u/%u he %u/%u eht %u/%u fw '%s'", rc, ci.name, ci.chip_id,
             ci.pci_device, ci.bands, ci.hw_bands, ci.nss, ci.hw_nss, ci.max_bw, ci.hw_max_bw, ci.he, ci.hw_he, ci.eht, ci.hw_eht,
             ci.fw_version);
    if (rc || ci.size != sizeof(ci) || !ci.fw_version[0]) hw_trace("UNEXPECTED ops6 chip info");
    mtk_chip_info part;
    memset(&part, 0xee, sizeof(part));
    part.size = 8;                                         // an older caller: only size, chip_id and pci_device are written
    rc = o->get_chip_info(d, &part);
    if (rc || part.size != 8 || part.chip_id != ci.chip_id || (uint8_t)part.name[0] != 0xee) hw_trace("UNEXPECTED ops6 short chip info");

    uint8_t old[64];
    mtk_chan ch[64];
    uint32_t n1 = 0, n2 = 0, same = 0, dfs = 0, passive = 0, five = 0;
    o->v5.v4.v3.get_channels(d, old, 64, &n1);
    rc = o->get_channels2(d, ch, 64, &n2);
    for (uint32_t i = 0; i < n2 && i < n1; i++) {
        bool ok = ch[i].chan == old[i] && ch[i].center == old[i] && ch[i].bw == MTK_BW_20 &&
                  ch[i].band == (old[i] > 14 ? MTK_CHAN_5G : MTK_CHAN_2G) &&
                  !!(ch[i].flags & MTK_CHAN_F_DFS) == (old[i] >= 52 && old[i] <= 144);
        same += ok;
        dfs += !!(ch[i].flags & MTK_CHAN_F_DFS);
        passive += !!(ch[i].flags & MTK_CHAN_F_PASSIVE);
        five += ch[i].band == MTK_CHAN_5G;
    }
    hw_trace("OPS6 channels rc %d %u (old %u) agree %u 5g %u dfs %u passive %u", rc, n2, n1, same, five, dfs, passive);
    if (rc || !n2 || n1 != n2 || same != n2) hw_trace("UNEXPECTED ops6 channels");

    mtk_link_info li;
    mtk_chan lc;
    o->v5.v4.v3.v2.v1.get_link_info(d, &li);
    rc = o->get_link_chan(d, &lc);
    hw_trace("OPS6 link rc %d up %u band %u chan %u bw %u center %u flags %u", rc, li.up, lc.band, lc.chan, lc.bw, lc.center, lc.flags);
    if (li.up ? (rc || lc.chan != li.channel || lc.bw != li.bw || lc.center != li.center || lc.band != (li.channel > 14 ? 1 : 0)) : rc != -2)
        hw_trace("UNEXPECTED ops6 link chan");
}
#else
static void checkOps6(Core *) { hw_trace("UNEXPECTED ops6 asked of a core without it"); }
#endif

int main(int argc, char **argv) {
    const char *covPath = nullptr;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--cov") && i + 1 < argc) covPath = argv[++i];
        else if (!strcmp(argv[i], "--props")) hw_set_props(true);
        else if (!strcmp(argv[i], "--ops6")) g_ops6 = true;
        else if (!strcmp(argv[i], "--awdl-stability")) g_awdlStab = true;
        else if (!strcmp(argv[i], "--awdl-review")) g_awdlReview = true;
        else if (!strcmp(argv[i], "--oldset")) g_hw_old_set = true;
        else if (!strcmp(argv[i], "--chip") && i + 1 < argc) g_hw_chip = (uint16_t)strtoul(argv[++i], nullptr, 16);
        else if (!strcmp(argv[i], "--chipid") && i + 1 < argc) g_hw_chipid_raw = (int)strtoul(argv[++i], nullptr, 16);
        else if (!strcmp(argv[i], "--lnkctl") && i + 1 < argc) g_hw_lnkctl = (int)strtoul(argv[++i], nullptr, 16);
        else if (!strcmp(argv[i], "--bootarg") && i + 1 < argc) hw_set_bootarg(argv[++i]);
        else if (!strcmp(argv[i], "--pcidev") && i + 1 < argc) g_hw_pci_device = (uint16_t)strtoul(argv[++i], nullptr, 16);
        else g_tracePath = argv[i];
    }
    if (!g_tracePath) { fprintf(stderr, "usage: hwtrace <trace.txt> [--cov file] [--props] [--pcidev hex]\n"); return 2; }
    for (int s : { SIGSEGV, SIGBUS, SIGABRT, SIGILL, SIGFPE, SIGTRAP }) signal(s, onCrash);

    g_model = new Mt7925Model;
    IOPCIDevice *pci = new IOPCIDevice;
    Core *d = new Core;
    d->init();

    // 1. PCI start: BAR0, ownership handshake, CHIPID gate, then hwStart (WFSYS reset, rings, prefetch, IRQ mask,
    //    patch and RAM download) and hwInit (NIC capability, MDP, DEV_INFO, domain, CLC, SKU, RTS, RX filter)
    hw_trace("PHASE start");
    d->start(pci);
    bool up = d->timer != nullptr && !d->fwDead;

    if (up) {
        // 2. the tick starts the first firmware scan; the fake air answers with three beacons and SCAN_DONE
        hw_trace("PHASE scan");
        tickUntil(d, 3000, [&] { return d->scanEverDone; });

        // 3. join the open 5 GHz AP through the connection manager (as the user client would ask): BSS_INFO, STA_REC,
        //    ROC, auth, assoc, then BSS_INFO and STA_REC for the link
        hw_trace("PHASE join");
        mtk_join_params jp = {};
        jp.version = MTK_USER_API_VERSION;
        jp.key_type = MTK_KEY_NONE;
        jp.ssid_len = (uint8_t)strlen("WTL-OPEN-5G");
        memcpy(jp.ssid, "WTL-OPEN-5G", jp.ssid_len);
        if (d->coreJoin(&jp) != 0) hw_trace("UNEXPECTED coreJoin");
        tickUntil(d, 3000, [&] { return d->joinState == 5 || (d->joinState == 0 && d->joinFailures); });
        tickUntil(d, 50, [] { return false; });
        if (g_ops6) checkOps6(d);
        if (g_awdlStab) checkAwdlStability(d);
        if (g_awdlReview) checkAwdlReview(d);

        // 4. leave: deauth, STA_REC remove, BSS_INFO off
        hw_trace("PHASE disconnect");
        d->coreDisconnect();
        tickUntil(d, 20, [] { return false; });

        // 5. a new country: channel domain, CLC and per-rate power again
        hw_trace("PHASE country");
        Core::opSetCountry(d, "DE");
        tickUntil(d, 400, [&] { return !d->countryPending; });

        // 6. register windows: first and last word of every fixed window, the L1 and L2 remap paths, a direct offset
        hw_trace("PHASE regmap");
        static const struct { uint32_t phys, maps, size; } kProbe[] = {
#include "regmap_probe.inc"
        };
        for (const auto &w : kProbe) {
            d->rr(w.phys);
            if (w.maps + w.size <= 0x200000) d->rr(w.phys + w.size - 4);
        }
        for (uint32_t a : { 0x18000000u, 0x18011100u, 0x70010200u, 0x7c3ffffcu, 0x60000000u, 0x83000010u, 0x00001000u })
            d->rr(a);
        d->wr(0x18011100u, 0x2);
        d->wr(0x60000004u, 0x1);

        // 7. supervisor reload: chip reset and firmware download a second time over the existing rings
        hw_trace("PHASE reload");
        int rc = d->reload("hwtrace");
        hw_trace("RELOAD rc %d", rc);
    }

    // 8. restart: quiesce (driver own, DMA off, WFSYS reset), then stop
    hw_trace("PHASE shutdown");
    d->systemWillShutdown(kIOMessageSystemWillRestart);
    if (g_awdlReview) {
        d->scanRunning = true;
        d->awdlOn = true;
        d->quiesce("second");
        if (!d->scanRunning || !d->awdlOn)
            hw_trace("UNEXPECTED awdl_review quiesce_second scan=%d awdl=%d", d->scanRunning, d->awdlOn);
        else
            hw_trace("AWDL_REVIEW quiesce_second ok");
        d->scanRunning = false;
        d->awdlOn = false;
    }
    hw_trace("PHASE stop");
    d->stop(pci);

    hw_trace("RESULT up %d join_state %u joins %u scans %u links %u", up, d->joinState, d->joins, d->scans, d->joinedOnce);
    writeTrace();
    if (covPath) writeCoverage(covPath);
    return 0;
}
