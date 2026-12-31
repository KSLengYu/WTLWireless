// <wtl> project: wtlwireless | file: src/native/WTLWirelessNative.cpp | author: watchthelight </wtl>
// SPDX-License-Identifier: ISC
// See WTLWirelessNative.hpp. The start sequence, the CoreCapture option values and the request allow-list are adapted from
// ga403wm-hackintosh kexts/itlmt7925Native/itlmt7925_wifi.cpp (BSD-3-Clause-Clear, Copyright (c) 2026 thanhnndev and
// contributors); every offset was re-read in the 25G241 dump (the kcabi dump of 25G241) before use.
#include "WTLWirelessNative.hpp"
#define MTK_NATIVE_VERSION "0.15.5"   // also Info.plist (build.sh checks they match)
#include "WTLWirelessNativeIf.hpp"
#if MTK_HAS_AWDL
#include "WTLWirelessAwdlIf.hpp"
#include "WTLWirelessLlwIf.hpp"
#endif
#include "MtkNativeAbi.hpp"
#include "MtkNativeTrace.hpp"
#include "MtkAbiCompat.h"
#include <IOKit/IOLib.h>
#include <IOKit/IOMessage.h>
#include <IOKit/network/IONetworkMedium.h>
#include <net/ethernet.h>
#include <pexpert/pexpert.h>
#include <string.h>

#define super IO80211Controller
OSDefineMetaClassAndStructors(WTLWirelessNative, IO80211Controller)

namespace {
const char kOwnerId[] = "org.watchthelight.WTLWireless.Native";
const int kProhibited = 0x3a;              // ENOTSUP, what Apple's driver answers for a refused request

template <typename T>
inline void put(uint8_t *block, size_t off, T v) { memcpy(block + off, &v, sizeof(v)); }
inline void rel(void *o) { if (o) ((OSObject *)o)->release(); }

// Requests the controller or the interface answer with a handler whose layout was read from Apple's driver. Everything else is
// refused with ENOTSUP, which userland treats as "not supported" and carries on (the reference's call recorder proved it).
bool commandAllowed(int cmd, bool allowAwdl, bool allowRanging) {
    switch (cmd) {
    case 0x2b: case 0x2c:                                   // DRIVER_VERSION, HARDWARE_VERSION (updateStaticProperties)
    case 0x0c: case 0x13: case 0x33:                        // CARD_CAPABILITIES, POWER, COUNTRY_CODE
    case 0x04: case 0x05: case 0x08: case 0x0f: case 0x10:  // CHANNEL, POWERSAVE, (0x8), OP_MODE, RSSI
    case 0x16b: case 0x1d5: case 0x200:                     // USB_HOST_NOTIFICATION, OS_FEATURE_FLAGS, INFRA_ENUMERATED
    case 0x1b: case 0xfe:                                   // SUPPORTED_CHANNELS, HW_SUPPORTED_CHANNELS
    case 0x1b9: case 0x1b3:                                 // WCL_SCAN_REQ, WCL_SCAN_ABORT: the Family asks before calling slots 603/598 (N-139: refused 32 times)
    case 0x1ab: case 0x1ba: case 0x1b6: case 0x1a9: case 0x1b7:   // stage D: LOW_LATENCY_INFO, ASSOCIATE, JOIN_ABORT, LEAVE_NETWORK, TRIGGER_CC
    case 0x1b1: case 0x1cc: case 0x1b2: case 0x1bc: case 0x1c6:   // BSS_INFO, EXTENDED_BSS_INFO, TRAFFIC_COUNTERS, LINK_UP_DONE, LINK_STATE_UPDATE
    case 0x1be: case 0x1f6: case 0x1bb: case 0x1b5: case 0x1ac: case 0x1eb:   // accepted and recorded on the link path
    case 0x170: case 0x22d:                                 // SET_MAC_ADDRESS (the private address, asked before every join; N-141 died here), DBRG_ENTROPY
    case 0x37: case 0x39: case 0xc3:                        // GUARD_INTERVAL, MCS, MCS_VHT (native #1: what Wi-Fi details show)
        return true;
#if MTK_HAS_AWDL
    case 0xcf:                                              // CHANNELS_INFO
    case 0x9a: case 0xd6:                                   // HT_CAPABILITY, VHT_CAPABILITY (for AWDL peer cache & template)
    case 0x5e: case 0x60: case 0x61: case 0x1f7:            // VIRTUAL_IF_CREATE, VIRTUAL_IF_ROLE, VIRTUAL_IF_PARENT, VIRTUAL_IF_STATE
    case 0x74: case 0x75: case 0x76: case 0x77: case 0x78:  // AWDL_SYNC_PARAMS..AWDL_PEER_SERVICE_REQUEST
    case 0x7a: case 0x7c: case 0x7d: case 0x7e: case 0x7f:  // AWDL_ELECTION_ID..AWDL_AVAILABILITY_WINDOW_AP_ALIGNMENT
    case 0x80: case 0x81: case 0x82: case 0x83: case 0x84:  // AWDL_SYNC_FRAME_AP_BEACON_ALIGNMENT..AWDL_MASTER_CHANNEL
    case 0x85: case 0x86: case 0x87: case 0x88: case 0x8a:  // AWDL_TOP_MASTER..AWDL_PERIODIC_SYNC_FRAME_PACKET_LIFETIME
    case 0x8b: case 0x8f: case 0x94: case 0x95: case 0x97:  // AWDL_MASTER_MODE_SYNC_FRAME_PERIOD..AWDL_SYNC_FRAME_TEMPLATE
    case 0x9b: case 0x9e: case 0xa2: case 0xa3: case 0xa4:  // AWDL_ELECTION_PARAMS..AWDL_PEER_TRAFFIC_REGISTRATION
    case 0xa7: case 0xc9: case 0xca: case 0xcb: case 0xcc:  // AWDL_FORCED_ROAM_CONFIG..AWDL_BTLE_ENABLE_SYNC_WITH_PARAMS
    case 0xcd: case 0xd0: case 0xd5: case 0xd9: case 0xdb:  // AWDL_SECONDARY_MASTER_CHANNEL..AWDL_ENCRYPTION_KEYS
    case 0xdc: case 0xdf: case 0xe0: case 0xe1: case 0xe2:  // AWDL_ENCRYPTION_TYPE..AWDL_TXCAL_PERIOD
    case 0xe5: case 0xe9: case 0xf4: case 0xf6: case 0xf7:  // AWDL_AWDL_ADVERTISERS..AWDL_DEV_STATS
    case 0xf9: case 0xfd: case 0x106: case 0x107:           // AWDL_COMMON_CHANNEL..AWDL_DFSP_UCSA_CONFIG
    case 0x152: case 0x155: case 0x156: case 0x157:         // AWDL_CCA..AWDL_LOW_LATENCY_STATISTICS
    case 0x15f: case 0x172: case 0x1a0: case 0x1a1:         // AWDL_SIDECAR_DIAGNOSTICS..AWDL_UMI_TX_PEER
    case 0x1b0: case 0x1d3:                                 // AWDL_CONFIG, AWDL_RTG_PEER_STATS_CONFIG
    case 0x125: case 0x158:                                 // COMPANION_SKYWALK_IF_CREATE, LLW_PARAMS
        return allowAwdl;
    case 0xf1: case 0xf2: case 0xf3:                        // RANGING_ENABLE, RANGING_START, RANGING_AUTHENTICATE
        return allowAwdl && allowRanging;
#endif
#if defined(MTK_ABI_SEQUOIA)
    // HW_ADDR: WCLConfigManager::loadHwMacAddr after the 0x31 event. The 0x37 above is the GUARD_INTERVAL ioctl, not the
    // 0x37 driver-available event that postWclReady posts (events and ioctls are separate number spaces).
    case 0x167:
        return true;
#endif
    default:
        return false;
    }
}
} // namespace

// ---- probe: enabled and the ABI guard ----------------------------------------------------------------------------------

IOService *WTLWirelessNative::probe(IOService *provider, SInt32 *score) {
    if (!super::probe(provider, score)) return nullptr;
    uint32_t on = 1;
    OSBoolean *enabled = OSDynamicCast(OSBoolean, getProperty("MtkNativeEnabled"));
    if (enabled) on = enabled->isTrue();
    PE_parse_boot_argn("mtknative", &on, sizeof(on));
    const char *why = nullptr;
    char buf[200];
    if (!on) {
        why = "disabled (MtkNativeEnabled false or boot-arg mtknative=0)";
    } else {
        MtkNativeAbiResult r = mtkNativeAbiCheck(version, OSDynamicCast(OSDictionary, getProperty("MtkNativeAbi")), mtkNativeClassSize);
        if (!r.ok) {
            snprintf(buf, sizeof(buf), "ABI not verified: %s", r.why);
            why = buf;
        } else {
            provider->setProperty("MtkNativeAbiBuild", r.build);
        }
    }
    if (why) {
        IOLog("WTLWirelessNative: not starting, %s\n", why);
        provider->setProperty("MtkNativeDeclined", why);
        provider->callPlatformFunction(MTK_CORE_FE_DECLINED, false, (void *)why, nullptr, nullptr, nullptr);
        return nullptr;
    }
    // 0.4.10: claim the core now, before Apple's interface start can take longer than the core's 15 s fallback (N-161:
    // 17.2 s in IO80211SkywalkInterface start, the Ethernet front end won by 230 ms). Every give-up in start() declines.
    provider->callPlatformFunction(MTK_CORE_FE_CLAIM, false, nullptr, nullptr, nullptr, nullptr);
    return this;
}

// A claimed front end that gives up tells the core at once, so the Ethernet front end starts without waiting out the
// claim window. Safe to call more than once and after the fallback already ran.
void WTLWirelessNative::declineCore(IOService *provider, const char *why) {
    if (!provider) return;
    provider->setProperty("MtkNativeDeclined", why);
    provider->callPlatformFunction(MTK_CORE_FE_DECLINED, false, (void *)why, nullptr, nullptr, nullptr);
}

// ---- CoreCapture objects IO80211Controller::start needs -----------------------------------------------------------------

// CCPipeOptions / CCStreamOptions as Apple fills them for its control-path logger (IO80211Controller::setupControlPathLogging):
// pipe +0 type (0 = CCLogPipe), +0x10 size, +0x18 min log size to notify, +0x20 notify threshold, +0x24 file name, +0x124 log
// identifier, +0x224 file size, +0x228 number of files, +0x244 directory; stream +0 type (0 = CCLogStream), +8 / +0xc level
// (-1 = Apple's default), +0x58 name.
// CCPipe / CCStream objects are IOServices (single inheritance, IOService first), so the opaque pointer is the IOService.
static bool startCC(void *obj, IOService *owner) { return obj ? ((IOService *)obj)->start(owner) : false; }

void WTLWirelessNative::startCapturePipes(IOService *owner) {
    nativeTrace(this, "cc:log pipe start=%u", startCC(logPipe, owner));
    nativeTrace(this, "cc:fault pipe start=%u", startCC(dataPipe, owner));
    nativeTrace(this, "cc:fault stream start=%u", startCC(dataStream, owner));
}

bool WTLWirelessNative::makeLogger(IOService *owner) {
    uint8_t *po = (uint8_t *)IOMallocZero(kCCPipeOptionsSize);
    uint8_t *so = (uint8_t *)IOMallocZero(kCCStreamOptionsSize);
    bool ok = false;
    if (po && so) {
        put<uint32_t>(po, 0x000, 0);
        put<uint64_t>(po, 0x010, 0x10000);
        put<uint64_t>(po, 0x018, 0x6666);
        put<uint32_t>(po, 0x020, 0x3e8);
        strlcpy((char *)po + 0x024, "WTLWirelessNative", 0x100);
        strlcpy((char *)po + 0x124, "WTLWirelessNative", 0x100);
        put<uint32_t>(po, 0x224, 0x200000);
        put<uint32_t>(po, 0x228, 2);
        strlcpy((char *)po + 0x244, "WiFi", 0x100);
        put<uint32_t>(so, 0x000, 0);
        put<uint32_t>(so, 0x008, 0xffffffffu);
        put<uint32_t>(so, 0x00c, 0xffffffffu);
        strlcpy((char *)so + 0x058, "WTLWirelessNative", 0xf0);
        logPipe = CCPipe::withOwnerNameCapacity(owner, kOwnerId, "WTLWirelessNative", (const CCPipeOptions *)po);
        // CCLogStream::initWithPipeAndName casts the pipe to CCLogPipe without a null check: never pass a null pipe
        if (logPipe) logStream = CCStream::withPipeAndName(logPipe, "WTLWirelessNative", (const CCStreamOptions *)so);
        ok = logPipe && logStream;
    }
    if (po) IOFree(po, kCCPipeOptionsSize);
    if (so) IOFree(so, kCCStreamOptionsSize);
    return ok;
}

// Fault reporter: IO80211FaultReporter(CCFaultReporter(CCDataStream(CCDataPipe))), with the option values Apple's PCIe bus layer
// uses for its crash-tracer log: pipe type 1, +4 = 2 (log type), +8 = 6 (data type), +0x10 = 0x40 (size), +0x230 = the owner;
// stream type 1, +8 = -1 as a qword.
bool WTLWirelessNative::makeFaultReporter(IOService *owner) {
    uint8_t *po = (uint8_t *)IOMallocZero(kCCPipeOptionsSize);
    uint8_t *so = (uint8_t *)IOMallocZero(kCCStreamOptionsSize);
    bool ok = false;
    if (po && so && wq) {
        put<uint32_t>(po, 0x000, 1);
        put<uint32_t>(po, 0x004, 2);
        put<uint64_t>(po, 0x008, 6);
        put<uint64_t>(po, 0x010, 0x40);
        strlcpy((char *)po + 0x024, "WTLWirelessNativeFault", 0x100);
        strlcpy((char *)po + 0x124, "WTLWirelessNativeFault", 0x100);
        strlcpy((char *)po + 0x244, "WiFi", 0x100);
        put<uint64_t>(po, 0x230, (uint64_t)(uintptr_t)owner);
        put<uint32_t>(so, 0x000, 1);
        put<uint64_t>(so, 0x008, ~0ull);
        dataPipe = CCPipe::withOwnerNameCapacity(owner, kOwnerId, "WTLWirelessNativeFault", (const CCPipeOptions *)po);
        // The factories only alloc and init. CCDataPipe::start (an IOService start nobody else calls for a pipe that is not
        // matched by the catalogue) creates the pipe's notify timer; without it the first completed fault report panics in
        // CCDataPipe::enqueueBlob (N-143, null timer at pipe->priv+0x38). Start the pipe and the stream the way IOKit would.
        if (dataPipe) dataStream = CCStream::withPipeAndName(dataPipe, "WTLWirelessNativeFault", (const CCStreamOptions *)so);
        if (dataStream) ccFault = CCFaultReporter::withStreamWorkloop((CCDataStream *)dataStream, (IOWorkLoop *)wq);
        if (ccFault) fault = IO80211FaultReporter::allocWithParams(ccFault);
        ok = fault != nullptr;
    }
    if (po) IOFree(po, kCCPipeOptionsSize);
    if (so) IOFree(so, kCCStreamOptionsSize);
    return ok;
}

// ---- start / stop --------------------------------------------------------------------------------------------------------

bool WTLWirelessNative::start(IOService *provider) {
    nativeCallInit();
    nativeTrace(this, "ctl:start");
#if MTK_HAS_AWDL
    if (!ifLock) ifLock = IOLockAlloc();
#endif
    uint32_t awdlFlag = 0;                                  // opt-in (boot-arg mtkawdl=1)
    PE_parse_boot_argn("mtkawdl", &awdlFlag, sizeof(awdlFlag));
    awdlEnabled = (MTK_HAS_AWDL && awdlFlag != 0);
    uint32_t rangingFlag = 1;                               // on by default when AWDL is enabled (boot-arg mtkranging=0 disables)
    PE_parse_boot_argn("mtkranging", &rangingFlag, sizeof(rangingFlag));
    rangingEnabled = awdlEnabled && (rangingFlag != 0);
    int32_t rssiArg = -65;
    if (PE_parse_boot_argn("mtkrangingrssi", &rssiArg, sizeof(rssiArg))) {
        if (rssiArg > -20) rssiArg = -20;
        if (rssiArg < -95) rssiArg = -95;
        rangingRssiThresh = rssiArg;
    }
    // v8 adds AWDL Data TX/RX, v7 Action/dwell, v6 chip facts, v5 rate details and country code.
    uint32_t maxOps = awdlEnabled ? 8 : 6;
    PE_parse_boot_argn("mtknativeops", &maxOps, sizeof(maxOps));
    if (!awdlEnabled && maxOps > 6) maxOps = 6;
    if (!ops) {
        if (maxOps >= 8 && provider &&
            provider->callPlatformFunction(MTK_CORE_OPS_V8, false, (void *)&ops8, &core, nullptr, nullptr) == kIOReturnSuccess &&
            ops8 && core && ops8->v7.v6.v5.v4.v3.v2.v1.version == MTK_CORE_API_V8 &&
            ops8->v7.v6.v5.v4.v3.v2.v1.size >= sizeof(mtk_core_ops_v8)) {
            ops7 = &ops8->v7;
            ops6 = &ops7->v6;
            ops5 = &ops6->v5;
            ops4 = &ops5->v4;
            ops = &ops4->v3;
        } else {
            ops8 = nullptr;
            core = nullptr;
        }
    }
    if (!ops) {
        if (maxOps >= 7 && provider &&
            provider->callPlatformFunction(MTK_CORE_OPS_V7, false, (void *)&ops7, &core, nullptr, nullptr) == kIOReturnSuccess &&
            ops7 && core && ops7->v6.v5.v4.v3.v2.v1.version == MTK_CORE_API_V7 &&
            ops7->v6.v5.v4.v3.v2.v1.size >= sizeof(mtk_core_ops_v7)) {
            ops6 = &ops7->v6;
            ops5 = &ops6->v5;
            ops4 = &ops5->v4;
            ops = &ops4->v3;
        } else {
            ops7 = nullptr;
            core = nullptr;
        }
    }
    if (!ops) {
        if (maxOps >= 6 && provider &&
            provider->callPlatformFunction(MTK_CORE_OPS_V6, false, (void *)&ops6, &core, nullptr, nullptr) == kIOReturnSuccess &&
            ops6 && core && ops6->v5.v4.v3.v2.v1.version == MTK_CORE_API_V6 && ops6->v5.v4.v3.v2.v1.size >= sizeof(mtk_core_ops_v6)) {
            ops5 = &ops6->v5;
            ops4 = &ops5->v4;
            ops = &ops4->v3;
        } else {
            ops6 = nullptr;
            core = nullptr;
        }
    }
    if (!ops) {
        if (maxOps >= 5 && provider &&
            provider->callPlatformFunction(MTK_CORE_OPS_V5, false, (void *)&ops5, &core, nullptr, nullptr) == kIOReturnSuccess &&
            ops5 && core && ops5->v4.v3.v2.v1.version == MTK_CORE_API_V5 && ops5->v4.v3.v2.v1.size >= sizeof(mtk_core_ops_v5)) {
            ops4 = &ops5->v4;
            ops = &ops4->v3;
        } else {
            ops5 = nullptr;
            core = nullptr;
        }
    }
    if (!ops) {
        if (maxOps >= 4 && provider && provider->callPlatformFunction(MTK_CORE_OPS_V4, false, (void *)&ops4, &core, nullptr, nullptr) == kIOReturnSuccess &&
            ops4 && core && ops4->v3.v2.v1.version == MTK_CORE_API_V4 && ops4->v3.v2.v1.size >= sizeof(mtk_core_ops_v4)) {
            ops = &ops4->v3;
        } else {
            ops4 = nullptr;
            core = nullptr;
        }
    }
    if (!ops && (!provider || provider->callPlatformFunction(MTK_CORE_OPS_V3, false, (void *)&ops, &core, nullptr, nullptr) != kIOReturnSuccess ||
                 !ops || !core || ops->v2.v1.version != MTK_CORE_API_V3 || ops->v2.v1.size < sizeof(mtk_core_ops_v3))) {
        nativeTrace(this, "ctl:no core ops v3");
        declineCore(provider, "no core ops v3");
        return false;
    }
    const uint32_t opsVer = ops8 ? 8u : ops7 ? 7u : ops6 ? 6u : ops5 ? 5u : ops4 ? 4u : 3u;
    nativeTrace(this, "ctl:core ops v%u", opsVer);
    // what the chip is: from a v6 core, else what every older core drives (MT7925, two streams, 2.4 and 5 GHz, 80 MHz)
    bzero(&chipInfo, sizeof(chipInfo));
    chipInfo.size = sizeof(chipInfo);
    if (!ops6 || ops6->get_chip_info(core, &chipInfo) != 0 || !chipInfo.name[0] || !chipInfo.nss) {
        bzero(&chipInfo, sizeof(chipInfo));
        chipInfo.chip_id = 0x7925;
        strlcpy(chipInfo.name, "MT7925", sizeof(chipInfo.name));
        chipInfo.bands = MTK_CAP_2G | MTK_CAP_5G;
        chipInfo.nss = 2;
        chipInfo.max_bw = MTK_BW_80;
    }
    chipInfo.name[sizeof(chipInfo.name) - 1] = 0;
    {
        char s[96];
        snprintf(s, sizeof(s), "%s, bands %u, %u streams, width %u, core ops v%u", chipInfo.name, chipInfo.bands, chipInfo.nss,
                 chipInfo.max_bw, opsVer);
        setProperty("MtkNativeChip", s);
        setProperty("MtkNativeCoreOps", (uint64_t)opsVer, 32);
    }
    if (ops->v2.v1.get_mac(core, mac) != 0) {
        nativeTrace(this, "ctl:no station address");
        declineCore(provider, "no station address");
        return false;
    }
    provLoop = provider->getWorkLoop();
    if (provLoop) provLoop->retain();
    if (!createWorkQueue()) { nativeTrace(this, "ctl:no work queue"); declineCore(provider, "no work queue"); return false; }
    nativeTrace(this, "ctl:work queue ok");
    if (!makeLogger(provider)) { nativeTrace(this, "ctl:no logger"); declineCore(provider, "no logger"); return false; }
    nativeTrace(this, "ctl:logger ok");
    if (!makeFaultReporter(provider)) { nativeTrace(this, "ctl:no fault reporter"); declineCore(provider, "no fault reporter"); return false; }
    nativeTrace(this, "ctl:fault reporter ok; base start begin");
    if (!super::start(provider)) {
        nativeTrace(this, "ctl:IO80211Controller::start failed");
        declineCore(provider, "IO80211Controller::start failed");
        return false;
    }
    started = true;
    nativeTrace(this, "ctl:base start ok");
    // The inherited Skywalk media getter reads this dictionary; without it the BSD client's SIOCGIFXMEDIA fails with EIO.
    // Automatic Wi-Fi selection only; no link is claimed here.
    OSDictionary *media = OSDictionary::withCapacity(1);
    IONetworkMedium *automatic = IONetworkMedium::medium(kIOMediumIEEE80211Auto, 0);
    bool mediaOK = media && automatic && IONetworkMedium::addMedium(media, automatic) && publishMediumDictionary(media) &&
                   setSelectedMedium(automatic);
    rel(automatic);
    rel(media);
    nativeTrace(this, "ctl:media auto=%u", mediaOK);
    setProperty("MtkNativeVersion", MTK_NATIVE_VERSION);
    setProperty("MtkNativeAbiGeneration", MTK_ABI_GENERATION);
    {
        char rs[64];
        snprintf(rs, sizeof(rs), "en=%u thresh=%d", rangingEnabled ? 1u : 0u, (int)rangingRssiThresh);
        setProperty("MtkNativeRanging", rs);
    }
    registerService();
    OSBoolean *withIf = OSDynamicCast(OSBoolean, getProperty("MtkNativeInterface"));
    uint32_t wantIf = withIf && withIf->isTrue();
    PE_parse_boot_argn("mtknativeif", &wantIf, sizeof(wantIf));
    if (!mediaOK || !wantIf) {
        nativeTrace(this, "ctl:controller only (%s)", mediaOK ? "no interface requested" : "no media dictionary");
        declineCore(provider, mediaOK ? "controller only, no interface requested" : "controller only, no media dictionary");
        return true;
    }
    // debug only: mtknativedelay=<ms> holds the interface start back, to prove the claim covers a slow Apple start
    uint32_t delayMs = 0;
    PE_parse_boot_argn("mtknativedelay", &delayMs, sizeof(delayMs));
    if (delayMs) {
        if (delayMs > 60000) delayMs = 60000;
        nativeTrace(this, "ctl:delay %u ms", delayMs);
        IOSleep(delayMs);
    }
    if (!makeInterface()) {
        nativeTrace(this, "ctl:interface failed, controller stays up");
        declineCore(provider, "interface start failed");
    }
    return true;
}

// Mirrors AppleBCMWLANCore::createSkywalkInterface: object -> attachInterface -> RegistrationInfo -> interface start (which
// registers pool and queues) -> detachInterface on failure. Role 1 is the primary station interface; the BSD unit is left to
// Apple's IOSkywalkLegacyEthernet shim (its probe refuses a provider that already carries IOInterfaceUnit).
bool WTLWirelessNative::makeInterface() {
    WTLWirelessNativeIf *ifc = WTLWirelessNativeIf::withController(this, 0, 1);
    nativeTrace(this, "mk:withController=%s", ifc ? "ok" : "null");
    if (!ifc) return false;
    bool att = attachInterface(ifc, this);
    nativeTrace(this, "mk:attachInterface=%d", att);
    if (!att) { ifc->release(); return false; }
    uint8_t block[0x130];
    bzero(block, sizeof(block));
    IOSkywalkEthernetInterface::RegistrationInfo *info = (IOSkywalkEthernetInterface::RegistrationInfo *)block;
    ifc->initRegistrationInfo(info, 1, 0x130);
    // What createSkywalkInterface writes after initRegistrationInfo (24H32 reading, RegistrationInfo unchanged on 25G241 per
    // the dump README): +0x14 = 2, MAC at +0x108, +0x24 = +0x28 = 0x80, +0xc = 3, +0x3c (u16) = 0x40 headroom, +0x10 = 1 for
    // role 1. No BSD prefix / unit for role 1 (+0x38 stays 0xFFFFFFFF from initRegistrationInfo).
    put<uint32_t>(block, 0x14, 2);
    memcpy(block + 0x108, mac, 6);
    put<uint32_t>(block, 0x24, 0x80);
    put<uint32_t>(block, 0x28, 0x80);
    put<uint32_t>(block, 0x0c, 3);
    put<uint16_t>(block, 0x3c, 0x40);
    put<uint32_t>(block, 0x10, 1);
    if (!ifc->startWithInfo(this, info)) {
        nativeTrace(this, "mk:startWithInfo failed");
        detachInterface(ifc, false);
        ifc->release();
        return false;
    }
    nativeTrace(this, "mk:startWithInfo ok");
    // Only now start the CoreCapture pipes and streams (N-143: a fault report completing on an unstarted data pipe panics in
    // CCDataPipe::enqueueBlob; N-144: starting them before the interface registered its callbacks took the native front end
    // past the core's 15 s fallback and the Ethernet front end won). The core has its callbacks at this point.
    startCapturePipes(getProvider());
    iface = ifc;
    // AppleBCMWLANCore::setupDriver clears the deferral on its interface (removeProperty IODeferBSDAttach + registerService),
    // which lets IOSkywalkNetworkBSDClient attach and name the BSD interface.
    IOReturn dr = ifc->deferBSDAttach(false);
    nativeTrace(this, "mk:deferBSDAttach(false)=%x", dr);
    return true;
}

void WTLWirelessNative::dropInterface() {
    if (!iface) return;
    WTLWirelessNativeIf *ifc = iface;
    iface = nullptr;
    detachInterface(ifc, false);
    ifc->release();
}

#if MTK_HAS_AWDL
WTLWirelessAwdlIf *WTLWirelessNative::retainAwdlInterface() const {
    if (!ifLock) return nullptr;
    IOLockLock(ifLock);
    WTLWirelessAwdlIf *a = awdlIf;
    if (a) a->retain();
    IOLockUnlock(ifLock);
    return a;
}

WTLWirelessLlwIf *WTLWirelessNative::retainLlwInterface() const {
    if (!ifLock) return nullptr;
    IOLockLock(ifLock);
    WTLWirelessLlwIf *l = llwIf;
    if (l) l->retain();
    IOLockUnlock(ifLock);
    return l;
}

void WTLWirelessNative::dropLlwInterface() {
    WTLWirelessLlwIf *llw = nullptr;
    if (ifLock) {
        IOLockLock(ifLock);
        llw = llwIf;
        llwIf = nullptr;
        IOLockUnlock(ifLock);
    } else {
        llw = llwIf;
        llwIf = nullptr;
    }
    if (!llw) return;
    if (WTLWirelessAwdlIf *awdl = retainAwdlInterface()) {
        awdl->setCompanionLowLatencySkywalkInterface(nullptr);
        awdl->release();
    }
    llw->stop(this);
    llw->detach(this);
    llw->release();
}

void WTLWirelessNative::dropAwdlInterface() {
    dropLlwInterface();
    WTLWirelessAwdlIf *awdl = nullptr;
    if (ifLock) {
        IOLockLock(ifLock);
        awdl = awdlIf;
        awdlIf = nullptr;
        IOLockUnlock(ifLock);
    } else {
        awdl = awdlIf;
        awdlIf = nullptr;
    }
    if (!awdl) return;
    awdl->stop(this);
    awdl->detach(this);
    awdl->release();
}

IOReturn WTLWirelessNative::createLlwInterface(WTLWirelessAwdlIf *parent, const uint8_t llwAddr[6], char bsdOut[16]) {
    if (!awdlEnabled || !parent || !llwAddr) return kIOReturnUnsupported;
    if (ifLock) {
        IOLockLock(ifLock);
        while (!llwIf && llwCreating)
            IOLockSleep(ifLock, &llwCreating, THREAD_UNINT);
        if (llwIf) {
            WTLWirelessLlwIf *cur = llwIf;
            cur->retain();
            IOLockUnlock(ifLock);
            if (bsdOut) {
                const char *bsd = cur->getBSDName();
                bzero(bsdOut, 16);
                strlcpy(bsdOut, (bsd && bsd[0]) ? bsd : "llw0", 16);
            }
            cur->release();
            return kIOReturnSuccess;
        }
        llwCreating = true;
        IOLockUnlock(ifLock);
    }
    auto doneCreating = [this]() {
        if (!ifLock) return;
        IOLockLock(ifLock);
        llwCreating = false;
        IOLockWakeup(ifLock, &llwCreating, false);
        IOLockUnlock(ifLock);
    };
    WTLWirelessLlwIf *llw = WTLWirelessLlwIf::withController(this, 9, 2, llwAddr);
    if (!llw) {
        nativeTrace(this, "llw:withController failed");
        doneCreating();
        return kIOReturnNoMemory;
    }
    uint8_t block[0x130];
    bzero(block, sizeof(block));
    IOSkywalkEthernetInterface::RegistrationInfo *info = (IOSkywalkEthernetInterface::RegistrationInfo *)block;
    llw->initRegistrationInfo(info, 1, 0x130);
    put<uint32_t>(block, 0x0c, 3);
    put<uint32_t>(block, 0x14, 2);
    put<uint32_t>(block, 0x24, 0x80);
    put<uint32_t>(block, 0x28, 0x80);
    const char *prefix = "llw";
    put<uint64_t>(block, 0x30, (uint64_t)(uintptr_t)prefix);
    put<uint32_t>(block, 0x38, 0);
    put<uint16_t>(block, 0x3c, 0x40);
    put<uint32_t>(block, 0x40, 4);
    memcpy(block + 0x108, llwAddr, 6);
    if (!llw->startWithInfo(this, parent, info)) {
        nativeTrace(this, "llw:startWithInfo failed");
        parent->setCompanionLowLatencySkywalkInterface(nullptr);
        llw->detach(this);
        llw->release();
        doneCreating();
        return kIOReturnError;
    }
    WTLWirelessLlwIf *winner = llw;
    if (ifLock) {
        IOLockLock(ifLock);
        if (llwIf) {
            winner = llwIf;
            winner->retain();
        } else {
            llwIf = llw;
        }
        llwCreating = false;
        IOLockWakeup(ifLock, &llwCreating, false);
        IOLockUnlock(ifLock);
    } else {
        llwIf = llw;
    }
    if (winner != llw) {
        llw->stop(this);
        llw->detach(this);
        llw->release();
        if (bsdOut) {
            const char *bsd = winner->getBSDName();
            bzero(bsdOut, 16);
            strlcpy(bsdOut, (bsd && bsd[0]) ? bsd : "llw0", 16);
        }
        winner->release();
        return kIOReturnSuccess;
    }
    if (bsdOut) {
        const char *bsd = llw->getBSDName();
        bzero(bsdOut, 16);
        strlcpy(bsdOut, (bsd && bsd[0]) ? bsd : "llw0", 16);
    }
    nativeTrace(this, "llw:created %s", bsdOut ? bsdOut : "llw0");
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNative::createAwdlInterface(apple80211_virt_if_create_data *data) {
    if (!awdlEnabled || !data) return kIOReturnUnsupported;
    uint32_t role = 0;
    memcpy(&role, (const uint8_t *)data + 0x0c, sizeof(role));
    if (role != 6) {
        nativeTrace(this, "awdl:create role=%u unsupported", role);
        return kIOReturnUnsupported;
    }
    if (WTLWirelessAwdlIf *cur = retainAwdlInterface()) {
        const char *bsd = cur->getBSDName();
        bzero((uint8_t *)data + 0x10, 16);
        strlcpy((char *)data + 0x10, (bsd && bsd[0]) ? bsd : "awdl0", 16);
        cur->release();
        return 0x11;   // EEXIST, matching AppleBCMWLANCore::setVIRTUAL_IF_CREATE
    }
    WTLWirelessAwdlIf *awdl = WTLWirelessAwdlIf::withOptions(this, (const ether_addr *)((const uint8_t *)data + 0x04), "awdl");
    if (!awdl) {
        nativeTrace(this, "awdl:withOptions failed");
        return kIOReturnNoMemory;
    }
    uint8_t block[0x130];
    bzero(block, sizeof(block));
    IOSkywalkEthernetInterface::RegistrationInfo *info = (IOSkywalkEthernetInterface::RegistrationInfo *)block;
    awdl->initRegistrationInfo(info, 1, 0x130);
    put<uint32_t>(block, 0x0c, 3);
    put<uint32_t>(block, 0x14, 2);
    put<uint32_t>(block, 0x24, 0x80);
    put<uint32_t>(block, 0x28, 0x80);
    const char *prefix = "awdl";
    put<uint64_t>(block, 0x30, (uint64_t)(uintptr_t)prefix);
    put<uint32_t>(block, 0x38, 0);
    put<uint16_t>(block, 0x3c, 0x40);
    put<uint32_t>(block, 0x40, 4);
    memcpy(block + 0x108, awdl->macAddress(), 6);
    if (!awdl->startWithInfo(this, info)) {
        nativeTrace(this, "awdl:startWithInfo failed");
        awdl->detach(this);
        awdl->release();
        return kIOReturnError;
    }
    WTLWirelessAwdlIf *winner = awdl;
    if (ifLock) {
        IOLockLock(ifLock);
        if (awdlIf) {
            winner = awdlIf;
            winner->retain();
        } else {
            awdlIf = awdl;
        }
        IOLockUnlock(ifLock);
    } else {
        awdlIf = awdl;
    }
    if (winner != awdl) {
        awdl->stop(this);
        awdl->detach(this);
        awdl->release();
        const char *bsd = winner->getBSDName();
        bzero((uint8_t *)data + 0x10, 16);
        strlcpy((char *)data + 0x10, (bsd && bsd[0]) ? bsd : "awdl0", 16);
        winner->release();
        return 0x11;
    }
    const char *bsd = awdl->getBSDName();
    bzero((uint8_t *)data + 0x10, 16);
    strlcpy((char *)data + 0x10, (bsd && bsd[0]) ? bsd : "awdl0", 16);
    nativeTrace(this, "awdl:created %s", (const char *)data + 0x10);
    return kIOReturnSuccess;
}
#endif

void WTLWirelessNative::quiesceFrontEnd(bool shutdown) {
#if MTK_HAS_AWDL
    if (WTLWirelessLlwIf *llw = retainLlwInterface()) {
        if (shutdown) llw->prepareForShutdown();
        else llw->stopTimersSafely();
        llw->release();
    }
    if (WTLWirelessAwdlIf *awdl = retainAwdlInterface()) {
        if (shutdown) awdl->prepareForShutdown();
        else awdl->stopTimersSafely();
        awdl->release();
    }
#endif
    if (iface) {
        if (shutdown) iface->prepareForShutdown();
        else iface->stopTimersSafely();
    }
}

void WTLWirelessNative::systemWillShutdown(IOOptionBits specifier) {
    if (specifier == kIOMessageSystemWillPowerOff || specifier == kIOMessageSystemWillRestart)
        quiesceFrontEnd(true);
    super::systemWillShutdown(specifier);
}

bool WTLWirelessNative::willTerminate(IOService *provider, IOOptionBits options) {
    quiesceFrontEnd(false);
    return super::willTerminate(provider, options);
}

void WTLWirelessNative::stop(IOService *provider) {
    quiesceFrontEnd(false);
#if MTK_HAS_AWDL
    dropLlwInterface();
    dropAwdlInterface();
#endif
    dropInterface();
    super::stop(provider);
}

void WTLWirelessNative::free() {
#if MTK_HAS_AWDL
    dropLlwInterface();
    dropAwdlInterface();
    if (ifLock) { IOLockFree(ifLock); ifLock = nullptr; }
#endif
    dropInterface();
    rel(fault);       fault = nullptr;
    rel(ccFault);     ccFault = nullptr;
    rel(dataStream);  dataStream = nullptr;
    rel(dataPipe);    dataPipe = nullptr;
    rel(logStream);   logStream = nullptr;
    rel(logPipe);     logPipe = nullptr;
    rel(wq);          wq = nullptr;
    rel(ownLoop);     ownLoop = nullptr;
    rel(provLoop);    provLoop = nullptr;
    nativeCallFree();
    super::free();
}

// ---- work queue and loops ------------------------------------------------------------------------------------------------

bool WTLWirelessNative::createWorkQueue() {
    if (!wq) wq = IO80211WorkQueue::workQueue();
    return wq != nullptr;
}

IO80211WorkQueue *WTLWirelessNative::getWorkQueue() const {
    return wq;
}

IOWorkLoop *WTLWirelessNative::getWorkLoop() const {
    if (started && wq) return (IOWorkLoop *)wq;
    // Keep IONetworkController's pre-start gate off provLoop (coreLoop) until IO80211Controller::start finishes.
    WTLWirelessNative *self = const_cast<WTLWirelessNative *>(this);
    if (!self->ownLoop) self->ownLoop = IOWorkLoop::workLoop();
    return self->ownLoop;
}

CCLogStream *WTLWirelessNative::getLogger() const {
    return (CCLogStream *)logStream;
}

IO80211FaultReporter *WTLWirelessNative::getFaultReporterFromDriver() {
    return fault;
}

IOReturn WTLWirelessNative::selectMedium(const IONetworkMedium *medium) {
    if (!medium || medium->getType() != kIOMediumIEEE80211Auto) return kIOReturnUnsupported;
    return setSelectedMedium(medium) ? kIOReturnSuccess : kIOReturnError;
}

IOReturn WTLWirelessNative::getHardwareAddress(IOEthernetAddress *address) {
    if (!address) return kIOReturnBadArgument;
    memcpy(address, mac, 6);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNative::newUserClient(task_t task, void *securityID, UInt32 type, OSDictionary *properties, IOUserClient **handler) {
    nativeCall(this, 'U', type);
    return super::newUserClient(task, securityID, type, properties, handler);
}

// ---- requests ------------------------------------------------------------------------------------------------------------

int WTLWirelessNative::isCommandProhibited(int cmd) {
    nativeCall(this, 'I', (uint32_t)cmd);
    if (commandAllowed(cmd, awdlEnabled, rangingEnabled)) return 0;
    if ((++rejected & 63) == 1) setProperty("MtkNativeRejected", (uint64_t)rejected, 32);
    return kProhibited;
}

IOReturn WTLWirelessNative::handleCardSpecific(IO80211SkywalkInterface *, unsigned long cmd, void *, bool set) {
    nativeCall(this, 'H', (uint32_t)cmd | (set ? 0x80000000u : 0));
    return kIOReturnUnsupported;
}

// apple80211_version_data (apple80211_ioctl.h, userland ABI): u32 version, u16 string_len, char string[256]
namespace {
IOReturn fillVersion(apple80211_version_data *data, const char *text) {
    if (!data) return kIOReturnBadArgument;
    uint8_t *d = (uint8_t *)data;
    size_t n = strlen(text);
    if (n > 255) n = 255;
    put<uint32_t>(d, 0, 1);
    put<uint16_t>(d, 4, (uint16_t)n);
    memcpy(d + 6, text, n);
    d[6 + n] = 0;
    return kIOReturnSuccess;
}
} // namespace

IOReturn WTLWirelessNative::getDRIVER_VERSION(IO80211SkywalkInterface *, apple80211_version_data *d) {
    nativeCall(this, 'C', 0x2b);
    return fillVersion(d, "WTLWirelessNative " MTK_NATIVE_VERSION);
}

IOReturn WTLWirelessNative::getHARDWARE_VERSION(IO80211SkywalkInterface *, apple80211_version_data *d) {
    nativeCall(this, 'C', 0x2c);
    char s[32];
    snprintf(s, sizeof(s), "MediaTek %s", chipInfo.name);
    return fillVersion(d, s);
}

// apple80211_capability_data: u32 version at +0, then a capability bit array. Only what Apple's own handler stores without
// consulting chip state is reported (AppleBCMWLANCore::getCARD_CAPABILITIES, re-read in the 25G241 dump: the constant stores
// and the two unconditional ORs; the bits it sets when BCM firmware feature flags are absent are set too, since there is no
// BCM feature table here). Every bit Apple derives from firmware, chip revision or radio state stays clear.
IOReturn WTLWirelessNative::getCARD_CAPABILITIES(IO80211SkywalkInterface *, apple80211_capability_data *data) {
    nativeCall(this, 'C', 0x0c);
    if (!data) return kIOReturnBadArgument;
    uint8_t *d = (uint8_t *)data;
    bzero(d, 0x18);
    put<uint32_t>(d, 0x00, 1);
    d[0x04] = 0x6f;
    d[0x05] = 0xe6;
    d[0x06] = 0x61 | 0x10 | 0x02;
    d[0x07] = 0x04;
#if MTK_HAS_AWDL
    if (awdlEnabled && (chipInfo.bands & (MTK_CAP_2G | MTK_CAP_5G)) == (MTK_CAP_2G | MTK_CAP_5G))
        d[0x07] |= 0x20;   // featureFlag 0x1c: dual band (required by IO80211AWDLPeerManager::configureValidAWDLChannels)
#endif
    d[0x09] = 0x40 | 0x01;
    d[0x0a] = 0x04;
    d[0x0c] = 0x01;
    d[0x0d] = 0x02;
#if MTK_HAS_AWDL
    if (awdlEnabled) {
        d[0x07] |= 0x01;
        d[0x08] |= 0x01;
        d[0x0a] |= 0x08;
    }
#endif
    if (!capsTraced) {
        capsTraced = true;
        nativeTrace(this, "ioctl:CARD_CAPABILITIES answered awdl=%u", awdlEnabled);
    }
    return kIOReturnSuccess;
}

// apple80211_power_data: [+4] = 1, [+8] = the power state; the state is what userland last set (the radio is the core's)
IOReturn WTLWirelessNative::getPOWER(IO80211SkywalkInterface *, apple80211_power_data *data) {
    nativeCall(this, 'C', 0x13);
    if (!data) return kIOReturnBadArgument;
    uint8_t *d = (uint8_t *)data;
    put<uint32_t>(d, 0x04, 1);
    put<uint32_t>(d, 0x08, powerState);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNative::setPOWER(IO80211SkywalkInterface *, apple80211_power_data *data) {
    nativeCall(this, 'C', 0x80000013);
    if (!data) return kIOReturnBadArgument;
    uint32_t want;
    memcpy(&want, (const uint8_t *)data + 8, sizeof(want));
    if (want != powerState) {
        if (want && !powerState && iface) iface->requestWclReady();   // as AppleBCMWLANCore::powerOn: WCL reloads its config
        powerState = want;
        nativeTrace(this, "ioctl:setPOWER=%u (recorded only)", want);
    }
    return kIOReturnSuccess;
}

// apple80211_country_code_data: three bytes at +4
IOReturn WTLWirelessNative::getCOUNTRY_CODE(IO80211SkywalkInterface *, apple80211_country_code_data *data) {
    nativeCall(this, 'C', 0x33);
    if (!data) return kIOReturnBadArgument;
#if MTK_HAS_AWDL
    // When AWDL is opted in, match the core's US channel domain if neither macOS nor AP beacons set a country,
    // so IO80211AWDLPeerManager enables 5 GHz AWDL slots instead of locking to 2.4 GHz "XZ".
    static const uint8_t kDefaultCc[3] = { 'U', 'S', 0 };
    const uint8_t *cc = (!countryFromOs && apCountry[0]) ? apCountry
                        : (awdlEnabled && (!countryFromOs || !countryCode[0] || !memcmp(countryCode, "XZ", 2))) ? kDefaultCc
                        : countryCode;
#else
    const uint8_t *cc = (!countryFromOs && apCountry[0]) ? apCountry : countryCode;
#endif
    memcpy((uint8_t *)data + 4, cc, sizeof(countryCode));
    return kIOReturnSuccess;
}

// the associated AP's Country element; report-only, the core's regulatory domain does not change
void WTLWirelessNative::noteApCountry(const uint8_t cc[2]) {
    if (cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' || !memcmp(apCountry, cc, 2)) return;
    apCountry[0] = cc[0];
    apCountry[1] = cc[1];
    apCountry[2] = 0;
    nativeTrace(this, "country:AP says %c%c", cc[0], cc[1]);
}

IOReturn WTLWirelessNative::setCOUNTRY_CODE(IO80211SkywalkInterface *, apple80211_country_code_data *data) {
    nativeCall(this, 'C', 0x80000033);
    if (!data) return kIOReturnBadArgument;
    const uint8_t *d = (const uint8_t *)data + 4;
    countryFromOs = !(d[0] == 'X' && d[1] == 'Z');
    if (memcmp(countryCode, d, sizeof(countryCode)) != 0) {
        memcpy(countryCode, d, sizeof(countryCode));
        int rc = -2;
        if (ops5 && core && provLoop)
            provLoop->runAction(&WTLWirelessNative::gatedSetCountry, this, &rc, nullptr, nullptr, nullptr);
        nativeTrace(this, "ioctl:setCOUNTRY_CODE %c%c (core %d)", countryCode[0] ? countryCode[0] : '?',
                    countryCode[1] ? countryCode[1] : '?', rc);
    }
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNative::gatedSetCountry(OSObject *owner, void *rc, void *, void *, void *) {
    WTLWirelessNative *self = OSDynamicCast(WTLWirelessNative, owner);
    if (!self || !self->ops5 || !self->core) { *(int *)rc = -2; return kIOReturnSuccess; }
    *(int *)rc = self->ops5->set_country(self->core, (const char *)self->countryCode);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessNative::setGET_DEBUG_INFO(IO80211SkywalkInterface *, apple80211_debug_command *) {
    nativeCall(this, 'C', 0x80000f00);
    return kIOReturnUnsupported;
}
