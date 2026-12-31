// <wtl> project: wtlwireless | file: src/native/WTLWirelessLlwIf.ipp | author: KSLengYu </wtl>
// SPDX-License-Identifier: ISC
#if MTK_HAS_AWDL
#include "WTLWirelessLlwIf.hpp"
#include "WTLWirelessNative.hpp"
#include "MtkNativeTrace.hpp"
#include <net/ethernet.h>

#define super_llw IO80211InfraInterface
OSDefineMetaClassAndStructors(WTLWirelessLlwIf, IO80211InfraInterface)

namespace {
uint32_t llwTxSubmissionAction(OSObject *owner, IOSkywalkTxSubmissionQueue *, IOSkywalkPacket *const *packets, uint32_t count, void *) {
    return ((WTLWirelessLlwIf *)owner)->submitPackets(packets, count);
}
uint32_t llwRxSubmissionAction(OSObject *, IOSkywalkRxSubmissionQueue *, IOSkywalkPacket *const *, uint32_t, void *) { return 0; }
uint32_t llwTxCompletionAction(OSObject *, IOSkywalkTxCompletionQueue *, IOSkywalkPacket **, uint32_t, void *) { return 0; }
uint32_t llwRxCompletionAction(OSObject *, IOSkywalkRxCompletionQueue *, IOSkywalkPacket **, uint32_t, void *) { return 0; }

inline uint16_t llwRd16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
inline void llwRel(OSObject *o) { if (o) o->release(); }
} // namespace

WTLWirelessLlwIf *WTLWirelessLlwIf::withController(WTLWirelessNative *controller, uint32_t ifId, uint32_t role, const uint8_t mac[6]) {
    WTLWirelessLlwIf *i = OSTypeAlloc(WTLWirelessLlwIf);
    if (!i) return nullptr;
    if (!i->init()) { i->release(); return nullptr; }
    ether_addr addr = {};
    if (mac) memcpy(&addr, mac, 6);
    if (!i->IO80211SkywalkInterface::init(controller, &addr)) { i->release(); return nullptr; }
    i->setInterfaceRole(role);
    i->setInterfaceId(ifId);
    i->ctl = controller;
    if (mac) memcpy(i->llwMac, mac, 6);
    if (!i->attach(controller)) { i->release(); return nullptr; }
    return i;
}

bool WTLWirelessLlwIf::init() {
    if (!super_llw::init()) return false;
    rxLock = IOLockAlloc();
    rxRing = (RxFrame *)IOMalloc(sizeof(RxFrame) * kRxRing);
    txBatch = (TxItem *)IOMalloc(sizeof(TxItem) * kTxBatch);
    return rxLock && rxRing && txBatch;
}

bool WTLWirelessLlwIf::createPoolAndQueues() {
    IOSkywalkPacketBufferPool::PoolOptions po;
    bzero(&po, sizeof(po));
    po.packets0 = po.packets1 = kPoolPackets;
    po.bufferSize = kPoolBufferSize;
    po.one = 1;
    po.flags = 1;
    pool = IOSkywalkPacketBufferPool::withName("WTLWirelessLlwPool", this, 1, &po);
    if (!pool) return false;
    rxSub = IOSkywalkRxSubmissionQueue::withPool(pool, kRxCapacity, 0, 0, this, llwRxSubmissionAction, this, 0);
    for (uint32_t i = 0; i < kNumTx; i++) {
        txSub[i] = IOSkywalkTxSubmissionQueue::withPool(pool, kTxCapacity, i, this, llwTxSubmissionAction, this, 0);
        if (!txSub[i]) return false;
    }
    txComp = IOSkywalkTxCompletionQueue::withPool(pool, kTxCapacity, kNumTx, this, llwTxCompletionAction, this, 0);
    rxComp = IOSkywalkRxCompletionQueue::withPool(pool, kRxCapacity, kNumTx + 1, this, llwRxCompletionAction, this, 0);
    return rxSub && txComp && rxComp;
}

bool WTLWirelessLlwIf::startWithInfo(WTLWirelessNative *controller, WTLWirelessAwdlIf *parent,
                                     IOSkywalkEthernetInterface::RegistrationInfo *info) {
    ctl = controller;
    parentIf = parent;
    ops8 = controller ? controller->coreOps8() : nullptr;
    core = controller ? controller->coreHandle() : nullptr;
    coreLoop = controller ? controller->coreLoop() : nullptr;
    if (coreLoop) coreLoop->retain();
    if (!ctl || !parent || !ops8 || !core || !coreLoop || !info) return false;
    setLowLatencyEnabled(true);
    setParentInterface(parent);
    parent->setCompanionLowLatencySkywalkInterface(this);
    if (!super_llw::start(ctl)) {
        nativeTrace(ctl, "llw:IO80211InfraInterface::start failed");
        prepareForShutdown();
        return false;
    }
    queued = getWorkQueue();
    if (!queued) { prepareForShutdown(); return false; }
    queued->retain();
    if (!createPoolAndQueues()) {
        nativeTrace(ctl, "llw:pool/queues failed");
        prepareForShutdown();
        return false;
    }
    IOSkywalkPacketQueue *queues[kNumTx + 2];
    uint32_t n = 0;
    for (uint32_t i = 0; i < kNumTx; i++) queues[n++] = txSub[i];
    queues[n++] = txComp;
    queues[n++] = rxComp;
    for (uint32_t i = 0; i < n; i++) {
        if (queued->addEventSource(queues[i]) != kIOReturnSuccess) {
            nativeTrace(ctl, "llw:addEventSource %u failed", i);
            prepareForShutdown();
            return false;
        }
    }
    llwTimer = IOTimerEventSource::timerEventSource(this, &WTLWirelessLlwIf::llwTick);
    if (!llwTimer || queued->addEventSource(llwTimer) != kIOReturnSuccess) {
        nativeTrace(ctl, "llw:timer failed");
        prepareForShutdown();
        return false;
    }
    IOReturn rr = registerInfraEthernetInterface(info, queues, n, pool, pool);
    nativeTrace(ctl, "llw:registerInfraEthernetInterface=%x", rr);
    if (rr != kIOReturnSuccess) { prepareForShutdown(); return false; }
    registerService(kIOServiceAsynchronous);
    setRunningState(false);
    IOReturn dr = deferBSDAttach(false);
    nativeTrace(ctl, "llw:deferBSDAttach=%x bsd=%s", dr, getBSDName() ? getBSDName() : "");
    return true;
}

void WTLWirelessLlwIf::stopTimersSafely() {
    __atomic_store_n(&stopping, true, __ATOMIC_RELEASE);
    __atomic_store_n(&dpEnabled, false, __ATOMIC_RELEASE);
    auto stopFn = [](OSObject *owner, void *, void *, void *, void *) -> IOReturn {
        WTLWirelessLlwIf *self = static_cast<WTLWirelessLlwIf *>(owner);
        if (self->llwTimer) {
            self->llwTimer->cancelTimeout();
            if (self->queued) self->queued->removeEventSource(self->llwTimer);
            self->llwTimer->release();
            self->llwTimer = nullptr;
        }
        return kIOReturnSuccess;
    };
    if (queued && llwTimer) queued->runAction(stopFn, this, nullptr, nullptr, nullptr, nullptr);
    else if (llwTimer) stopFn(this, nullptr, nullptr, nullptr, nullptr);
    if (parentIf) {
        parentIf->setCompanionLowLatencySkywalkInterface(nullptr);
        parentIf = nullptr;
    }
}

void WTLWirelessLlwIf::prepareForShutdown() {
    stopTimersSafely();
}

void WTLWirelessLlwIf::destroyPoolAndQueues() {
    stopTimersSafely();
    while (pendingCount && txComp) {
        if (txComp->enqueuePackets(pendingTx, 1, 0) != kIOReturnSuccess) break;
        memmove(pendingTx, pendingTx + 1, (--pendingCount) * sizeof(pendingTx[0]));
    }
    if (txBatch) { IOFree(txBatch, sizeof(TxItem) * kTxBatch); txBatch = nullptr; }
    IOSkywalkPacketQueue *all[kNumTx + 2];
    uint32_t n = 0;
    for (uint32_t i = 0; i < kNumTx; i++) { all[n++] = txSub[i]; txSub[i] = nullptr; }
    all[n++] = txComp;
    all[n++] = rxComp;
    txComp = nullptr;
    rxComp = nullptr;
    for (uint32_t i = 0; i < n; i++) {
        if (!all[i]) continue;
        all[i]->disable();
        if (queued) queued->removeEventSource(all[i]);
        all[i]->release();
    }
    llwRel(rxSub);     rxSub = nullptr;
    llwRel(queued);    queued = nullptr;
    llwRel(pool);      pool = nullptr;
    llwRel(coreLoop);  coreLoop = nullptr;
}

void WTLWirelessLlwIf::stop(IOService *provider) {
    destroyPoolAndQueues();
    super_llw::stop(provider);
}

void WTLWirelessLlwIf::free() {
    destroyPoolAndQueues();
    if (rxRing) { IOFree(rxRing, sizeof(RxFrame) * kRxRing); rxRing = nullptr; }
    if (rxLock) { IOLockFree(rxLock); rxLock = nullptr; }
    super_llw::free();
}

CCLogStream *WTLWirelessLlwIf::getLogger() const { return ctl ? ctl->getLogger() : nullptr; }
IO80211Controller *WTLWirelessLlwIf::getController() { return ctl; }
uint32_t WTLWirelessLlwIf::getTxQueueDepth() { return kTxCapacity; }
uint32_t WTLWirelessLlwIf::getRxQueueCapacity() { return kRxCapacity; }
IOSkywalkPacketQueue *WTLWirelessLlwIf::getMultiCastQueue() { return nullptr; }
uint16_t WTLWirelessLlwIf::getTxHeadroom() { return 0; }
IOSkywalkRxCompletionQueue *WTLWirelessLlwIf::getRxCompQueue() { return rxComp; }
IOSkywalkTxCompletionQueue *WTLWirelessLlwIf::getTxCompQueue() { return txComp; }
IOSkywalkTxSubmissionQueue *WTLWirelessLlwIf::getTxSubQueue(apple80211_wme_ac ac) { return (uint32_t)ac < kNumTx ? txSub[(uint32_t)ac] : nullptr; }
IOSkywalkPacketBufferPool *WTLWirelessLlwIf::getTxPacketPool() { return pool; }
IOSkywalkPacketBufferPool *WTLWirelessLlwIf::getRxPacketPool() { return pool; }
uint8_t WTLWirelessLlwIf::getNumTxQueues() { return kNumTx; }
uint32_t WTLWirelessLlwIf::getHardwareAssists() { return 0; }
const char *WTLWirelessLlwIf::getBSDNamePrefix() { return "llw"; }
IOReturn WTLWirelessLlwIf::configureMulticastFilter(uint32_t, ether_addr const *, uint32_t) { return kIOReturnSuccess; }

#if defined(MTK_ABI_SEQUOIA)
IOReturn WTLWirelessLlwIf::setMacAddress(ether_addr &addr) { memcpy(llwMac, &addr, 6); return kIOReturnSuccess; }
#else
IOReturn WTLWirelessLlwIf::setMacAddress(mloAddrArray &) { return kIOReturnSuccess; }
#endif

IOReturn WTLWirelessLlwIf::initBSDInterfaceParameters(ifnet_init_eparams *eparams, sockaddr_dl **lladdr) {
    IOReturn r = super_llw::initBSDInterfaceParameters(eparams, lladdr);
    if (r == kIOReturnSuccess && eparams) {
        uniqueId = (uint64_t)(uintptr_t)this;
        *(const void **)((uint8_t *)eparams + 0x10) = &uniqueId;
        *(uint32_t *)((uint8_t *)eparams + 0x18) = sizeof(uniqueId);
    }
    return r;
}

IOReturn WTLWirelessLlwIf::processBSDCommand(__ifnet *netif, uint32_t command, void *data) {
    if (command == 0x802069c8 || command == 0x802869c8 ||
        command == 0xc02069c8 || command == 0xc02069c9 || command == 0xc02869c9)
        return 0x16;   // EINVAL, matching AppleBCMWLANLowLatencyInterface::processBSDCommand
    return super_llw::processBSDCommand(netif, command, data);
}

IOReturn WTLWirelessLlwIf::enableDatapath() {
    if (__atomic_load_n(&stopping, __ATOMIC_ACQUIRE) || !llwTimer || !txComp || !rxComp) return kIOReturnNotReady;
    if (__atomic_load_n(&dpEnabled, __ATOMIC_ACQUIRE)) return kIOReturnSuccess;
    txComp->enable();
    rxComp->enable();
    for (uint32_t i = 0; i < kNumTx; i++) if (txSub[i]) txSub[i]->enable();
    __atomic_store_n(&dpEnabled, true, __ATOMIC_RELEASE);
    setRunningState(true);
    llwTimer->setTimeoutMS(kTickMs);
    nativeTrace(ctl, "llw:dp enabled");
    return kIOReturnSuccess;
}

IOReturn WTLWirelessLlwIf::disableDatapath() {
    if (!__atomic_load_n(&dpEnabled, __ATOMIC_ACQUIRE)) return kIOReturnSuccess;
    __atomic_store_n(&dpEnabled, false, __ATOMIC_RELEASE);
    setRunningState(false);
    for (uint32_t i = 0; i < kNumTx; i++) if (txSub[i]) txSub[i]->disable();
    nativeTrace(ctl, "llw:dp disabled");
    return kIOReturnSuccess;
}

IOReturn WTLWirelessLlwIf::enable(uint32_t options) {
    IOReturn r = super_llw::enable(options);
    if (r == kIOReturnSuccess) r = enableDatapath();
    nativeTrace(ctl, "llw:enable opt=%x rc=%x", options, r);
    return r;
}

IOReturn WTLWirelessLlwIf::disable(uint32_t options) {
    disableDatapath();
    IOReturn r = super_llw::disable(options);
    nativeTrace(ctl, "llw:disable opt=%x rc=%x", options, r);
    return r;
}

void WTLWirelessLlwIf::setInterfaceEnable(bool enabled) {
    super_llw::setInterfaceEnable(enabled);
    if (enabled) {
        if (enableDatapath() == kIOReturnSuccess) {
            setRunningState(true);
#if defined(MTK_ABI_SEQUOIA)
            setLinkState((IO80211LinkState)2, 1, false, 0);
#else
            setLinkState((IO80211LinkState)2, 1, false, 0, 0);
#endif
        }
    } else {
        disableDatapath();
        setRunningState(false);
#if defined(MTK_ABI_SEQUOIA)
        setLinkState((IO80211LinkState)1, 0, false, 0);
#else
        setLinkState((IO80211LinkState)1, 0, false, 0, 0);
#endif
    }
    nativeTrace(ctl, "llw:setInterfaceEnable=%u", enabled);
}

void WTLWirelessLlwIf::recordUdpPort(uint16_t port) {
    if (!port || !rxLock) return;
    IOLockLock(rxLock);
    bool seen = false;
    for (uint32_t i = 0; i < kTrackedPorts; i++) {
        if (trackedPorts[i] == port) { seen = true; break; }
    }
    if (!seen) {
        trackedPorts[trackedHead] = port;
        trackedHead = (trackedHead + 1) % kTrackedPorts;
    }
    IOLockUnlock(rxLock);
}

bool WTLWirelessLlwIf::ownsUdpPortLocked(uint16_t port) const {
    if (!port) return false;
    for (uint32_t i = 0; i < kTrackedPorts; i++) {
        if (trackedPorts[i] == port) return true;
    }
    return false;
}

bool WTLWirelessLlwIf::wantsRxFrame(const uint8_t *f, uint32_t len) const {
    diagCbCalls++;
    if (__atomic_load_n(&stopping, __ATOMIC_ACQUIRE) || !__atomic_load_n(&dpEnabled, __ATOMIC_ACQUIRE) || !f || len < 54) { diagNotDp++; return false; }
    if (f[0] & 1) { diagNotUc++; return false; }                    // multicast/broadcast stays on awdl0
    if (llwRd16(f + 12) != 0x86dd) { diagNotV6++; return false; }   // IPv6 only
    if (f[22] == 0xfd || f[38] == 0xfd) { diagFdMatch++; return true; }
    if (f[20] == 17 && len >= 62 && rxLock) {
        uint16_t dport = llwRd16(f + 56);
        IOLockLock(rxLock);
        bool match = ownsUdpPortLocked(dport);
        IOLockUnlock(rxLock);
        if (!match) diagNotFd++;
        return match;
    }
    diagNotFd++;
    return false;
}

void WTLWirelessLlwIf::enqueueRx(const uint8_t *ethFrame, uint32_t len) {
    if (!rxLock || !ethFrame || len < 14 || len > sizeof(RxFrame::bytes)) {
        rxDropped++;
        return;
    }
    IOLockLock(rxLock);
    if (__atomic_load_n(&stopping, __ATOMIC_ACQUIRE) || !__atomic_load_n(&dpEnabled, __ATOMIC_ACQUIRE) || !rxRing) {
        rxDropped++;
        IOLockUnlock(rxLock);
        return;
    }
    uint32_t next = (rxHead + 1) % kRxRing;
    if (next == rxTail) {
        rxDropped++;
    } else {
        RxFrame &f = rxRing[rxHead];
        f.length = len;
        memcpy(f.bytes, ethFrame, len);
        rxHead = next;
        rxQueued++;
    }
    IOLockUnlock(rxLock);
}

void WTLWirelessLlwIf::noteTxSpace() {
    if (!rxLock || __atomic_load_n(&stopping, __ATOMIC_ACQUIRE)) return;
    IOLockLock(rxLock);
    if (!__atomic_load_n(&stopping, __ATOMIC_ACQUIRE)) txSpace = true;
    IOLockUnlock(rxLock);
}

IOReturn WTLWirelessLlwIf::gatedTx(OSObject *owner, void *arg, void *, void *, void *) {
    WTLWirelessLlwIf *self = static_cast<WTLWirelessLlwIf *>(owner);
    if (!self || !self->ops8 || !self->core) return kIOReturnNotReady;
    uint32_t n = (uint32_t)(uintptr_t)arg;
    for (uint32_t k = 0; k < n; k++) {
        TxItem &t = self->txBatch[k];
        if (!t.bytes || !t.length) { t.result = MTK_TX_DROPPED; continue; }
        t.result = self->ops8->llw_tx_data(self->core, t.bytes, t.length);
        if (t.result == MTK_TX_STALL) {
            for (uint32_t j = k + 1; j < n; j++) self->txBatch[j].result = MTK_TX_STALL;
            break;
        }
    }
    return kIOReturnSuccess;
}

uint32_t WTLWirelessLlwIf::submitPackets(IOSkywalkPacket *const *packets, uint32_t count) {
    diagTxCalls++;
    if (stopping || !dpEnabled || !packets || !txBatch || !coreLoop || !ops8) return 0;
    if (pendingCount + 1 > kTxPending) { txPendingFull = true; return 0; }
    uint32_t n = 0;
    for (; n < count && n < kTxBatch && pendingCount + n < kTxPending; n++) {
        IOSkywalkPacket *p = packets[n];
        TxItem &t = txBatch[n];
        t.bytes = nullptr;
        t.length = 0;
        t.result = MTK_TX_DROPPED;
        if (!p) break;
        bool single = p->getPacketBufferCount() == 1;
        uint32_t len = p->getDataLength(), size = single ? p->getBufferSize() : 0;
        uint16_t offset = single ? p->getDataOffset() : 0;
        const uint8_t *base = single ? (const uint8_t *)p->getDataVirtualAddress() : nullptr;
        if (base && len >= 14 && len <= 1514 && offset <= size && len <= size - offset) {
            t.bytes = base + offset;
            t.length = len;
            if (!(t.bytes[0] & 1) && len >= 62 && llwRd16(t.bytes + 12) == 0x86dd && t.bytes[20] == 17)
                recordUdpPort(llwRd16(t.bytes + 54));
        }
    }
    if (!n) return 0;
    coreLoop->runAction(gatedTx, this, (void *)(uintptr_t)n);
    uint32_t used = 0;
    for (; used < n; used++) {
        TxItem &t = txBatch[used];
        if (t.result == MTK_TX_STALL) { txStalled++; break; }
        if (t.result == MTK_TX_OK) txSent++; else txDropped++;
        pendingTx[pendingCount++] = packets[used];
    }
    if (used == n && n < count && pendingCount >= kTxPending) txPendingFull = true;
    return used;
}

void WTLWirelessLlwIf::completeTx() {
    uint32_t done = 0;
    while (done < pendingCount && txComp) {
        if (txComp->enqueuePackets(&pendingTx[done], 1, 0) != kIOReturnSuccess) break;
        done++;
    }
    if (!done) return;
    pendingCount -= done;
    if (pendingCount) memmove(pendingTx, pendingTx + done, pendingCount * sizeof(pendingTx[0]));
    txCompleted += done;
}

void WTLWirelessLlwIf::restartTx() {
    bool space = false;
    if (rxLock) {
        IOLockLock(rxLock);
        space = txSpace;
        txSpace = false;
        IOLockUnlock(rxLock);
    }
    if (txPendingFull && pendingCount < kTxPending - kTxBatch) { txPendingFull = false; space = true; }
    if (space && dpEnabled)
        for (uint32_t i = 0; i < kNumTx; i++) if (txSub[i]) txSub[i]->requestDequeue(nullptr, 1);
}

void WTLWirelessLlwIf::drainRx() {
    if (!pool || !rxComp || !rxLock || !rxRing) return;
    for (uint32_t batch = 0; batch < kRxBatch; batch++) {
        RxFrame f;
        IOLockLock(rxLock);
        bool ready = rxHead != rxTail;
        if (ready) { f = rxRing[rxTail]; rxTail = (rxTail + 1) % kRxRing; }
        IOLockUnlock(rxLock);
        if (!ready) break;
        IOSkywalkPacket *p = nullptr;
        IOReturn r = pool->allocatePacket(1, &p, 1);
        if (r == kIOReturnSuccess && p) {
            r = p->prepareWithQueue(nullptr, 0, 0);
            void *data = (r == kIOReturnSuccess && p->getPacketBufferCount() == 1) ? p->getDataVirtualAddress() : nullptr;
            if (r == kIOReturnSuccess && (!data || p->getBufferSize() < f.length)) r = kIOReturnNoSpace;
            if (r == kIOReturnSuccess) {
                memcpy(data, f.bytes, f.length);
                r = p->setDataOffsetAndLength(0, f.length);
            }
            if (r == kIOReturnSuccess) {
                IOSkywalkNetworkPacket *np = static_cast<IOSkywalkNetworkPacket *>(p);
                r = np->setHeadroom(0);
                if (r == kIOReturnSuccess) r = np->setLinkHeaderLength(14);
                if (r == kIOReturnSuccess) r = np->setRxChecksumInfo(0, 0);
            }
            if (r == kIOReturnSuccess) r = rxComp->enqueuePackets(&p, 1, 0);
            if (r == kIOReturnSuccess) rxInjected++;
            else { rxDropped++; pool->deallocatePacket(p); }
        } else {
            rxDropped++;
        }
    }
}

void WTLWirelessLlwIf::llwTick(OSObject *owner, IOTimerEventSource *) {
    WTLWirelessLlwIf *self = static_cast<WTLWirelessLlwIf *>(owner);
    if (!self || self->stopping || !self->llwTimer) return;
    if (self->dpEnabled) {
        self->drainRx();
        self->completeTx();
        self->restartTx();
        if ((self->tickCount++ % 500) == 0) {
            char s[128];
            snprintf(s, sizeof(s), "tx %u tdrop %u tstall %u tcomp %u rxq %u rxinj %u rdrop %u",
                     self->txSent, self->txDropped, self->txStalled, self->txCompleted,
                     self->rxQueued, self->rxInjected, self->rxDropped);
            self->setProperty("MtkLlwStats", s);
            snprintf(s, sizeof(s), "cb %u !dp %u !uc %u !v6 %u !fd %u fd %u txc %u",
                     self->diagCbCalls, self->diagNotDp, self->diagNotUc,
                     self->diagNotV6, self->diagNotFd, self->diagFdMatch, self->diagTxCalls);
            self->setProperty("MtkLlwDiag", s);
        }
    }
    if (!self->stopping && self->dpEnabled && self->llwTimer)
        self->llwTimer->setTimeoutMS(kTickMs);
}
#endif
