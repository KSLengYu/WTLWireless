// <wtl> project: wtlwireless | file: src/native/WTLWirelessAwdlIf.cpp | author: KSLengYu </wtl>
// SPDX-License-Identifier: ISC
// See WTLWirelessAwdlIf.hpp: Stage 1 AWDL virtual interface lifecycle, queues, and protocol handlers.
#include "WTLWirelessAwdlIf.hpp"
#include "WTLWirelessNative.hpp"
#include "MtkNativeTrace.hpp"
#include <IOKit/IOLib.h>
#include <kern/clock.h>
#include <net/ethernet.h>
#include <string.h>
#include <sys/kpi_mbuf.h>

// IO80211VirtualInterface::allocBpfResources() calls getTxPacketPool()->allocatePacket(&pkt, 0)
// and expects pkt->getDataVirtualAddress() to be usable immediately (Apple's PCIe pool prepares
// inside allocatePacket; plain IOSkywalkPacketBufferPool leaves pkt->buffers[0] NULL).
class WTLWirelessAwdlPacketPool final : public IOSkywalkPacketBufferPool {
    OSDeclareDefaultStructors(WTLWirelessAwdlPacketPool)
public:
    using IOSkywalkPacketBufferPool::allocatePacket;
    static WTLWirelessAwdlPacketPool *withName(const char *name, OSObject *owner, uint32_t packetType, const PoolOptions *opts);
    IOReturn allocatePacket(IOSkywalkPacket **packet, uint32_t options) override;
};
OSDefineMetaClassAndStructors(WTLWirelessAwdlPacketPool, IOSkywalkPacketBufferPool)

WTLWirelessAwdlPacketPool *WTLWirelessAwdlPacketPool::withName(const char *name, OSObject *owner, uint32_t packetType, const PoolOptions *opts) {
    WTLWirelessAwdlPacketPool *p = OSTypeAlloc(WTLWirelessAwdlPacketPool);
    if (p && !p->initWithName(name, owner, packetType, opts)) {
        p->release();
        return nullptr;
    }
    return p;
}

IOReturn WTLWirelessAwdlPacketPool::allocatePacket(IOSkywalkPacket **packet, uint32_t options) {
    IOReturn r = IOSkywalkPacketBufferPool::allocatePacket(packet, options);
    if (r == kIOReturnSuccess && packet && *packet) {
        IOReturn pr = (*packet)->prepareWithQueue(nullptr, 1, 0);
        if (pr != kIOReturnSuccess) {
            deallocatePacket(*packet);
            *packet = nullptr;
            return pr;
        }
    }
    return r;
}

#define super IO80211AWDLProtocol
OSDefineMetaClassAndStructors(WTLWirelessAwdlIf, IO80211AWDLProtocol)

namespace {
uint32_t awdlTxSubmissionAction(OSObject *owner, IOSkywalkTxSubmissionQueue *, IOSkywalkPacket *const *packets, uint32_t count, void *) {
    return ((WTLWirelessAwdlIf *)owner)->submitPackets(packets, count);
}
uint32_t awdlRxSubmissionAction(OSObject *, IOSkywalkRxSubmissionQueue *, IOSkywalkPacket *const *, uint32_t, void *) { return 0; }
uint32_t awdlTxCompletionAction(OSObject *, IOSkywalkTxCompletionQueue *, IOSkywalkPacket **, uint32_t, void *) { return 0; }
uint32_t awdlRxCompletionAction(OSObject *, IOSkywalkRxCompletionQueue *, IOSkywalkPacket **, uint32_t, void *) { return 0; }

template <typename T>
inline T &field(IOSkywalkEthernetInterface::RegistrationInfo *info, size_t off) { return *(T *)((uint8_t *)info + off); }
template <typename T>
inline void store(void *d, size_t off, T v) { memcpy((uint8_t *)d + off, &v, sizeof(v)); }
template <typename T>
inline T load(const void *d, size_t off) { T v; memcpy(&v, (const uint8_t *)d + off, sizeof(v)); return v; }
inline void rel(OSObject *o) { if (o) o->release(); }
inline uint64_t uptimeNs() {
    uint64_t abstime = 0, ns = 0;
    clock_get_uptime(&abstime);
    absolutetime_to_nanoseconds(abstime, &ns);
    return ns;
}
} // namespace

// ---- creation and start --------------------------------------------------------------------------------------------------

WTLWirelessAwdlIf *WTLWirelessAwdlIf::withOptions(WTLWirelessNative *controller, const ether_addr *mac, const char *name) {
    if (!controller) return nullptr;
    WTLWirelessAwdlIf *i = OSTypeAlloc(WTLWirelessAwdlIf);
    if (!i) return nullptr;
    if (!i->init()) { i->release(); return nullptr; }

    ether_addr addr;
    const uint8_t *m = mac ? (const uint8_t *)mac : nullptr;
    bool validMac = m && !(m[0] & 1) && (m[0] | m[1] | m[2] | m[3] | m[4] | m[5]);
    if (validMac) {
        memcpy(&addr, m, 6);
    } else {
        memcpy(&addr, controller->stationAddress(), 6);
        uint8_t *a = (uint8_t *)&addr;
        a[0] = (uint8_t)((a[0] | 0x02u) & ~0x01u);
        a[5] ^= 0x01u;
    }

    const char *ifName = (name && name[0]) ? name : "awdl";
    if (!i->IO80211VirtualInterface::init(controller, &addr, 6, ifName)) {
        i->release();
        return nullptr;
    }
    i->setInterfaceId(2);
    i->ctl = controller;
    memcpy(i->awdlMac, &addr, 6);
    if (!i->attach(controller)) {
        i->release();
        return nullptr;
    }
    return i;
}

bool WTLWirelessAwdlIf::init() {
    if (!IO80211SkywalkInterface::init()) return false;
    rxLock = IOLockAlloc();
    rxRing = (AwdlRxItem *)IOMalloc(sizeof(AwdlRxItem) * kRxActionRing);
    dataRxRing = (AwdlDataRxItem *)IOMalloc(sizeof(AwdlDataRxItem) * kRxDataRing);
    return rxLock != nullptr && rxRing != nullptr && dataRxRing != nullptr;
}

bool WTLWirelessAwdlIf::createPoolAndQueues() {
    IOSkywalkPacketBufferPool::PoolOptions po;
    bzero(&po, sizeof(po));
    po.packets0 = po.packets1 = kPoolPackets;
    po.bufferSize = kPoolBufferSize;
    po.one = 1;
    po.flags = 1;
    pool = WTLWirelessAwdlPacketPool::withName("WTLWirelessAwdlPool", this, 1, &po);
    if (!pool) return false;
    rxSub = IOSkywalkRxSubmissionQueue::withPool(pool, kRxCapacity, 0, 0, this, awdlRxSubmissionAction, this, 0);
    for (uint32_t i = 0; i < kNumTx; i++) {
        txSub[i] = IOSkywalkTxSubmissionQueue::withPool(pool, kTxCapacity, i, this, awdlTxSubmissionAction, this, 0);
        if (!txSub[i]) return false;
    }
    txComp = IOSkywalkTxCompletionQueue::withPool(pool, kTxCapacity, kNumTx, this, awdlTxCompletionAction, this, 0);
    rxComp = IOSkywalkRxCompletionQueue::withPool(pool, kRxCapacity, kNumTx + 1, this, awdlRxCompletionAction, this, 0);
    return rxSub && txComp && rxComp;
}

bool WTLWirelessAwdlIf::startWithInfo(WTLWirelessNative *controller, IOSkywalkEthernetInterface::RegistrationInfo *info) {
    ctl = controller;
    if (!controller || !info || field<uint32_t>(info, 0) != 1 || field<uint32_t>(info, 4) != 0x130) {
        nativeTrace(controller, "awdl:bad RegistrationInfo");
        return false;
    }
    if (!super::start(controller)) {
        nativeTrace(ctl, "awdl:IO80211VirtualInterface::start=0");
        return false;
    }
    IO80211WorkQueue *wq = controller->getWorkQueue();
    if (!wq) wq = getWorkQueue();
    if (!wq) {
        nativeTrace(ctl, "awdl:no work queue");
        return false;
    }
    if (!createPoolAndQueues()) {
        nativeTrace(ctl, "awdl:pool/queue creation failed");
        destroyPoolAndQueues();
        return false;
    }
    IOSkywalkPacketQueue *queues[kNumTx + 2];
    uint32_t n = 0;
    for (uint32_t i = 0; i < kNumTx; i++) queues[n++] = txSub[i];
    queues[n++] = txComp;
    queues[n++] = rxComp;
    wq->retain();
    queued = wq;
    for (uint32_t i = 0; i < n; i++) {
        IOReturn r = wq->addEventSource(queues[i]);
        if (r != kIOReturnSuccess) {
            nativeTrace(ctl, "awdl:addEventSource[%u]=%x", i, r);
            destroyPoolAndQueues();
            return false;
        }
    }
    txTimer = IOTimerEventSource::timerEventSource(this, txTick);
    if (!txTimer || queued->addEventSource(txTimer) != kIOReturnSuccess) {
        nativeTrace(ctl, "awdl:txTimer failed");
        destroyPoolAndQueues();
        return false;
    }
    awdlTimer = IOTimerEventSource::timerEventSource(this, awdlTick);
    if (!awdlTimer || queued->addEventSource(awdlTimer) != kIOReturnSuccess) {
        nativeTrace(ctl, "awdl:awdlTimer failed");
        destroyPoolAndQueues();
        return false;
    }

    // Matches AppleBCMWLANProximityInterface::start: 0x594 (1428) RX/TX segment sizes
    field<uint32_t>(info, 0x48) = 0x594;
    field<uint32_t>(info, 0x4c) = 0x594;
    IOReturn rr = registerEthernetInterface(info, queues, n, pool, pool, 0);
    nativeTrace(ctl, "awdl:registerEthernetInterface=%x", rr);
    if (rr != kIOReturnSuccess) {
        destroyPoolAndQueues();
        return false;
    }
    registerService(kIOServiceAsynchronous);
    setRunningState(false);
    awdlTimer->setTimeoutMS(kPollMs);
    const char *bsd = getBSDName();
    nativeTrace(ctl, "awdl:started bsd=%s", bsd ? bsd : "?");
    return true;
}

void WTLWirelessAwdlIf::stopTimersSafely() {
    stopping = true;
    dpEnabled = false;
    syncEnabled = 0;
    auto stopFn = [](OSObject *owner, void *, void *, void *, void *) -> IOReturn {
        WTLWirelessAwdlIf *self = static_cast<WTLWirelessAwdlIf *>(owner);
        if (self->awdlTimer) {
            self->awdlTimer->cancelTimeout();
            if (self->queued) self->queued->removeEventSource(self->awdlTimer);
            self->awdlTimer->release();
            self->awdlTimer = nullptr;
        }
        if (self->txTimer) {
            self->txTimer->cancelTimeout();
            if (self->queued) self->queued->removeEventSource(self->txTimer);
            self->txTimer->release();
            self->txTimer = nullptr;
        }
        return kIOReturnSuccess;
    };
    if (queued && (awdlTimer || txTimer)) queued->runAction(stopFn, this);
    else if (awdlTimer || txTimer) stopFn(this, nullptr, nullptr, nullptr, nullptr);
}

void WTLWirelessAwdlIf::prepareForShutdown() {
    stopTimersSafely();
}

void WTLWirelessAwdlIf::destroyPoolAndQueues() {
    stopTimersSafely();
    while (pendingCount && txComp) {
        if (txComp->enqueuePackets(pendingTx, 1, 0) != kIOReturnSuccess) break;
        memmove(pendingTx, pendingTx + 1, (--pendingCount) * sizeof(pendingTx[0]));
    }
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
    rel(rxSub);   rxSub = nullptr;
    rel(queued);  queued = nullptr;
    rel(pool);    pool = nullptr;
}

void WTLWirelessAwdlIf::stop(IOService *provider) {
    bool wasStopping = stopping;
    stopping = true;
    syncEnabled = 0;
    if (!wasStopping) pushCoreAwdlState(false);
    if (rxLock) {
        IOLockLock(rxLock);
        pendingAfHead = pendingAfTail = 0;
        IOLockUnlock(rxLock);
    }
    destroyPoolAndQueues();
    super::stop(provider);
}

void WTLWirelessAwdlIf::free() {
    destroyPoolAndQueues();
    if (dataRxRing) { IOFree(dataRxRing, sizeof(AwdlDataRxItem) * kRxDataRing); dataRxRing = nullptr; }
    if (rxRing) { IOFree(rxRing, sizeof(AwdlRxItem) * kRxActionRing); rxRing = nullptr; }
    if (rxLock) { IOLockFree(rxLock); rxLock = nullptr; }
    super::free();
}

// ---- accessors and enable/disable ----------------------------------------------------------------------------------------

const char *WTLWirelessAwdlIf::getBSDNamePrefix() { return "awdl"; }
CCLogStream *WTLWirelessAwdlIf::getLogger() const { return ctl ? ctl->getLogger() : nullptr; }
IO80211Controller *WTLWirelessAwdlIf::getController() { return ctl; }
uint32_t WTLWirelessAwdlIf::getTxQueueDepth() { return kTxCapacity; }
uint32_t WTLWirelessAwdlIf::getRxQueueCapacity() { return kRxCapacity; }
IOSkywalkPacketQueue *WTLWirelessAwdlIf::getMultiCastQueue() { return nullptr; }
uint16_t WTLWirelessAwdlIf::getTxHeadroom() { return 0x40; }
IOSkywalkRxCompletionQueue *WTLWirelessAwdlIf::getRxCompQueue() { return rxComp; }
IOSkywalkTxCompletionQueue *WTLWirelessAwdlIf::getTxCompQueue() { return txComp; }
IOSkywalkTxSubmissionQueue *WTLWirelessAwdlIf::getTxSubQueue(apple80211_wme_ac ac) { return (uint32_t)ac < kNumTx ? txSub[(uint32_t)ac] : nullptr; }
IOSkywalkPacketBufferPool *WTLWirelessAwdlIf::getTxPacketPool() { return pool; }
IOSkywalkPacketBufferPool *WTLWirelessAwdlIf::getRxPacketPool() { return pool; }
uint8_t WTLWirelessAwdlIf::getNumTxQueues() { return kNumTx; }

IOReturn WTLWirelessAwdlIf::enableDatapath() {
    if (!txComp || !rxComp) return kIOReturnNotReady;
    if (dpEnabled) return kIOReturnSuccess;
    txComp->enable();
    rxComp->enable();
    for (uint32_t i = 0; i < kNumTx; i++) if (txSub[i]) txSub[i]->enable();
    dpEnabled = true;
    setRunningState(true);
    setLQM(100);
    if (!stopping && awdlTimer) awdlTimer->setTimeoutMS(kPollMs);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::disableDatapath() {
    auto stopDp = [](OSObject *target, void *, void *, void *, void *) -> IOReturn {
        WTLWirelessAwdlIf *self = (WTLWirelessAwdlIf *)target;
        self->dpEnabled = false;
        if (self->awdlTimer) self->awdlTimer->cancelTimeout();
        if (self->txTimer) self->txTimer->cancelTimeout();
        return kIOReturnSuccess;
    };
    if (!dpEnabled) return kIOReturnSuccess;
    if (queued) queued->runAction(stopDp, this);
    else stopDp(this, nullptr, nullptr, nullptr, nullptr);
    if (rxLock) {
        IOLockLock(rxLock);
        pendingAfHead = pendingAfTail = 0;
        IOLockUnlock(rxLock);
    }
    setRunningState(false);
    for (uint32_t i = 0; i < kNumTx; i++) if (txSub[i]) txSub[i]->disable();
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::enable(uint32_t options) {
    nativeCall(ctl, 'A', 1);
    IOReturn r = super::enable(options);
    if (r == kIOReturnSuccess) r = enableDatapath();
    nativeTrace(ctl, "awdl:enable opt=%x rc=%x", options, r);
    return r;
}

IOReturn WTLWirelessAwdlIf::disable(uint32_t options) {
    nativeCall(ctl, 'A', 0);
    disableDatapath();
    IOReturn r = super::disable(options);
    nativeTrace(ctl, "awdl:disable opt=%x rc=%x", options, r);
    return r;
}

void WTLWirelessAwdlIf::systemWillShutdown(IOOptionBits specifier) {
    prepareForShutdown();
    super::systemWillShutdown(specifier);
}

void WTLWirelessAwdlIf::setInterfaceEnable(bool enabled) {
    nativeTrace(ctl, "awdl:setInterfaceEnable=%u", enabled);
    super::setInterfaceEnable(enabled);
}

// ---- Stage 3 Data TX/RX + Stage 2 Action TX/RX ---------------------------------------------------------------------------

IOReturn WTLWirelessAwdlIf::gatedTxAwdlData(OSObject *owner, void *countArg, void *, void *, void *) {
    WTLWirelessAwdlIf *self = (WTLWirelessAwdlIf *)owner;
    const mtk_core_ops_v8 *ops8 = self && self->ctl ? self->ctl->coreOps8() : nullptr;
    void *core = self && self->ctl ? self->ctl->coreHandle() : nullptr;
    uint32_t n = (uint32_t)(uintptr_t)countArg;
    for (uint32_t k = 0; k < n; k++) {
        TxItem &t = self->txBatch[k];
        if (!ops8 || !core || !t.bytes) {
            t.result = MTK_TX_DROPPED;
            continue;
        }
        t.result = ops8->awdl_tx_data(core, t.bytes, t.length);
        if (t.result == MTK_TX_STALL) {
            for (uint32_t j = k + 1; j < n; j++) self->txBatch[j].result = MTK_TX_STALL;
            break;
        }
    }
    return kIOReturnSuccess;
}

uint32_t WTLWirelessAwdlIf::submitPackets(IOSkywalkPacket *const *packets, uint32_t count) {
    if (stopping || !dpEnabled || !packets) return 0;
    if (pendingCount + 1 > 512) { txPendingFull = true; return 0; }
    uint32_t n = 0;
    for (; n < count && n < kTxBatch && pendingCount + n < 512; n++) {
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
        }
    }
    if (!n) return 0;
    IOWorkLoop *cl = ctl ? ctl->coreLoop() : nullptr;
    if (cl && ctl->coreOps8() && ctl->coreHandle())
        cl->runAction(gatedTxAwdlData, this, (void *)(uintptr_t)n, nullptr, nullptr, nullptr);
    uint32_t used = 0;
    for (; used < n; used++) {
        TxItem &t = txBatch[used];
        if (t.result == MTK_TX_STALL) break;
        if (t.result == MTK_TX_OK) {
            dataTxOkCount++;
            dataTxBytes += t.length;
            if (t.bytes && (t.bytes[0] & 1)) dataTxMcastCount++;
            else dataTxUcastCount++;
        } else {
            dataTxDropCount++;
        }
        pendingTx[pendingCount++] = packets[used];
    }
    if (used == n && n < count && pendingCount >= 512) txPendingFull = true;
    if (!stopping && pendingCount && txTimer) txTimer->setTimeoutMS(1);
    return used;
}

void WTLWirelessAwdlIf::completeTx() {
    uint32_t done = 0;
    while (done < pendingCount && txComp) {
        if (txComp->enqueuePackets(&pendingTx[done], 1, 0) != kIOReturnSuccess) break;
        done++;
    }
    if (!done) return;
    pendingCount -= done;
    if (pendingCount) {
        memmove(pendingTx, pendingTx + done, pendingCount * sizeof(pendingTx[0]));
        if (!stopping && txTimer) txTimer->setTimeoutMS(1);
    }
}

void WTLWirelessAwdlIf::noteTxSpace() {
    if (!rxLock) return;
    IOLockLock(rxLock);
    txSpace = true;
    IOLockUnlock(rxLock);
}

void WTLWirelessAwdlIf::restartTx() {
    bool space = false;
    if (rxLock) {
        IOLockLock(rxLock);
        space = txSpace;
        txSpace = false;
        IOLockUnlock(rxLock);
    }
    if (txPendingFull && pendingCount < 512 - kTxBatch) { txPendingFull = false; space = true; }
    if (space && dpEnabled)
        for (uint32_t i = 0; i < kNumTx; i++) if (txSub[i]) txSub[i]->requestDequeue(nullptr, 1);
}

void WTLWirelessAwdlIf::txTick(OSObject *owner, IOTimerEventSource *) {
    WTLWirelessAwdlIf *self = (WTLWirelessAwdlIf *)owner;
    if (!self || self->stopping) return;
    self->completeTx();
    self->restartTx();
}

void WTLWirelessAwdlIf::enqueueRxData(const uint8_t *ethFrame, uint32_t len) {
    if (!rxLock || !dataRxRing || !ethFrame || len < 14 || len > sizeof(AwdlDataRxItem::bytes)) {
        dataRxDropCount++;
        return;
    }
    IOLockLock(rxLock);
    uint32_t next = (dataRxHead + 1) % kRxDataRing;
    if (next == dataRxTail) {
        dataRxDropCount++;
    } else {
        AwdlDataRxItem &item = dataRxRing[dataRxHead];
        item.len = (uint16_t)len;
        memcpy(item.bytes, ethFrame, len);
        dataRxHead = next;
        dataRxQueuedCount++;
    }
    IOLockUnlock(rxLock);
}

void WTLWirelessAwdlIf::drainRxData() {
    if (!rxLock || !dataRxRing || !dpEnabled || !pool || !rxComp) return;
    for (uint32_t batch = 0; batch < kRxDataRing; batch++) {
        IOLockLock(rxLock);
        bool ready = dataRxHead != dataRxTail;
        if (ready) {
            dataRxScratch = dataRxRing[dataRxTail];
            dataRxTail = (dataRxTail + 1) % kRxDataRing;
        }
        IOLockUnlock(rxLock);
        if (!ready) break;

        IOSkywalkPacket *p = nullptr;
        IOReturn r = pool->allocatePacket(1, &p, 1);
        if (r == kIOReturnSuccess && p) {
            r = p->prepareWithQueue(nullptr, 0, 0);
            void *data = (r == kIOReturnSuccess && p->getPacketBufferCount() == 1) ? p->getDataVirtualAddress() : nullptr;
            if (r == kIOReturnSuccess && (!data || p->getBufferSize() < dataRxScratch.len)) r = kIOReturnNoSpace;
            if (r == kIOReturnSuccess) {
                memcpy(data, dataRxScratch.bytes, dataRxScratch.len);
                r = p->setDataOffsetAndLength(0, dataRxScratch.len);
            }
            if (r == kIOReturnSuccess) {
                IOSkywalkNetworkPacket *np = static_cast<IOSkywalkNetworkPacket *>(p);
                bool broadcast = true;
                for (uint32_t b = 0; b < 6; b++) if (dataRxScratch.bytes[b] != 0xff) broadcast = false;
                r = np->setHeadroom(0);
                if (r == kIOReturnSuccess) r = np->setLinkHeaderLength(14);
                if (r == kIOReturnSuccess && broadcast) r = np->setIsLinkBroadcast(true);
                else if (r == kIOReturnSuccess && (dataRxScratch.bytes[0] & 1)) r = np->setIsLinkMulticast(true);
                if (r == kIOReturnSuccess) r = np->setRxChecksumInfo(0, 0);
            }
            if (r == kIOReturnSuccess) r = rxComp->enqueuePackets(&p, 1, 0);
            if (r != kIOReturnSuccess) pool->deallocatePacket(p);
        }
        if (r == kIOReturnSuccess && p) {
            dataRxInjectedCount++;
            dataRxBytes += dataRxScratch.len;
            if (dataRxScratch.bytes[0] & 1) dataRxMcastCount++;
            else dataRxUcastCount++;
        } else {
            dataRxDropCount++;
        }
    }
}

// ---- Stage 2 AWDL RX injection & Action frame TX --------------------------------------------------------------------------

void WTLWirelessAwdlIf::enqueueRxAction(const uint8_t sa[6], const uint8_t *body, uint32_t bodyLen,
                                        uint8_t channel, int8_t rssi) {
    if (!rxLock || !rxRing || !sa || !body || bodyLen < 16 || bodyLen > sizeof(AwdlRxItem::body)) {
        rxDropCount++;
        return;
    }
    uint64_t nowNs = uptimeNs();
    IOLockLock(rxLock);
    int32_t slot = -1;
    int32_t emptySlot = -1;
    for (uint32_t k = 0; k < kPeerRssiMax; k++) {
        if (peerRssi[k].valid && memcmp(peerRssi[k].mac, sa, 6) == 0) { slot = (int32_t)k; break; }
        if (!peerRssi[k].valid && emptySlot < 0) emptySlot = (int32_t)k;
    }
    if (slot < 0) slot = (emptySlot >= 0) ? emptySlot : (int32_t)(peerRssiNext++ % kPeerRssiMax);
    AwdlPeerRssi &pr = peerRssi[slot];
    memcpy(pr.mac, sa, 6);
    pr.ch = channel;
    pr.rssi = rssi;
    pr.lastNs = nowNs;
    pr.valid = true;

    uint32_t next = (rxHead + 1) % kRxActionRing;
    if (next == rxTail) {
        rxDropCount++;
    } else {
        AwdlRxItem &item = rxRing[rxHead];
        memcpy(item.sa, sa, 6);
        item.ch = channel;
        item.rssi = rssi;
        item.len = (uint16_t)bodyLen;
        memcpy(item.body, body, bodyLen);
        rxHead = next;
        rxQueuedCount++;
    }
    IOLockUnlock(rxLock);
}

bool WTLWirelessAwdlIf::lookupPeerRssi(const uint8_t mac[6], int8_t *rssiOut, uint8_t *chOut,
                                       uint32_t *ageMsOut, uint32_t maxAgeMs) {
    if (!rxLock || !mac) {
        if (rssiOut) *rssiOut = -128;
        if (chOut) *chOut = 0;
        if (ageMsOut) *ageMsOut = ~0u;
        return false;
    }
    uint64_t nowNs = uptimeNs();
    bool found = false;
    int8_t rssi = -128;
    uint8_t ch = 0;
    uint64_t ageMs = ~0ull;
    IOLockLock(rxLock);
    for (uint32_t k = 0; k < kPeerRssiMax; k++) {
        const AwdlPeerRssi &pr = peerRssi[k];
        if (pr.valid && memcmp(pr.mac, mac, 6) == 0) {
            found = true;
            rssi = pr.rssi;
            ch = pr.ch;
            ageMs = (nowNs >= pr.lastNs) ? ((nowNs - pr.lastNs) / 1000000ull) : 0ull;
            break;
        }
    }
    IOLockUnlock(rxLock);
    if (rssiOut) *rssiOut = rssi;
    if (chOut) *chOut = ch;
    if (ageMsOut) *ageMsOut = found ? (uint32_t)(ageMs > 0xffffffffull ? 0xffffffffu : ageMs) : ~0u;
    return found && ageMs <= (uint64_t)maxAgeMs;
}

void WTLWirelessAwdlIf::drainRxActions() {
    if (stopping || !dpEnabled || !rxLock || !rxRing) return;
    for (uint32_t n = 0; n < kRxActionRing; n++) {
        if (stopping || !dpEnabled) break;
        IOLockLock(rxLock);
        bool ready = rxHead != rxTail;
        if (ready) {
            rxScratch = rxRing[rxTail];
            rxTail = (rxTail + 1) % kRxActionRing;
        }
        IOLockUnlock(rxLock);
        if (!ready) break;

        uint32_t dpOff = 0, dpLen = 0, extInPlaceOff = 0, extAppendOff = 0;
        uint32_t outLen = rxScratch.len;
        bool rangingAct = ctl && ctl->rangingAllowed() && ctl->rangingSessionActive();
        bool patchRangeable = ctl && ctl->rangingAllowed();
        bool patchDiscovery = patchRangeable && rxScratch.ch == 6u && (rangingAct || pickSocialChannel() == 6u);
        if (patchRangeable && rxScratch.len >= 21u &&
            rxScratch.body[0] == 0x7f && rxScratch.body[1] == 0x00 && rxScratch.body[2] == 0x17 &&
            rxScratch.body[3] == 0xf2 && rxScratch.body[4] == 0x08) {
            uint32_t o = 16u;
            while (o + 3u <= rxScratch.len) {
                uint8_t t = rxScratch.body[o];
                uint16_t tl = load<uint16_t>(rxScratch.body, o + 1u);
                if (o + 3u + tl > rxScratch.len) break;
                if (t == 0x0cu && tl >= 2u) {
                    // TLV 0x0c = AWDL Data Path State (NOT 0x06 Service Parameters).
                    dpOff = o;
                    dpLen = tl;
                    if (patchDiscovery) {
                        uint16_t flags = load<uint16_t>(rxScratch.body, o + 3u);
                        uint32_t pos = 5u;
                        uint32_t end = 3u + (uint32_t)tl;
                        bool ok = true;
                        if (flags & 0x0100u) pos += 3u;     // country code
                        if (flags & 0x0200u) pos += 2u;     // social channel / map
                        if (flags & 0x0001u) pos += 8u;     // infra BSSID + channel
                        if (flags & 0x0002u) pos += 6u;     // infra address
                        if (flags & 0x0004u) pos += 6u;     // AWDL address
                        if (flags & 0x0010u) pos += 2u;     // UMI
                        if (flags & 0x1000u) {              // variable-length UMI/unicast options
                            if (pos + 2u <= end) {
                                uint16_t optLen = load<uint16_t>(rxScratch.body, o + pos);
                                pos += 2u + (uint32_t)optLen;
                            } else {
                                ok = false;
                            }
                        }
                        if (ok) {
                            if ((flags & 0x8000u) != 0) {
                                if (pos + 2u <= end) extInPlaceOff = o + pos;
                            } else if (pos == end && rxScratch.len + 2u <= 1500u) {
                                extAppendOff = o + pos;
                                outLen = rxScratch.len + 2u;
                            }
                        }
                    }
                    break;
                }
                o += 3u + tl;
            }
        }

        mbuf_t m = nullptr;
        unsigned int chunks = 1;
        if (mbuf_allocpacket(MBUF_DONTWAIT, outLen, &chunks, &m) != 0 || !m) {
            rxDropCount++;
            continue;
        }
        void *dst = mbuf_data(m);
        if (!dst || mbuf_maxlen(m) < outLen) {
            mbuf_freem(m);
            rxDropCount++;
            continue;
        }
        uint8_t *b = (uint8_t *)dst;
        if (extAppendOff != 0) {
            memcpy(b, rxScratch.body, extAppendOff);
            b[extAppendOff] = 0x02u;
            b[extAppendOff + 1u] = 0x00u;
            if (extAppendOff < rxScratch.len) {
                memcpy(b + extAppendOff + 2u, rxScratch.body + extAppendOff, rxScratch.len - extAppendOff);
            }
            store<uint16_t>(b, dpOff + 1u, (uint16_t)(dpLen + 2u));
            // Set bit 14 (rangeable=1) and bit 15 (hasExtFlags=1) in Data Path State TLV flags
            b[dpOff + 4u] |= 0xc0u;
        } else {
            memcpy(b, rxScratch.body, rxScratch.len);
            if (dpOff != 0) {
                // Set Data Path State TLV bit 14 (0x4000) while ranging is enabled so IO80211AWDLPeer marks rangeable=1
                b[dpOff + 4u] |= 0x40u;
            }
            if (extInPlaceOff != 0) {
                // Set Data Path ExtFlags bit 1 (0x0002) while ch6 ranging is active so IO80211AWDLPeer keeps discovery=1
                b[extInPlaceOff] |= 0x02u;
            }
        }
        mbuf_setlen(m, outLen);
        mbuf_pkthdr_setlen(m, outLen);

        uint8_t hdr[0x48];
        bzero(hdr, sizeof(hdr));
        memcpy(hdr + 0x00, rxScratch.sa, 6);
        store<uint32_t>(hdr, 0x10, (uint32_t)rxScratch.ch);
        store<int32_t>(hdr, 0x2c, (int32_t)rxScratch.rssi);
        bpfTapInput(m, 0xc, hdr, sizeof(hdr));
        mbuf_freem(m);
        rxInjectedCount++;
    }
}

uint8_t WTLWirelessAwdlIf::pickSocialChannel() const {
    uint32_t mc = masterChan & 0xffu;
    if (chanSeqValid) {
        uint8_t len = chanSeqHdr[1];        // byte +0x05 = length (0..32)
        if (len > 32) len = 32;
        uint8_t chs[32] = {}, cnts[32] = {};
        uint8_t unique = 0, nonZero = 0;
        uint8_t c6 = 0, c44 = 0, c149 = 0;
        for (uint8_t i = 0; i < len; i++) {
            uint8_t c = chanSeqEntries[i * 12];
            if (!c) continue;
            nonZero++;
            if (c == 149) c149++;
            else if (c == 44) c44++;
            else if (c == 6) c6++;
            bool found = false;
            for (uint8_t j = 0; j < unique; j++) {
                if (chs[j] == c) { cnts[j]++; found = true; break; }
            }
            if (!found && unique < 32) {
                chs[unique] = c;
                cnts[unique] = 1;
                unique++;
            }
        }
        for (uint8_t j = 0; j < unique; j++) {
            if (cnts[j] * 2u > nonZero) return chs[j];
        }
        if (mc == 44 || mc == 149) return (uint8_t)mc;
        if (c149 >= c6 && c149 >= c44 && c149 > 0) return 149;
        if (c44 >= c6 && c44 > 0) return 44;
        if (c6 > 0) return 6;
    }
    if (mc == 44 || mc == 149 || mc == 6) return (uint8_t)mc;
    if (chan == 6 || chan == 44 || chan == 149) return (uint8_t)chan;
    return 6;
}

IOReturn WTLWirelessAwdlIf::gatedSetAwdlState(OSObject *owner, void *onArg, void *chArg, void *, void *) {
    WTLWirelessAwdlIf *self = (WTLWirelessAwdlIf *)owner;
    const mtk_core_ops_v7 *ops7 = self && self->ctl ? self->ctl->coreOps7() : nullptr;
    void *core = self && self->ctl ? self->ctl->coreHandle() : nullptr;
    if (!ops7 || !core) return kIOReturnUnsupported;
    int rc = ops7->awdl_set_state(core, onArg != nullptr ? 1 : 0, self->awdlMac,
                                  (uint8_t)(uintptr_t)chArg);
    return rc == 0 ? kIOReturnSuccess : kIOReturnError;
}

IOReturn WTLWirelessAwdlIf::gatedTxAwdlAction(OSObject *owner, void *frameArg, void *lenArg, void *chArg, void *) {
    WTLWirelessAwdlIf *self = (WTLWirelessAwdlIf *)owner;
    const mtk_core_ops_v7 *ops7 = self && self->ctl ? self->ctl->coreOps7() : nullptr;
    void *core = self && self->ctl ? self->ctl->coreHandle() : nullptr;
    if (!ops7 || !core) return kIOReturnUnsupported;
    int rc = ops7->awdl_tx_action(core, (const uint8_t *)frameArg, (uint32_t)(uintptr_t)lenArg,
                                  (uint8_t)(uintptr_t)chArg);
    return rc == 0 ? kIOReturnSuccess : kIOReturnError;
}

void WTLWirelessAwdlIf::pushCoreAwdlState(bool on) {
    if (!ctl || !ctl->coreLoop() || !ctl->coreOps7()) return;
    uint8_t ch = pickSocialChannel();
    lastPushedSocialCh = on ? ch : 0;
    ctl->coreLoop()->runAction(gatedSetAwdlState, this, (void *)(uintptr_t)(on ? 1 : 0),
                               (void *)(uintptr_t)ch, nullptr, nullptr);
}

bool WTLWirelessAwdlIf::submitAwdlActionFrame(const uint8_t dst[6], const uint8_t bssid[6], uint8_t subtype,
                                              const uint8_t *payload, uint32_t payloadLen, uint8_t channel) {
    const mtk_core_ops_v7 *ops7 = ctl ? ctl->coreOps7() : nullptr;
    void *core = ctl ? ctl->coreHandle() : nullptr;
    IOWorkLoop *cl = ctl ? ctl->coreLoop() : nullptr;
    if (!ops7 || !core || !cl || 40 + payloadLen > sizeof(txFrameBuf)) return false;

    static const uint8_t kBcast[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    const bool dstZero = !dst || !(dst[0] | dst[1] | dst[2] | dst[3] | dst[4] | dst[5]);
    const bool bssZero = !bssid || !(bssid[0] | bssid[1] | bssid[2] | bssid[3] | bssid[4] | bssid[5]);

    uint8_t *f = txFrameBuf;
    bzero(f, 40);
    f[0] = 0xd0;                                // Management Action frame
    f[1] = 0x00;
    memcpy(f + 4, dstZero ? kBcast : dst, 6);
    memcpy(f + 10, awdlMac, 6);
    memcpy(f + 16, bssZero ? awdlBssid : bssid, 6);
    uint16_t seq = (uint16_t)((txSeq++ & 0x0fffu) << 4);
    store<uint16_t>(f, 22, seq);

    f[24] = 0x7f;                               // Vendor-Specific Public Action
    f[25] = 0x00;
    f[26] = 0x17;
    f[27] = 0xf2;                               // Apple OUI 00:17:f2
    f[28] = 0x08;                               // AWDL type
    f[29] = 0x10;                               // AWDL version 1.0
    f[30] = subtype;
    f[31] = 0x00;
    uint32_t nowUs = (uint32_t)ops7->awdl_time_us(core);
    store<uint32_t>(f, 32, nowUs);
    store<uint32_t>(f, 36, nowUs);
    if (payloadLen && payload) memcpy(f + 40, payload, payloadLen);

    uint32_t totalLen = 40 + payloadLen;
    if (cl->runAction(gatedTxAwdlAction, this, f, (void *)(uintptr_t)totalLen,
                      (void *)(uintptr_t)channel, nullptr) != kIOReturnSuccess)
        return false;
    awdlTxOutCount++;
    return true;
}

static void awdlChanOpClass(uint8_t ch, uint8_t out[2]) {
    if (ch == 0) { out[0] = 0; out[1] = 0; return; }
    out[0] = ch;
    out[1] = ch <= 14 ? 0x51 : 0x80;
}

static void writeAwdlChanSeq(uint8_t *dst, uint8_t fallbackCh, const uint8_t *entries, uint8_t nEntries, uint8_t stepCount) {
    dst[0] = 15;                                // count - 1 (16 entries)
    dst[1] = 3;                                 // AWDL_CHAN_ENC_OPCLASS
    dst[2] = 0;                                 // duplicate_count
    dst[3] = stepCount;                         // step_count (presence_mode - 1)
    dst[4] = 0xff; dst[5] = 0xff;               // fill_channel
    bool hasAny = false;
    if (nEntries > 0 && nEntries <= 32) {
        for (uint8_t i = 0; i < nEntries; i++)
            if (entries[i * 12] != 0) { hasAny = true; break; }
    }
    for (uint8_t i = 0; i < 16; i++) {
        uint8_t c = hasAny ? entries[(i % nEntries) * 12] : fallbackCh;
        awdlChanOpClass(c, dst + 6 + i * 2);
    }
}

void WTLWirelessAwdlIf::readSyncMaster(uint8_t masterOut[6], uint8_t *distOut,
                                         uint32_t *masterMetricOut, uint32_t *selfMetricOut) const {
    memcpy(masterOut, awdlMac, 6);
    if (distOut) *distOut = 0;
    if (masterMetricOut) *masterMetricOut = electionMetric;
    if (selfMetricOut) *selfMetricOut = electionMetric;
    for (uint32_t o = 0; o + 3 <= syncTplLen;) {
        uint8_t t = syncTplBuf[o];
        uint16_t l = load<uint16_t>(syncTplBuf, o + 1);
        if (o + 3 + l > syncTplLen) break;
        if (t == 0x18 && l >= 28) {
            const uint8_t *m = syncTplBuf + o + 3;
            if (m[0] | m[1] | m[2] | m[3] | m[4] | m[5]) {
                memcpy(masterOut, m, 6);
                if (distOut) *distOut = (uint8_t)load<uint32_t>(m, 16);
                if (masterMetricOut) *masterMetricOut = load<uint32_t>(m, 20);
                if (selfMetricOut) *selfMetricOut = load<uint32_t>(m, 24);
            }
            break;
        }
        o += 3u + l;
    }
}

uint32_t WTLWirelessAwdlIf::resolveAwChannel(uint32_t awSeq, uint32_t *flagsOut) const {
    uint32_t ch = pickSocialChannel();
    uint32_t flags = (ch <= 14) ? 0x0au : 0x410u;
    if (chanSeqValid) {
        uint8_t len = chanSeqHdr[1];
        if (len > 32) len = 32;
        if (len > 0) {
            uint32_t dup1 = (chanSeqHdr[3] < 8) ? (uint32_t)chanSeqHdr[3] + 1u : 1u;
            uint32_t slotIdx = (awSeq % ((uint32_t)len * dup1)) / dup1;
            uint32_t slotCh = load<uint32_t>(chanSeqEntries, slotIdx * 12u);
            uint32_t slotFlags = load<uint32_t>(chanSeqEntries, slotIdx * 12u + 4u);
            ch = slotCh;
            flags = slotCh ? ((slotFlags & 0x2018u) ? slotFlags : ((slotCh <= 14) ? 0x0au : 0x410u)) : 0u;
        }
    }
    if (flagsOut) *flagsOut = flags;
    return ch;
}

void WTLWirelessAwdlIf::postAwStartIfDue() {
    if (!ctl || stopping || !dpEnabled || !syncEnabled) {
        lastAwStartSeq = ~0u;
        return;
    }
    const mtk_core_ops_v7 *ops7 = ctl->coreOps7();
    void *core = ctl->coreHandle();
    uint64_t nowUs = (ops7 && core) ? ops7->awdl_time_us(core) : ((uint64_t)awdlTickCount * 5000ULL);
    uint32_t dup1 = (chanSeqValid && chanSeqHdr[3] < 8) ? (uint32_t)chanSeqHdr[3] + 1u : 1u;
    uint32_t awSeq = (uint32_t)(nowUs / (16384ULL * dup1)) * dup1;
    if (awSeq == lastAwStartSeq) return;
    lastAwStartSeq = awSeq;

    uint8_t master[6];
    readSyncMaster(master, nullptr, nullptr, nullptr);
    uint32_t flags = 0;
    uint32_t ch = resolveAwChannel(awSeq, &flags);

    uint8_t msg[0x24];
    bzero(msg, sizeof(msg));
    store<uint32_t>(msg, 0x00, awSeq);
    memcpy(msg + 0x08, master, 6);
    memcpy(msg + 0x0e, master, 6);
    store<uint32_t>(msg, 0x14, (uint32_t)nowUs);
    store<uint32_t>(msg, 0x18, 1u);
    store<uint32_t>(msg, 0x1c, ch);
    store<uint32_t>(msg, 0x20, flags);
    ctl->postMessage(this, 0x29, msg, sizeof(msg), true);
    awStartCount++;
}

void WTLWirelessAwdlIf::sendPeriodicPsf() {
    if (!syncEnabled || !syncTplLen) return;
    const mtk_core_ops_v7 *ops7 = ctl ? ctl->coreOps7() : nullptr;
    void *core = ctl ? ctl->coreHandle() : nullptr;
    uint8_t ch = pickSocialChannel();
    uint8_t mcCh = (masterChan == 6 || masterChan == 44 || masterChan == 149) ? (uint8_t)masterChan : ch;
    uint8_t pres = (presenceMode >= 1 && presenceMode <= 8) ? (uint8_t)presenceMode : 4;
    uint32_t nowTu = (ops7 && core) ? (uint32_t)(ops7->awdl_time_us(core) >> 10) : (awdlTickCount * 5u);
    uint32_t eawTu = 16u * pres;
    uint16_t txDown = (uint16_t)(eawTu - (nowTu % eawTu));
    uint16_t remAw = txDown > (eawTu - 16u) ? (uint16_t)(txDown - (eawTu - 16u)) : 0;
    uint16_t curAw = (uint16_t)(nowTu / 16u);

    uint8_t masterAddr[6];
    uint8_t distToMaster = 0;
    uint32_t masterMetric = 0, selfMetric = 0;
    readSyncMaster(masterAddr, &distToMaster, &masterMetric, &selfMetric);

    uint8_t psfBody[160 + 768];
    bzero(psfBody, 144);
    // 1. AWDL Synchronization Parameters TLV (type 0x04, len 73 = 33 fixed + 38 chanseq + 2 pad, 76 bytes total)
    psfBody[0] = 0x04;
    store<uint16_t>(psfBody, 1, 73);
    psfBody[3] = ch;                            // next AW channel
    store<uint16_t>(psfBody, 4, txDown);        // tx down counter (TU)
    psfBody[6] = mcCh;                          // master channel
    psfBody[7] = 0;                             // guard time
    store<uint16_t>(psfBody, 8, 16);            // AW period (TU)
    store<uint16_t>(psfBody, 10, 110);          // AF period (TU)
    store<uint16_t>(psfBody, 12, 0x1800);       // AWDL flags
    store<uint16_t>(psfBody, 14, 16);           // AW ext len
    store<uint16_t>(psfBody, 16, 16);           // AW cmn len
    store<uint16_t>(psfBody, 18, remAw);        // remaining AW len
    psfBody[20] = (uint8_t)(pres - 1);          // min ext
    psfBody[21] = (uint8_t)(pres - 1);          // max ext mcast
    psfBody[22] = (uint8_t)(pres - 1);          // max ext ucast
    psfBody[23] = (uint8_t)(pres - 1);          // max ext af
    memcpy(psfBody + 24, masterAddr, 6);        // master address
    psfBody[30] = pres;                         // presence mode
    psfBody[31] = 0;
    store<uint16_t>(psfBody, 32, curAw);        // AW sequence
    store<uint16_t>(psfBody, 34, curAw);        // AP beacon alignment
    uint8_t nSeq = chanSeqValid ? chanSeqHdr[1] : 0;
    writeAwdlChanSeq(psfBody + 36, ch, chanSeqEntries, nSeq, (uint8_t)(pres - 1));
    uint32_t off = 76;

    // 2. AWDL Election Parameters v1 TLV (type 0x05, len 21, 24 bytes total)
    psfBody[off] = 0x05;
    store<uint16_t>(psfBody, off + 1, 21);
    psfBody[off + 6] = distToMaster;
    memcpy(psfBody + off + 8, masterAddr, 6);
    store<uint32_t>(psfBody, off + 14, masterMetric);
    store<uint32_t>(psfBody, off + 18, selfMetric);
    off += 24;

    // 3. AWDL Channel Sequence TLV (type 0x12, len 41 = 38 chanseq + 3 pad, 44 bytes total)
    psfBody[off] = 0x12;
    store<uint16_t>(psfBody, off + 1, 41);
    writeAwdlChanSeq(psfBody + off + 3, ch, chanSeqEntries, nSeq, (uint8_t)(pres - 1));
    off += 44;

    uint32_t tplLen = syncTplLen;
    if (off + tplLen + 40 > sizeof(txFrameBuf)) tplLen = (uint32_t)sizeof(txFrameBuf) - 40 - off;
    memcpy(psfBody + off, syncTplBuf, tplLen);
    submitAwdlActionFrame(nullptr, awdlBssid, 0x00 /* PSF */, psfBody, off + tplLen, 0);
}

void WTLWirelessAwdlIf::queueAfStatus(const uint8_t peer[6], uint8_t status) {
    if (!rxLock || !peer) return;
    IOLockLock(rxLock);
    uint32_t next = (pendingAfHead + 1) % kPendingAfMax;
    if (next != pendingAfTail) {
        PendingAfStatus &e = pendingAf[pendingAfHead];
        memcpy(e.peer, peer, 6);
        e.status = status;
        e.delayTicks = 0;
        pendingAfHead = next;
    }
    IOLockUnlock(rxLock);
}

void WTLWirelessAwdlIf::enqueueAfStatus(const uint8_t peer[6], uint8_t status) {
    if (!rxLock || !peer) return;
    IOLockLock(rxLock);
    bool matched = false;
    for (uint32_t k = 0; k < kAwaitAfMax; k++) {
        if (awaitAf[k].valid && memcmp(awaitAf[k].peer, peer, 6) == 0) {
            awaitAf[k].valid = false;
            matched = true;
            break;
        }
    }
    if (matched) {
        uint32_t next = (pendingAfHead + 1) % kPendingAfMax;
        if (next != pendingAfTail) {
            PendingAfStatus &e = pendingAf[pendingAfHead];
            memcpy(e.peer, peer, 6);
            e.status = status;
            e.delayTicks = 0;
            pendingAfHead = next;
        }
    }
    IOLockUnlock(rxLock);
}

void WTLWirelessAwdlIf::drainAfStatus() {
    if (stopping || !dpEnabled || !rxLock) return;
    IOLockLock(rxLock);
    for (uint32_t k = 0; k < kAwaitAfMax; k++) {
        if (!awaitAf[k].valid) continue;
        if ((uint32_t)awaitAf[k].ageMs + kPollMs >= 1500u) {
            awaitAf[k].valid = false;
            uint32_t next = (pendingAfHead + 1) % kPendingAfMax;
            if (next != pendingAfTail) {
                PendingAfStatus &e = pendingAf[pendingAfHead];
                memcpy(e.peer, awaitAf[k].peer, 6);
                e.status = 0xdau;
                e.delayTicks = 0;
                pendingAfHead = next;
            }
        } else {
            awaitAf[k].ageMs = (uint16_t)(awaitAf[k].ageMs + kPollMs);
        }
    }
    IOLockUnlock(rxLock);
    for (uint32_t n = 0; n < kPendingAfMax; n++) {
        if (stopping || !dpEnabled) break;
        PendingAfStatus item = {};
        bool send = false;
        IOLockLock(rxLock);
        if (pendingAfHead != pendingAfTail) {
            PendingAfStatus &head = pendingAf[pendingAfTail];
            if (head.delayTicks > 0) {
                head.delayTicks--;
            } else {
                item = head;
                pendingAfTail = (pendingAfTail + 1) % kPendingAfMax;
                send = true;
            }
        }
        IOLockUnlock(rxLock);
        if (!send) break;
        if (ctl && !stopping) {
            uint8_t msg[7];
            memcpy(msg, item.peer, 6);
            msg[6] = item.status;
            ctl->postMessage(this, 0x45, msg, sizeof(msg), true);
            afStatusSentCount++;
        }
    }
}

void WTLWirelessAwdlIf::syncDataStats() {
    if (stopping || !dpEnabled) return;
    if (dataTxUcastCount == lastStatTxUcast && dataTxMcastCount == lastStatTxMcast &&
        dataRxUcastCount == lastStatRxUcast && dataRxMcastCount == lastStatRxMcast)
        return;
    bzero(dataStatsBuf, sizeof(dataStatsBuf));
    store<uint64_t>(dataStatsBuf, 0x08, dataTxUcastCount + dataTxMcastCount);
    store<uint64_t>(dataStatsBuf, 0x10, dataTxBytes);
    store<uint64_t>(dataStatsBuf, 0x18, dataRxUcastCount + dataRxMcastCount);
    store<uint64_t>(dataStatsBuf, 0x20, dataRxBytes);
    updateInterfaceDataStats((apple80211_data_path_interface_stats *)dataStatsBuf);
    lastStatTxUcast = dataTxUcastCount;
    lastStatTxMcast = dataTxMcastCount;
    lastStatRxUcast = dataRxUcastCount;
    lastStatRxMcast = dataRxMcastCount;
    dataStatsPushCount++;
}

IOReturn WTLWirelessAwdlIf::handleOobRequest(apple80211_awdl_oob_request *d, bool isAuto) {
    if (!d) return kIOReturnBadArgument;
    const uint8_t *dst = (const uint8_t *)d + 0x04;
    const uint8_t *bssid = (const uint8_t *)d + 0x16;
    uint16_t len = load<uint16_t>(d, 0x28);
    const uint8_t *payload = load<const uint8_t *>(d, 0x30);
    bool ok = false;
    if (len && payload && 40u + len <= sizeof(txFrameBuf))
        ok = submitAwdlActionFrame(dst, bssid, 0x03 /* MIF */, payload, len, 0);
    bool dstZero = !(dst[0] | dst[1] | dst[2] | dst[3] | dst[4] | dst[5]);
    if (!isAuto && !dstZero && !(dst[0] & 1)) {
        if (!ok) {
            queueAfStatus(dst, 0xdau);
        } else if (rxLock) {
            IOLockLock(rxLock);
            int slot = -1, oldest = 0;
            for (uint32_t k = 0; k < kAwaitAfMax; k++) {
                if (!awaitAf[k].valid) { slot = (int)k; break; }
                if (awaitAf[k].ageMs >= awaitAf[oldest].ageMs) oldest = (int)k;
            }
            if (slot < 0) slot = oldest;
            memcpy(awaitAf[slot].peer, dst, 6);
            awaitAf[slot].ageMs = 0;
            awaitAf[slot].valid = true;
            IOLockUnlock(rxLock);
        } else {
            queueAfStatus(dst, 0x00u);
        }
    }
    return kIOReturnSuccess;
}

void WTLWirelessAwdlIf::awdlTick(OSObject *owner, IOTimerEventSource *) {
    WTLWirelessAwdlIf *self = (WTLWirelessAwdlIf *)owner;
    if (!self || self->stopping || !self->awdlTimer) return;
    if (self->dpEnabled) {
        self->drainRxActions();
        self->drainRxData();
        self->drainAfStatus();
        self->restartTx();
        self->awdlTickCount++;
        if ((self->awdlTickCount % 15) == 0)
            self->syncDataStats();
        self->postAwStartIfDue();
        if (self->syncEnabled && (self->awdlTickCount % 120) == 0)  // ~120 ms at 1 ms tick
            self->sendPeriodicPsf();
    } else {
        self->lastAwStartSeq = ~0u;
        self->awdlTickCount++;
    }
    if ((self->awdlTickCount % 1000) == 0) {                   // ~1 s stats publish
        char s[256];
        snprintf(s, sizeof(s), "rxq %u rxinj %u rxdrop %u drxq %u drxinj %u drxdrop %u dtx %u dtdrop %u txout %u tpl %u sync %u ch %u aw %u afs %u dst %u",
                 self->rxQueuedCount, self->rxInjectedCount, self->rxDropCount,
                 self->dataRxQueuedCount, self->dataRxInjectedCount, self->dataRxDropCount,
                 self->dataTxOkCount, self->dataTxDropCount,
                 self->awdlTxOutCount, self->syncTplLen, self->syncEnabled, self->pickSocialChannel(), self->awStartCount,
                 self->afStatusSentCount, self->dataStatsPushCount);
        self->setProperty("MtkAwdlStats", s);
        self->statsPubCount++;
    }
    if (!self->stopping && self->dpEnabled && self->awdlTimer)
        self->awdlTimer->setTimeoutMS(kPollMs);
}

// ---- Stage 1 AWDL protocol handlers --------------------------------------------------------------------------------------

IOReturn WTLWirelessAwdlIf::setMacAddress(ether_addr &addr) {
    nativeCall(ctl, 'A', 490);
    memcpy(awdlMac, &addr, 6);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::getCHANNEL(apple80211_channel_data *d) {
    nativeCall(ctl, 'A', 508);
    if (!d) return kIOReturnBadArgument;
    store<uint32_t>(d, 0, 1);
    store<uint32_t>(d, 4, 1);
    store<uint32_t>(d, 8, chan);
    store<uint32_t>(d, 12, chanFlags);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::setCHANNEL(apple80211_channel_data *d) {
    nativeCall(ctl, 'A', 535);
    if (!d) return kIOReturnBadArgument;
    chan = load<uint32_t>(d, 8);
    chanFlags = load<uint32_t>(d, 12);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::getSTATE(apple80211_state_data *d) {
    nativeCall(ctl, 'A', 510);
    if (!d) return kIOReturnBadArgument;
    store<uint32_t>(d, 0, 1);
    store<uint32_t>(d, 4, syncEnabled ? 1u : 0u);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::getAWDL_SYNC_PARAMS(apple80211_awdl_sync_params *d) {
    nativeCall(ctl, 'A', 511);
    if (!d) return kIOReturnBadArgument;
    store<uint32_t>(d, 0, 1);
    store<uint32_t>(d, 4, syncParamsWindow);
    store<uint32_t>(d, 8, syncParamsPeriod);
    store<uint32_t>(d, 12, syncParamsCount);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::setAWDL_SYNC_PARAMS(apple80211_awdl_sync_params *d) {
    nativeCall(ctl, 'A', 536);
    if (!d) return kIOReturnBadArgument;
    syncParamsWindow = load<uint32_t>(d, 4);
    syncParamsPeriod = load<uint32_t>(d, 8);
    syncParamsCount = load<uint32_t>(d, 12);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::getAWDL_SYNC_ENABLED(apple80211_awdl_sync_enabled *d) {
    nativeCall(ctl, 'A', 512);
    if (!d) return kIOReturnBadArgument;
    store<uint32_t>(d, 0, 1);
    store<uint32_t>(d, 4, 0u);
    store<uint32_t>(d, 8, syncEnabled);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::setAWDL_SYNC_ENABLED(apple80211_awdl_sync_enabled *d) {
    nativeCall(ctl, 'A', 537);
    if (!d) return kIOReturnBadArgument;
    syncEnabled = load<uint32_t>(d, 8);
    pushCoreAwdlState(syncEnabled != 0);
    if (!syncTraceDone || syncEnabled) {
        syncTraceDone = true;
        nativeTrace(ctl, "awdl:syncEnabled=%u ch=%u", syncEnabled, pickSocialChannel());
    }
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::getAWDL_EXTENSION_STATE_MACHINE_PARAMETERS(apple80211_awdl_extension_state_machine_parameter *d) {
    nativeCall(ctl, 'A', 513);
    if (!d) return kIOReturnBadArgument;
    store<uint32_t>(d, 0, 1);
    store<uint32_t>(d, 4, extSmParams[0]);
    store<uint32_t>(d, 8, extSmParams[1]);
    store<uint32_t>(d, 12, extSmParams[2]);
    store<uint32_t>(d, 16, extSmParams[3]);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::setAWDL_EXTENSION_STATE_MACHINE_PARAMETERS(apple80211_awdl_extension_state_machine_parameter *d) {
    nativeCall(ctl, 'A', 538);
    if (!d) return kIOReturnBadArgument;
    extSmParams[0] = load<uint32_t>(d, 4);
    extSmParams[1] = load<uint32_t>(d, 8);
    extSmParams[2] = load<uint32_t>(d, 12);
    extSmParams[3] = load<uint32_t>(d, 16);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::getAWDL_ELECTION_ID(apple80211_awdl_election_id *d) {
    nativeCall(ctl, 'A', 514);
    if (!d) return kIOReturnBadArgument;
    store<uint32_t>(d, 0, 1);
    store<uint32_t>(d, 4, electionId);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::setAWDL_ELECTION_ID(apple80211_awdl_election_id *d) {
    nativeCall(ctl, 'A', 539);
    if (!d) return kIOReturnBadArgument;
    electionId = load<uint32_t>(d, 4);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::getAWDL_ELECTION_METRIC(apple80211_awdl_election_metric *d) {
    nativeCall(ctl, 'A', 515);
    if (!d) return kIOReturnBadArgument;
    store<uint32_t>(d, 0, 1);
    store<uint32_t>(d, 4, electionMetric);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::setAWDL_ELECTION_METRIC(apple80211_awdl_election_metric *d) {
    nativeCall(ctl, 'A', 541);
    if (!d) return kIOReturnBadArgument;
    electionMetric = load<uint32_t>(d, 4);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::getAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE(apple80211_awdl_sync_channel_sequence *d) {
    nativeCall(ctl, 'A', 516);
    if (!d) return kIOReturnBadArgument;
    store<uint32_t>(d, 0, 1);
    if (!chanSeqValid) {
        bzero((uint8_t *)d + 4, 12);
        return kIOReturnSuccess;
    }
    memcpy((uint8_t *)d + 4, chanSeqHdr, sizeof(chanSeqHdr));
    uint8_t len = chanSeqHdr[1];
    if (len > 32) len = 32;
    if (len) memcpy((uint8_t *)d + 16, chanSeqEntries, len * 12u);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::setAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE(apple80211_awdl_sync_channel_sequence *d) {
    nativeCall(ctl, 'A', 542);
    if (!d) return kIOReturnBadArgument;
    memcpy(chanSeqHdr, (const uint8_t *)d + 4, sizeof(chanSeqHdr));
    uint8_t len = chanSeqHdr[1];            // +0x05 length
    if (len > 32) len = 32;
    chanSeqHdr[1] = len;
    if (len) memcpy(chanSeqEntries, (const uint8_t *)d + 16, len * 12u);
    chanSeqValid = true;
    if (syncEnabled) {
        uint8_t dom = pickSocialChannel();
        if (dom != lastPushedSocialCh) pushCoreAwdlState(true);
    }
    {
        char s[128];
        int k = snprintf(s, sizeof(s), "enc %u len %u s2 %u s3 %u:", chanSeqHdr[0], len, chanSeqHdr[2], chanSeqHdr[3]);
        for (uint8_t i = 0; i < len && i < 16 && k > 0 && (size_t)k + 5 < sizeof(s); i++)
            k += snprintf(s + k, sizeof(s) - (size_t)k, " %u", chanSeqEntries[i * 12]);
        setProperty("MtkAwdlChanSeq", s);
    }
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::getPEER_CACHE_MAXIMUM_SIZE(apple80211_peer_cache_maximum_size *d) {
    nativeCall(ctl, 'A', 517);
    if (!d) return kIOReturnBadArgument;
    store<uint32_t>(d, 0, 1);
    store<uint32_t>(d, 4, 32u);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::getAWDL_MASTER_CHANNEL(apple80211_awdl_master_channel *d) {
    nativeCall(ctl, 'A', 518);
    if (!d) return kIOReturnBadArgument;
    store<uint32_t>(d, 0, 1);
    store<uint32_t>(d, 4, masterChan);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::setAWDL_MASTER_CHANNEL(apple80211_awdl_master_channel *d) {
    nativeCall(ctl, 'A', 543);
    if (!d) return kIOReturnBadArgument;
    masterChan = load<uint32_t>(d, 4);
    if (syncEnabled) pushCoreAwdlState(true);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::getAWDL_SYNC_STATE(apple80211_awdl_sync_state *d) {
    nativeCall(ctl, 'A', 519);
    if (!d) return kIOReturnBadArgument;
    store<uint32_t>(d, 0, 1);
    store<uint32_t>(d, 4, syncState);
    store<uint32_t>(d, 8, syncStateExtra);
    store<uint16_t>(d, 12, syncStateFlags);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::setAWDL_SYNC_STATE(apple80211_awdl_sync_state *d) {
    nativeCall(ctl, 'A', 544);
    if (!d) return kIOReturnBadArgument;
    syncState = load<uint32_t>(d, 4);
    syncStateExtra = load<uint32_t>(d, 8);
    syncStateFlags = load<uint16_t>(d, 12);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::getAWDL_ELECTION_RSSI_THRESHOLDS(apple80211_awdl_election_rssi_thresholds *d) {
    nativeCall(ctl, 'A', 520);
    if (!d) return kIOReturnBadArgument;
    store<uint32_t>(d, 0, 1);
    for (uint32_t k = 0; k < 4; k++) store<int32_t>(d, 4 + k * 4, rssiThresh[k]);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::setAWDL_ELECTION_RSSI_THRESHOLDS(apple80211_awdl_election_rssi_thresholds *d) {
    nativeCall(ctl, 'A', 545);
    if (!d) return kIOReturnBadArgument;
    for (uint32_t k = 0; k < 4; k++) rssiThresh[k] = load<int32_t>(d, 4 + k * 4);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::getAWDL_PRESENCE_MODE(apple80211_awdl_presence_mode *d) {
    nativeCall(ctl, 'A', 521);
    if (!d) return kIOReturnBadArgument;
    store<uint32_t>(d, 0, 1);
    store<uint32_t>(d, 4, presenceMode);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::setAWDL_PRESENCE_MODE(apple80211_awdl_presence_mode *d) {
    nativeCall(ctl, 'A', 546);
    if (!d) return kIOReturnBadArgument;
    presenceMode = load<uint32_t>(d, 4);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::getAWDL_ELECTION_PARAMS(apple80211_awdl_election_params *d) {
    nativeCall(ctl, 'A', 522);
    if (!d) return kIOReturnBadArgument;
    store<uint32_t>(d, 0, 1);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::setAWDL_ELECTION_PARAMS(apple80211_awdl_election_params *d) {
    nativeCall(ctl, 'A', 550);
    return d ? kIOReturnSuccess : kIOReturnBadArgument;
}

IOReturn WTLWirelessAwdlIf::getAWDL_DEVICE_CAPABILITIES(apple80211_awdl_device_capabilities *d) {
    nativeCall(ctl, 'A', 523);
    if (!d) return kIOReturnBadArgument;
    store<uint32_t>(d, 0, 1);
    store<uint32_t>(d, 4, 0u);
    store<uint32_t>(d, 8, 0xau);
    store<uint32_t>(d, 12, 0u);
    store<uint32_t>(d, 16, 0u);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::getAWDL_SECONDARY_MASTER_CHANNEL(apple80211_awdl_secondary_master_channel *d) {
    nativeCall(ctl, 'A', 524);
    if (!d) return kIOReturnBadArgument;
    store<uint32_t>(d, 0, 1);
    store<uint32_t>(d, 4, secMasterChan);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::setAWDL_SECONDARY_MASTER_CHANNEL(apple80211_awdl_secondary_master_channel *d) {
    nativeCall(ctl, 'A', 552);
    if (!d) return kIOReturnBadArgument;
    secMasterChan = load<uint32_t>(d, 4);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::getAWDL_AF_TX_MODE(apple80211_awdl_af_tx_mode *d) {
    nativeCall(ctl, 'A', 525);
    if (!d) return kIOReturnBadArgument;
    store<uint32_t>(d, 0, 1);
    store<uint32_t>(d, 4, afTxMode);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::setAWDL_AF_TX_MODE(apple80211_awdl_af_tx_mode *d) {
    nativeCall(ctl, 'A', 553);
    if (!d) return kIOReturnBadArgument;
    afTxMode = load<uint32_t>(d, 4);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::getAWDL_MIN_RATE(apple80211_awdl_min_rate *d) {
    nativeCall(ctl, 'A', 526);
    if (!d) return kIOReturnBadArgument;
    store<uint32_t>(d, 0, 1);
    store<uint32_t>(d, 4, minRate);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::setAWDL_MIN_RATE(apple80211_awdl_min_rate *d) {
    nativeCall(ctl, 'A', 554);
    if (!d) return kIOReturnBadArgument;
    minRate = load<uint32_t>(d, 4);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::getAWDL_ENCRYPTION_TYPE(apple80211_encrypt *d) {
    nativeCall(ctl, 'A', 527);
    if (!d) return kIOReturnBadArgument;
    store<uint32_t>(d, 0, 1);
    store<uint32_t>(d, 4, encType);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::setAWDL_ENCRYPTION_TYPE(apple80211_encrypt *d) {
    nativeCall(ctl, 'A', 556);
    if (!d) return kIOReturnBadArgument;
    encType = load<uint32_t>(d, 4);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::getAWDL_AF_SECONDARY_PAYLOAD_CAPABILITIES(apple80211_awdl_cap *d) {
    nativeCall(ctl, 'A', 532);
    if (!d) return kIOReturnBadArgument;
    store<uint16_t>(d, 0, 1);
    store<uint16_t>(d, 2, 8);
    store<uint32_t>(d, 4, 0u);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::setAWDL_BSSID(apple80211_awdl_bssid *d) {
    nativeCall(ctl, 'A', 540);
    if (!d) return kIOReturnBadArgument;
    const uint8_t *b = (const uint8_t *)d + 4;
    if (b[0] | b[1] | b[2] | b[3] | b[4] | b[5]) memcpy(awdlBssid, b, 6);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::setPEER_CACHE_CONTROL(apple80211_peer_cache_control *d) {
    nativeCall(ctl, 'A', 547);
    if (!d) return kIOReturnBadArgument;
    uint32_t op = load<uint32_t>(d, 4);
    // Acknowledge add (0/6 -> 1) and delete (2 -> 3) via event 0x33 so IO80211P2PDataPathManager
    // marks the peer cached (+0x258) and unblocks unicast flow queues on awdl0.
    if (ctl && (op == 0 || op == 6 || op == 2)) {
        if (op == 0 || op == 6) {
            const uint8_t *peerMac = (const uint8_t *)d + 8;
            IOService *prov = ctl->getProvider();
            IOWorkLoop *cl = ctl->coreLoop();
            if (prov && cl && !(peerMac[0] & 1) && (peerMac[0] | peerMac[1] | peerMac[2] | peerMac[3] | peerMac[4] | peerMac[5])) {
                uint8_t macCopy[6];
                memcpy(macCopy, peerMac, 6);
                cl->runAction([](OSObject *, void *pArg, void *mArg, void *, void *) -> IOReturn {
                    ((IOService *)pArg)->callPlatformFunction(MTK_CORE_AWDL_PEER, false, mArg, (void *)1u, nullptr, nullptr);
                    return kIOReturnSuccess;
                }, this, prov, macCopy, nullptr, nullptr);
            }
        }
        uint8_t msg[0x1d0];
        bzero(msg, sizeof(msg));
        store<uint32_t>(msg, 4, (op == 2) ? 3u : 1u);
        memcpy(msg + 8, (const uint8_t *)d + 8, 8);
        ctl->postMessage(this, 0x33, msg, sizeof(msg), true);
    }
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::setAWDL_OOB_REQUEST(apple80211_awdl_oob_request *d) {
    nativeCall(ctl, 'A', 548);
    return handleOobRequest(d, false);
}

IOReturn WTLWirelessAwdlIf::setAWDL_SYNC_FRAME_TEMPLATE(apple80211_awdl_sync_frame_template *d) {
    nativeCall(ctl, 'A', 549);
    if (!d) return kIOReturnBadArgument;
    uint32_t len = load<uint32_t>(d, 4);
    const uint8_t *payload = load<const uint8_t *>(d, 8);
    if (!payload || !len) {
        syncTplLen = 0;
        return kIOReturnSuccess;
    }
    if (len > sizeof(syncTplBuf)) len = sizeof(syncTplBuf);
    memcpy(syncTplBuf, payload, len);
    syncTplLen = len;
    {
        char hex[160];
        int k = snprintf(hex, sizeof(hex), "l%u:", len);
        for (uint32_t o = 0; o + 3 <= len && k > 0 && (size_t)k + 8 < sizeof(hex);) {
            uint16_t tl = load<uint16_t>(syncTplBuf, o + 1);
            k += snprintf(hex + k, sizeof(hex) - (size_t)k, " %02x:%u", syncTplBuf[o], tl);
            if (o + 3u + tl > len) break;
            o += 3u + tl;
        }
        setProperty("MtkAwdlTpl", hex);
    }
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::setAWDL_OOB_AUTO_REQUEST(apple80211_awdl_oob_request *d) {
    nativeCall(ctl, 'A', 557);
    return handleOobRequest(d, true);
}

IOReturn WTLWirelessAwdlIf::setAWDL_PEER_TRAFFIC_REGISTRATION(apple80211_awdl_peer_traffic_registration *d) {
    nativeCall(ctl, 'A', 551);
    return d ? kIOReturnSuccess : kIOReturnBadArgument;
}

IOReturn WTLWirelessAwdlIf::setAWDL_ENCRYPTION_KEYS(apple80211_key *d) {
    nativeCall(ctl, 'A', 555);
    return d ? kIOReturnSuccess : kIOReturnBadArgument;
}

IOReturn WTLWirelessAwdlIf::setAWDL_AWDL_ADVERTISERS(awdl_peer_advert_add *d) {
    nativeCall(ctl, 'A', 559);
    return d ? kIOReturnSuccess : kIOReturnBadArgument;
}

IOReturn WTLWirelessAwdlIf::setAWDL_CONFIG(apple80211_awdl_config_request *d) {
    nativeCall(ctl, 'A', 568);
    return d ? kIOReturnSuccess : kIOReturnBadArgument;
}

IOReturn WTLWirelessAwdlIf::getLLW_PARAMS(apple80211_llw_params *d) {
    nativeCall(ctl, 'A', 533);
    if (!d) return kIOReturnBadArgument;
    bzero(d, 0x2c);
    store<uint32_t>(d, 0, 1);
    return kIOReturnSuccess;
}

IOReturn WTLWirelessAwdlIf::setLLW_PARAMS(apple80211_llw_params *d) {
    nativeCall(ctl, 'A', 564);
    return d ? kIOReturnSuccess : kIOReturnBadArgument;
}

IOReturn WTLWirelessAwdlIf::setCOMPANION_SKYWALK_IF_CREATE(apple80211_companion_skywalk_if_create *d) {
    nativeCall(ctl, 'A', 562);
    if (!d || !ctl) return kIOReturnBadArgument;
    uint32_t action = load<uint32_t>(d, 0x04);
    if (action == 1) {
        char bsd[16] = {};
        IOReturn rc = ctl->createLlwInterface(this, awdlMac, bsd);
        if (rc == kIOReturnSuccess) memcpy((uint8_t *)d + 0x08, bsd, 16);
        return rc;
    }
    if (action == 0) {
        ctl->dropLlwInterface();
        return kIOReturnSuccess;
    }
    return kIOReturnBadArgument;
}

#define MTK_AWDL_DEFS
#include "awdl_stubs.inc"
#undef MTK_AWDL_DEFS

#if MTK_HAS_AWDL
#include "WTLWirelessLlwIf.ipp"
#endif
