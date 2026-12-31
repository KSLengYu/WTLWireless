// <wtl> project: wtlwireless | file: src/native/WTLWirelessLlwIf.hpp | author: KSLengYu </wtl>
// SPDX-License-Identifier: ISC
#pragma once
#if MTK_HAS_AWDL
#include "IO80211InfraInterface.h"
#include "MtkCoreApi.h"
#include "MtkAbiCompat.h"
#include "skywalk_min.h"
#include <IOKit/IOLocks.h>
#include <IOKit/IOTimerEventSource.h>

class WTLWirelessNative;
class WTLWirelessAwdlIf;

class WTLWirelessLlwIf : public IO80211InfraInterface {
    OSDeclareDefaultStructors(WTLWirelessLlwIf)

public:
    static const uint32_t kNumTx = 4;

    static WTLWirelessLlwIf *withController(WTLWirelessNative *controller, uint32_t ifId, uint32_t role, const uint8_t mac[6]);
    bool startWithInfo(WTLWirelessNative *controller, WTLWirelessAwdlIf *parent, IOSkywalkEthernetInterface::RegistrationInfo *info);

    bool init() override;
    void free() override;
    void stop(IOService *provider) override;
    void stopTimersSafely();
    void prepareForShutdown();

    IOReturn enable(uint32_t options) override;
    IOReturn disable(uint32_t options) override;
    void setInterfaceEnable(bool enabled) override;
    uint32_t getHardwareAssists() override;
    const char *getBSDNamePrefix() override;
    IOReturn configureMulticastFilter(uint32_t mode, ether_addr const *addrs, uint32_t count) override;
    IOReturn processBSDCommand(__ifnet *netif, uint32_t command, void *data) override;
    IOReturn initBSDInterfaceParameters(ifnet_init_eparams *eparams, sockaddr_dl **lladdr) override;

    CCLogStream *getLogger() const override;
    IO80211Controller *getController() override;
    uint32_t getTxQueueDepth() override;
    uint32_t getRxQueueCapacity() override;
    IOSkywalkPacketQueue *getMultiCastQueue() override;
    uint16_t getTxHeadroom() override;
    IOSkywalkRxCompletionQueue *getRxCompQueue() override;
    IOSkywalkTxCompletionQueue *getTxCompQueue() override;
    IOSkywalkTxSubmissionQueue *getTxSubQueue(apple80211_wme_ac ac) override;
    IOSkywalkPacketBufferPool *getTxPacketPool() override;
    IOSkywalkPacketBufferPool *getRxPacketPool() override;
    IOReturn enableDatapath() override;
    IOReturn disableDatapath() override;
    uint8_t getNumTxQueues() override;

#if defined(MTK_ABI_SEQUOIA)
    IOReturn setMacAddress(ether_addr &a1) override;
#else
    IOReturn setMacAddress(mloAddrArray &a1) override;
#endif

    uint32_t submitPackets(IOSkywalkPacket *const *packets, uint32_t count);
    bool wantsRxFrame(const uint8_t *ethFrame, uint32_t len) const;
    void enqueueRx(const uint8_t *ethFrame, uint32_t len);
    void noteTxSpace();
    static void llwTick(OSObject *owner, IOTimerEventSource *);

private:
    bool createPoolAndQueues();
    void destroyPoolAndQueues();
    void drainRx();
    void completeTx();
    void restartTx();
    void recordUdpPort(uint16_t port);
    bool ownsUdpPortLocked(uint16_t port) const;
    static IOReturn gatedTx(OSObject *owner, void *arg, void *, void *, void *);

    struct RxFrame { uint32_t length; uint8_t bytes[1600]; };
    struct TxItem { const uint8_t *bytes; uint32_t length; int result; };
    static const uint32_t kPoolPackets = 0x800, kPoolBufferSize = 0x800;
    static const uint32_t kTxCapacity = 0x200, kRxCapacity = 0x100;
    static const uint32_t kRxRing = 256, kRxBatch = 64, kTxBatch = 64, kTxPending = 512, kTickMs = 1;
    static const uint32_t kTrackedPorts = 16;

    WTLWirelessNative *ctl = nullptr;
    WTLWirelessAwdlIf *parentIf = nullptr;
    const mtk_core_ops_v8 *ops8 = nullptr;
    void *core = nullptr;
    IOWorkLoop *coreLoop = nullptr;
    IO80211WorkQueue *queued = nullptr;
    IOTimerEventSource *llwTimer = nullptr;
    IOLock *rxLock = nullptr;

    IOSkywalkPacketBufferPool *pool = nullptr;
    IOSkywalkRxSubmissionQueue *rxSub = nullptr;
    IOSkywalkTxSubmissionQueue *txSub[kNumTx] = {};
    IOSkywalkTxCompletionQueue *txComp = nullptr;
    IOSkywalkRxCompletionQueue *rxComp = nullptr;

    RxFrame *rxRing = nullptr;
    uint32_t rxHead = 0, rxTail = 0;
    TxItem *txBatch = nullptr;
    IOSkywalkPacket *pendingTx[kTxPending] = {};
    uint32_t pendingCount = 0;
    uint16_t trackedPorts[kTrackedPorts] = {};
    uint32_t trackedHead = 0;

    bool dpEnabled = false;
    bool stopping = false;
    bool txSpace = false;
    bool txPendingFull = false;
    uint32_t tickCount = 0;
    uint32_t rxQueued = 0, rxInjected = 0, rxDropped = 0;
    uint32_t txSent = 0, txDropped = 0, txStalled = 0, txCompleted = 0;
    mutable uint32_t diagCbCalls = 0, diagNotDp = 0, diagNotUc = 0, diagNotV6 = 0, diagNotFd = 0, diagFdMatch = 0;
    uint32_t diagTxCalls = 0;
    uint8_t llwMac[6] = {};
    uint64_t uniqueId = 0;
};
#endif
