// <wtl> project: wtlwireless | file: src/native/WTLWirelessAwdlIf.hpp | author: KSLengYu </wtl>
// SPDX-License-Identifier: ISC
// WTLWirelessAwdlIf: the AWDL virtual interface (role 6, awdl0) exposed to macOS and wifip2pd,
// subclassing IO80211AWDLProtocol (IO80211VirtualInterface + the 63 AWDL request slots).
#pragma once
#include "IO80211AWDLProtocol.h"
#include "skywalk_min.h"
#include <IOKit/IOLocks.h>
#include <IOKit/IOTimerEventSource.h>

class WTLWirelessNative;

class WTLWirelessAwdlIf : public IO80211AWDLProtocol {
    OSDeclareDefaultStructors(WTLWirelessAwdlIf)

public:
    static const uint32_t kNumTx = 4;

    static WTLWirelessAwdlIf *withOptions(WTLWirelessNative *controller, const ether_addr *mac, const char *name);
    bool startWithInfo(WTLWirelessNative *controller, IOSkywalkEthernetInterface::RegistrationInfo *info);

    const uint8_t *macAddress() const { return awdlMac; }

    bool init() override;
    void free() override;
    void stop(IOService *provider) override;
    void stopTimersSafely();
    void prepareForShutdown();
    void systemWillShutdown(IOOptionBits specifier) override;
    IOReturn enable(uint32_t options) override;
    IOReturn disable(uint32_t options) override;
    void setInterfaceEnable(bool enabled) override;
    const char *getBSDNamePrefix() override;

    // accessors (IO80211SkywalkInterface)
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

    // Stage 3 TX/RX data path + Action RX/TX
    uint32_t submitPackets(IOSkywalkPacket *const *packets, uint32_t count);
    static void txTick(OSObject *owner, IOTimerEventSource *);
    void enqueueRxAction(const uint8_t sa[6], const uint8_t *body, uint32_t bodyLen, uint8_t channel, int8_t rssi);
    bool lookupPeerRssi(const uint8_t mac[6], int8_t *rssiOut, uint8_t *chOut, uint32_t *ageMsOut, uint32_t maxAgeMs);
    void enqueueRxData(const uint8_t *ethFrame, uint32_t len);
    void enqueueAfStatus(const uint8_t peer[6], uint8_t status);
    void noteTxSpace();
    static void awdlTick(OSObject *owner, IOTimerEventSource *);

#define MTK_AWDL_DECLS
#include "awdl_stubs.inc"
#undef MTK_AWDL_DECLS

private:
    bool createPoolAndQueues();
    void destroyPoolAndQueues();
    void completeTx();
    void restartTx();
    void drainRxActions();
    void drainRxData();
    void queueAfStatus(const uint8_t peer[6], uint8_t status);
    void drainAfStatus();
    void syncDataStats();
    void readSyncMaster(uint8_t masterOut[6], uint8_t *distOut, uint32_t *masterMetricOut, uint32_t *selfMetricOut) const;
    uint32_t resolveAwChannel(uint32_t awSeq, uint32_t *flagsOut) const;
    void postAwStartIfDue();
    void sendPeriodicPsf();
    void pushCoreAwdlState(bool on);
    uint8_t pickSocialChannel() const;
    IOReturn handleOobRequest(apple80211_awdl_oob_request *d, bool isAuto);
    bool submitAwdlActionFrame(const uint8_t dst[6], const uint8_t bssid[6], uint8_t subtype,
                               const uint8_t *payload, uint32_t payloadLen, uint8_t channel);
    static IOReturn gatedSetAwdlState(OSObject *owner, void *onArg, void *chArg, void *, void *);
    static IOReturn gatedTxAwdlAction(OSObject *owner, void *frameArg, void *lenArg, void *chArg, void *);
    static IOReturn gatedTxAwdlData(OSObject *owner, void *countArg, void *, void *, void *);

    static const uint32_t kTxCapacity = 0x200, kRxCapacity = 0x200, kPoolPackets = 0x400, kPoolBufferSize = 0x800;
    static const uint32_t kRxActionRing = 512, kRxDataRing = 512, kTxBatch = 128, kPendingAfMax = 16, kPollMs = 1;

    WTLWirelessNative *ctl = nullptr;
    IOWorkLoop *queued = nullptr;
    IOSkywalkPacketBufferPool *pool = nullptr;
    IOSkywalkTxSubmissionQueue *txSub[kNumTx] = {};
    IOSkywalkTxCompletionQueue *txComp = nullptr;
    IOSkywalkRxCompletionQueue *rxComp = nullptr;
    IOSkywalkRxSubmissionQueue *rxSub = nullptr;
    IOTimerEventSource *txTimer = nullptr;
    IOTimerEventSource *awdlTimer = nullptr;
    IOLock *rxLock = nullptr;
    struct AwdlRxItem { uint8_t sa[6]; uint8_t ch; int8_t rssi; uint16_t len; uint8_t body[1600]; };
    AwdlRxItem *rxRing = nullptr;
    AwdlRxItem rxScratch = {};
    uint32_t rxHead = 0, rxTail = 0;
    struct AwdlPeerRssi { uint8_t mac[6]; uint8_t ch; int8_t rssi; uint64_t lastNs; bool valid; };
    static const uint32_t kPeerRssiMax = 16;
    AwdlPeerRssi peerRssi[kPeerRssiMax] = {};
    uint32_t peerRssiNext = 0;
    struct AwdlDataRxItem { uint16_t len; uint8_t bytes[1600]; };
    AwdlDataRxItem *dataRxRing = nullptr;
    AwdlDataRxItem dataRxScratch = {};
    uint32_t dataRxHead = 0, dataRxTail = 0;
    struct TxItem { const uint8_t *bytes; uint32_t length; int result; };
    TxItem txBatch[kTxBatch] = {};
    struct PendingAfStatus { uint8_t peer[6]; uint8_t status; uint8_t delayTicks; };
    PendingAfStatus pendingAf[kPendingAfMax] = {};
    uint32_t pendingAfHead = 0, pendingAfTail = 0;
    struct AwaitAf { uint8_t peer[6]; uint16_t ageMs; bool valid; };
    static const uint32_t kAwaitAfMax = 8;
    AwaitAf awaitAf[kAwaitAfMax] = {};
    bool txSpace = false, txPendingFull = false;
    uint32_t dataRxQueuedCount = 0, dataRxInjectedCount = 0, dataRxDropCount = 0;
    uint32_t dataTxOkCount = 0, dataTxDropCount = 0;
    uint64_t dataTxUcastCount = 0, dataTxMcastCount = 0, dataTxBytes = 0;
    uint64_t dataRxUcastCount = 0, dataRxMcastCount = 0, dataRxBytes = 0;
    uint64_t lastStatTxUcast = 0, lastStatTxMcast = 0;
    uint64_t lastStatRxUcast = 0, lastStatRxMcast = 0;
    uint8_t dataStatsBuf[0x800] = {};
    uint32_t afStatusSentCount = 0, dataStatsPushCount = 0;
    uint8_t lastPushedSocialCh = 0;
    uint32_t rxQueuedCount = 0, rxInjectedCount = 0, rxDropCount = 0;
    uint32_t awdlTxOutCount = 0, awdlTickCount = 0, statsPubCount = 0;
    uint32_t lastAwStartSeq = ~0u, awStartCount = 0;
    uint16_t txSeq = 0;
    uint8_t awdlBssid[6] = { 0x00, 0x25, 0x00, 0xff, 0x94, 0x73 };
    uint8_t syncTplBuf[768] = {};
    uint32_t syncTplLen = 0;
    uint8_t txFrameBuf[1600] = {};
    IOSkywalkPacket *pendingTx[512] = {};
    uint32_t pendingCount = 0;
    bool dpEnabled = false;
    volatile bool stopping = false, shuttingDown = false;
    bool syncTraceDone = false;

    uint8_t awdlMac[6] = {};
    uint32_t syncEnabled = 0;
    uint32_t syncState = 0;
    uint32_t syncStateExtra = 0;
    uint16_t syncStateFlags = 0;
    uint32_t chan = 6;
    uint32_t chanFlags = 0x0a;              // 2.4 GHz + 20 MHz
    uint32_t masterChan = 6;
    uint32_t secMasterChan = 0;
    uint32_t presenceMode = 0;
    uint32_t electionId = 0;
    uint32_t electionMetric = 0;
    uint32_t afTxMode = 0;
    uint32_t minRate = 0;
    uint32_t encType = 0;
    int32_t rssiThresh[4] = {};
    uint32_t extSmParams[4] = {};
    uint32_t syncParamsCount = 0;
    uint32_t syncParamsPeriod = 0;
    uint32_t syncParamsWindow = 0;
    uint8_t chanSeqHdr[8] = {};             // bytes +0x04..+0x0b of apple80211_awdl_sync_channel_sequence (0x190 bytes)
    uint8_t chanSeqEntries[32 * 12] = {};   // up to 32 x 12-byte apple80211_channel entries at +0x0c (+4 = channel)
    bool chanSeqValid = false;
};
