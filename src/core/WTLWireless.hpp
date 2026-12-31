// <wtl> project: wtlwireless | file: src/core/WTLWireless.hpp | author: watchthelight </wtl>
// WTLWireless: macOS driver for the MediaTek MT7925 Wi-Fi 7 PCIe card (14C3:7925) in the Legion 5 15IAX10.
// W1: PCI attach, BAR0 map, ownership handshake, chip ID. W2: WFDMA rings + MSI. W3: firmware download.
// W4: NIC capability (MAC), station interface, US channel domain, firmware scan.
// W5: open-system auth + association.
// W6: Ethernet front-end (en1): 802.11 data TX/RX, TX-free tokens, keepalive, rejoin (MtkNet.cpp).
// W8: HT/VHT association (WMM, HT/VHT caps, 20/40/80 MHz), firmware rate control.
// W9: block ack both ways: RX reorder (mt76 agg-rx.c port), TX ADDBA + firmware A-MPDU (MtkBa.cpp).
// 0.8.0 (W0): WTLWireless is now the core (IOService on the PCI device). The Ethernet front end is the child
// WTLWirelessEth (WTLWirelessEth.cpp), which reaches the core only through the C ops table in MtkCoreApi.h.
// 0.9.0 (W1/W2): scan and join are state machines driven from the tick, with a BSS cache (MtkScan.cpp,
// MtkJoin.cpp); a connection manager picks the network (the one asked for through the ops table v2 or the
// IOUserClient WTLWirelessUserClient, else an allow-listed open one). WPA2-PSK (CCMP) runs in the core: MtkSupp.c (4-way
// and group handshake), MtkCrypto.c, and MtkSec.cpp (EAPOL in and out, key install from the tick, port control).
// Recovery keeps only 128 KB of kernel log, so every step publishes its result as a registry
// property (Mtk*), which recon.sh / wifi.sh capture with ioreg.

#ifndef MTKWLAN_HPP
#define MTKWLAN_HPP

#include <IOKit/IOService.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/IOTimerEventSource.h>
#include <kern/thread_call.h>
#include <sys/kpi_mbuf.h>
#include <IOKit/IOLib.h>
#include <IOKit/pci/IOPCIDevice.h>
#include <libkern/OSByteOrder.h>
#include "MtkDma.hpp"
#include "MtkChip.h"
#include "MtkRxDrop.h"
#include "MtkCoreApi.h"
#include "MtkSupp.h"
#include "MtkSuper.h"

// One WFDMA ring (mt76_queue): descriptors plus one fixed buffer per slot
struct MtkRing {
    MtkDmaMem desc, bufs;
    uint32_t regs = 0;      // BAR offset of {desc_base, ring_size, cpu_idx, dma_idx}
    uint32_t bufSize = 0;
    uint16_t n = 0, head = 0, tail = 0;
    bool rx = false, skipPartial = false;
};

// One RX block-ack session (mt76_rx_tid): reorder buffer of Ethernet frames indexed by sequence number
constexpr uint16_t MTK_BA_WIN = 64;
struct MtkRxTid {
    bool active, started;
    uint16_t head, size, nframes;
    mbuf_t buf[MTK_BA_WIN];
    uint32_t at[MTK_BA_WIN];
    uint16_t seq[MTK_BA_WIN];
    uint64_t pn[MTK_BA_WIN];                   // CCMP PN of the buffered frame, checked when it leaves the buffer
    int8_t pnSlot[MTK_BA_WIN];                 // replay counter it belongs to, -1 = none
};

// One BSS from beacons / probe responses (W1 cache)
// Bigger than MTK_SCAN_MAX: one scan in a dense area hears more than 48 BSSs (thanhnndev/ga403wm-hackintosh 4257353)
#define MTK_BSS_CACHE 128

struct MtkBss {
    uint8_t bssid[6];
    char ssid[33];
    uint8_t ssidLen, ch;
    int8_t rssi;                               // dBm from the P-RXV RCPI, -127 unknown
    uint8_t sec, akm, pairwise, group, flags;  // MtkUserApi.h MTK_SEC_* / MTK_AKM_* / MTK_CIPHER_* / MTK_BSS_*
    uint8_t probe;                             // the last frame heard was a probe response (else a beacon)
    uint16_t cap, bcnInt, rsnCaps;
    uint32_t lastSeen;                         // ticks
    uint32_t seenGen;                          // bssGen of the scan that last heard it
    uint16_t seen, ieLen;
    uint8_t ie[512];                           // information elements after the fixed fields (same cap as tgtIe)
};

class WTLWireless : public IOService {
    OSDeclareDefaultStructors(WTLWireless)

public:
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    void free() override;
    // I-081: restart and power-off quiesce the chip so the next OS (or Recovery) finds it clean
    IOReturn setPowerState(unsigned long state, IOService *device) override;
    void systemWillShutdown(IOOptionBits specifier) override;

    // The core's work loop: the tick, RX and every front-end callback run on its gate
    IOWorkLoop *getWorkLoop() const override;
    // MTK_CORE_OPS_V1 hands out the ops table (MtkCoreApi.h); everything else goes to IOService
    using IOService::callPlatformFunction;
    IOReturn callPlatformFunction(const OSSymbol *functionName, bool waitForFunction, void *param1, void *param2,
                                  void *param3, void *param4) override;

    // MtkRegs.cpp: BAR0 access with the mt7925 bus address remapping (port of mt7925/pci.c)
    uint32_t rr(uint32_t reg);
    void wr(uint32_t reg, uint32_t val);
    uint32_t rmw(uint32_t reg, uint32_t mask, uint32_t val);
    bool pollMsec(uint32_t reg, uint32_t mask, uint32_t val, int timeoutMs, int tickMs);

private:
    uint32_t rawRead(uint32_t off);
    void rawWrite(uint32_t off, uint32_t val);
    uint32_t rawRmw(uint32_t off, uint32_t mask, uint32_t val);
    uint32_t regAddr(uint32_t addr);
    uint32_t mapL1(uint32_t addr);
    uint32_t mapL2(uint32_t addr);
    void remapRestore();

    int fwOwn();
    int drvOwn();

    // MtkFw.cpp: W2/W3
    int bringUp();
    int hwStart();
    bool pciFlr();
    bool wfsysReset();
    void aspmOff();
    void aspmNote();
    void quiesce(const char *why);
    int reload(const char *why);
    int ringAlloc(MtkRing &r, bool rx, uint16_t idx, uint16_t n, uint32_t bufSize);
    void ringReset(MtkRing &r);
    void ringFree(MtkRing &r) { r.desc.free(); r.bufs.free(); }
    volatile uint32_t *desc(MtkRing &r, uint16_t i) { return (volatile uint32_t *)(r.desc.va + i * 16); }
    void rxArm(MtkRing &r);
    int txSend(MtkRing &r, const void *data, uint32_t len);
    const uint8_t *rxPoll(MtkRing &r, uint32_t *len);
    void rxRelease(MtkRing &r);
    void setupInterrupt();
    static void interruptHandler(OSObject *owner, void *ref, IOService *nub, int source);
    uint8_t nextSeq();
    int mcuCmd(uint8_t cid, const void *payload, uint32_t plen);
    int mcuWait(uint8_t cid, uint8_t seq);
    int sendScatter(const uint8_t *data, uint32_t len);
    int initDownload(uint32_t addr, uint32_t len, uint32_t mode);
    int patchSem(bool get);
    int loadPatch();
    int loadRam();

    // MtkScan.cpp: W4, and the W1 scan machine + BSS cache
    int uniCmd(uint8_t cid, const void *payload, uint32_t plen, bool query, uint8_t *ev, uint32_t evMax, uint32_t *evLen);
    void pollRx();
    void mtkParseFrame(const uint8_t *p, uint32_t len);
    int hwInit(bool keepMac = false);
    int devInfo(bool enable);
    uint8_t bandIdx() const { return (chip->quirks & MTK_Q_BAND_IDX) ? devBand : 0xff; }
    int scanStart();
    int scanCancel();
    void scanService();
    void bssAge();
    void bssNote(const uint8_t *frame, uint32_t len, const char *ssid, uint8_t ssidLen, uint8_t ch, int8_t rssi);
    void bssNoteFrame(const uint8_t *f, uint32_t flen, int8_t rssi);
    static void bssParseSec(MtkBss &b);
    static int8_t rxRssi(const uint8_t *p, uint32_t len, uint32_t rxd1);
    static uint32_t rxFrameOffset(uint32_t rxd1, uint32_t rxd2);
    int bssScore(const MtkBss &b) const;
    bool bssJoinable(const MtkBss &b, bool withKey) const;
    void publishScan();
    void noteEvent(const uint8_t *p, uint32_t len);
    void macInitBand(int band);
    void dispatchRx(const uint8_t *p, uint32_t len);

    // MtkJoin.cpp: W5, and the W1 join machine + connection manager
    void noteMgmt(const uint8_t *p, uint32_t len);
    bool txMgmt(const uint8_t *frame, uint32_t len, uint8_t subtype, uint8_t qIdx = 0x10, uint8_t tid = 0);
    void parseAp();
    int bssInfo(bool enable);
    int edca(uint8_t bssIdx = 0);
    int staRec(uint8_t state, bool newly, uint16_t aid);
    int staBa(uint8_t tid, uint16_t ssn, uint16_t win, bool tx, bool enable);
    int staBaFor(uint8_t bssIdx, uint16_t wcid, uint8_t muarIdx, uint8_t tid, uint16_t ssn, uint16_t win, bool tx, bool enable);
    int staKey(bool pairwise, uint8_t keyId, const uint8_t *key, uint8_t keyLen, bool add);
    int staRemove();
    int awdlStaRec(uint16_t wcid, const uint8_t peerMac[6], bool enable, bool newly = true,
                   const uint8_t *ht = nullptr, uint8_t htLen = 0, const uint8_t *vht = nullptr, uint8_t vhtLen = 0);
    int awdlSendRaFixed(uint16_t wcid, uint8_t mode);
    void awdlApplyLevel(uint8_t lvl);
    void awdlTxBaStopAll();
    void mgmtHeader(uint8_t *f, uint8_t fc0);
    void sendAuth();
    void sendAssoc();
    bool joinStart(int bssIdx);
    void joinService();
    void joinFail(uint32_t result);
    void joinUp();
    void joinTeardown(uint16_t deauthReason);
    void cmService();
    int cmPick();
    int cmPickOpen();
    int cmPickSaved(int *net);
    void cmResult(uint32_t result);
    int coreScan();
    int coreScanSsid(const uint8_t *ssid, uint8_t len, uint8_t ch = 0);
    int coreJoin(const mtk_join_params *p);
    int coreDisconnect();
    int coreSetMac(const uint8_t m[6]);
    void coreStatus(mtk_status *out);
    uint32_t coreResults(mtk_scan_result *out, uint32_t max);
    // MtkSec.cpp: W2 WPA2-PSK glue
    void secReset();
    void secStart();
    void secQueueEapol(const uint8_t *p, uint32_t len);
    void secService();
    bool txEapol(const uint8_t *frame, uint32_t len, bool protect);
    bool secInstallService();
    bool pnAccept(int slot, uint64_t pn);
    static int secSendEapol(void *ctx, const uint8_t *f, size_t n, int protect);
    static int secInstallPtk(void *ctx, const uint8_t tk[16]);
    static int secInstallGtk(void *ctx, int keyid, const uint8_t *gtk, size_t gtklen, const uint8_t rsc[8]);
    static void secRandom(void *ctx, uint8_t *buf, size_t n);

    // MtkPower.cpp: CLC + per-rate TX power limits
    int readEeprom(uint32_t offset, uint8_t *val);
    int clcStage();
    int ratePowerBand(bool is5g, int8_t halfDbm);
    int powerStage(bool afterDomain);
    int domainStage();
    uint32_t domainChannels(uint8_t *ch, uint32_t *flags, uint32_t *n2);
    uint32_t coreChannels2(mtk_chan *list, uint32_t max);
    char country[3] = "US", countryWanted[3] = "US";   // 0.12.1: set_country, applied by the tick when no join runs
    bool countryPending = false;
    void countryService();
    int roc(bool acquire);
    void hwPrep();
    uint8_t *assocIes(uint8_t *p, bool ht);

public:
    // the user client (MtkUserClient.cpp) runs these on the gate through runAction
    static IOReturn gatedUserCall(OSObject *owner, void *selector, void *in, void *out, void *outSize);
    bool userClientAllowed() const { return workLoop != nullptr && timer != nullptr; }
private:

    // MtkNet.cpp: W6 data path and the front-end side of the ops table
    static const mtk_core_ops kOps;
    static const mtk_core_ops_v2 kOpsV2;
    static const mtk_core_ops_v3 kOpsV3;
    static const mtk_core_ops_v4 kOpsV4;
    static const mtk_core_ops_v5 kOpsV5;
    static const mtk_core_ops_v6 kOpsV6;
    static const mtk_core_ops_v7 kOpsV7;
    static const mtk_core_ops_v8 kOpsV8;
    static int opAwdlSetState(void *core, int enabled, const uint8_t mac[6], uint8_t socialCh);
    static int opAwdlTxAction(void *core, const uint8_t *frame, uint32_t len, uint8_t channel);
    static int opAwdlTxData(void *core, const uint8_t *ethFrame, uint32_t len);
    static int opLlwTxData(void *core, const uint8_t *ethFrame, uint32_t len);
    int enqueueAwdlTxData(const uint8_t *ethFrame, uint32_t len, bool snap);
    static uint64_t opAwdlTimeUs(void *core);
    void rxAwdlCheck(const uint8_t *p, uint32_t len, uint32_t rxd1, const uint8_t *f, uint32_t flen);
    void rxAwdlDataFrame(const uint8_t *f, uint32_t flen, uint8_t sub);
    void rxAwdlDataPayload(const uint8_t *da, const uint8_t *sa, const uint8_t *msdu, uint32_t mlen);
    bool txAwdlFrame(const uint8_t *frame, uint32_t len);
    bool txAwdlDataFrame(const uint8_t *ethFrame, uint32_t len, bool snap = false);
    void fillAwdlTxsSlotMeta(uint16_t qSlot, bool mc, int pIdx, uint8_t curTxCh);
    void awdlDrainData();
    void awdlDrainTx(uint8_t curCh, bool checkChannel);
    void awdlService();
    bool awdlShouldDeferScan() const;
    uint32_t awdlG2NowUs() const;
    bool awdlPeerSlotAt(int pIdx, uint32_t g2Us, uint8_t &slotOut, uint32_t &intoUs, uint32_t &remUs) const;
    bool awdlPeerHasCh(int pIdx, uint8_t targetCh) const;
    bool awdlPeerAllCh(int pIdx, uint8_t targetCh) const;
    bool awdlPeerNextCh(int pIdx, uint32_t g2Us, uint8_t targetCh, uint32_t &waitUsOut, uint32_t &spanUsOut, uint32_t capMsOverride = 0) const;
    bool awdlPeerNextCh149(int pIdx, uint32_t g2Us, uint32_t &waitUsOut, uint32_t &spanUsOut) const {
        return awdlPeerNextCh(pIdx, g2Us, 149u, waitUsOut, spanUsOut);
    }
    bool awdlBestSyncCh149(uint32_t g2Us, uint32_t &waitUsOut, uint32_t &spanUsOut, uint32_t *intoUsOut = nullptr,
                           uint32_t maxPeakWaitUs = 0) const;
    bool awdlShouldHoldForPeerCh(uint8_t targetCh, const uint8_t peer[6], uint32_t g2Us, uint32_t qAge,
                                   uint32_t *remUsOut = nullptr, bool *nextMatchOut = nullptr) const;
    bool awdlShouldHoldForPeer149(const uint8_t peer[6], uint32_t g2Us, uint32_t qAge,
                                   uint32_t *remUsOut = nullptr, bool *next149Out = nullptr) const {
        return awdlShouldHoldForPeerCh(149u, peer, g2Us, qAge, remUsOut, next149Out);
    }
    bool awdlShouldHoldBcast149(uint32_t g2Us, uint32_t qAge, uint32_t maxHoldMs, bool &checked, bool &shouldHold) const;
    void awdlChanBw(uint8_t ch, uint8_t reqBw, uint8_t &bwOut, uint8_t &centerOut, uint8_t &scoOut) const;
    int awdlRoc(bool acquire, uint8_t ch, uint32_t dwellMs);
    int awdlDevInfo(bool enable);
    int awdlSetRxFilter(bool promisc);
    int awdlSetSniffer(bool enable);
    void awdlAbortNow(bool sendAbort);
    void sendNullPm(bool pm);
    int awdlScanStart(uint8_t ch);
    void noteAwdlPeer(const uint8_t peerMac[6], bool add, uint8_t ch = 0, int8_t rssi = -127);
    void awdlEnsurePeers();
    void awdlClearPeers(bool sendRemove);
    int awdlPeerIndex(const uint8_t peerMac[6]) const;
    static int opGetChipInfo(void *core, mtk_chip_info *out);
    static int opGetChannels2(void *core, mtk_chan *list, uint32_t max, uint32_t *count);
    static int opGetLinkChan(void *core, mtk_chan *out);
    char fwVersion[32] = {};
    uint16_t pciDevice = 0;
    static int opSetMac(void *core, const uint8_t mac[6]);
    static int opGetRateInfo(void *core, mtk_rate_info *out);
    static int opSetCountry(void *core, const char alpha2[2]);
    void rateInfo(mtk_rate_info *out) const;
    static int opSetMode(void *core, uint32_t mode, uint32_t flags);
    static int opGetBss(void *core, uint32_t index, mtk_bss_info *out);
    static int opGetChannels(void *core, uint8_t *list, uint32_t max, uint32_t *count);
    static int opTxBytes(void *core, const uint8_t *frame, uint32_t len);
    int coreGetBss(uint32_t index, mtk_bss_info *out);
    uint32_t coreChannels(uint8_t *list, uint32_t max);
    int txFrame(const uint8_t *eh, uint32_t len, mbuf_t m, const uint8_t *bytes);
    int txEthernetBytes(const uint8_t *frame, uint32_t len);
    void frontEndService();
    static void feFallbackThread(void *owner, void *);
    static int opScan(void *core);
    static int opResults(void *core, mtk_scan_result *out, uint32_t max, uint32_t *count);
    static int opJoin(void *core, const mtk_join_params *p);
    static int opDisconnect(void *core);
    static int opStatus(void *core, mtk_status *out);
    static int opSetCallbacks(void *core, const mtk_fe_callbacks *cb);
    static IOReturn gatedSetCallbacks(OSObject *owner, void *cb, void *, void *, void *);
    static int opTx(void *core, mbuf_t m);
    static void opSetEnabled(void *core, int enabled);
    static int opGetMac(void *core, uint8_t mac[6]);
    static int opGetLinkInfo(void *core, mtk_link_info *out);
    int txEthernet(mbuf_t m);
    int startFrontEnd();
    bool txSlotReady(bool force, uint32_t maxInFlight = 0);
    void txRelease(uint16_t slot);
    void txSweep();
    void awdlWatchdogService();
    void txQueue(uint32_t flen, uint8_t qIdx, uint8_t ftype, uint8_t stype, uint8_t rate, bool mcast, bool status,
                 uint32_t hdrLen = 24, uint8_t tid = 0, bool protect = false, uint16_t wcid = 1, uint8_t ownMac = 0,
                 uint8_t retries = 15, uint8_t pid = 3, uint8_t bw = 0);
    void addbaDecline(const uint8_t *f, uint32_t flen);
    void txStatus(const uint8_t *p, uint32_t len);
    void txFree(const uint8_t *p, uint32_t len);
    void rxFrame(const uint8_t *p, uint32_t len);
    void deliver(const uint8_t *da, const uint8_t *sa, const uint8_t *typeAndPayload, uint32_t n, int tid = -1,
                 uint16_t seq = 0, int pnSlot = -1, uint64_t pn = 0);
    mbuf_t rxMbuf(const uint8_t *da, const uint8_t *sa, const uint8_t *typeAndPayload, uint32_t n);
    void rxTranslated(const uint8_t *p, uint32_t len, const uint8_t *f, uint32_t flen, uint32_t rxd1, uint32_t secMode,
                      bool decrypted, bool hasPn, uint64_t pn);
    void amsduRelease();
    void freePkts(mbuf_t m);
    void inputQueue(mbuf_t m);
    void inputChecked(mbuf_t m, int pnSlot, uint64_t pn);
    // MtkBa.cpp: W9
    void baActionHeader(uint8_t *r, uint8_t action);
    void baAction(const uint8_t *f, uint32_t flen);
    void baQueue(const uint8_t *f, uint32_t flen);
    void baService();
    void txBaRequest();
    void rxBaStart(uint8_t tid, uint16_t ssn, uint16_t size);
    void rxBaStop(uint8_t tid);
    void rxBaReleaseSlot(MtkRxTid &t, int idx);
    void rxBaReleaseFrames(MtkRxTid &t, uint16_t head);
    void rxBaReleaseHead(MtkRxTid &t);
    void rxBaReorder(uint8_t tid, uint16_t seqno, mbuf_t m, int pnSlot, uint64_t pn);
    void rxBaTimeouts();
    void rxBar(const uint8_t *f, uint32_t flen);
    void awdlBaAction(const uint8_t *f, uint32_t flen);
    void awdlTxBaRequest(int pIdx, uint8_t tid = 0);
    int awdlRxBaIndex(const uint8_t peerMac[6], uint8_t tid) const;
    int awdlRxBaFindOrAlloc(uint16_t wcid, uint8_t tid);
    void awdlRxBaReleaseIdx(int slot, int idx);
    void awdlRxBaReleaseHead(int slot);
    void awdlRxBaStart(int slot, const uint8_t peerMac[6], uint16_t wcid, uint8_t tid, uint16_t ssn, uint16_t win);
    void awdlRxBaStopSlot(int slot, bool flush = false);
    void awdlRxBaStopAll(bool flush = false);
    void awdlRxBaDisablePeer(const uint8_t peerMac[6], uint16_t wcid, bool flush = false);
    void awdlRxBaDisableAll(bool flush = true);
    bool awdlRxBaReorder(const uint8_t peerMac[6], uint8_t tid, uint16_t seqno, const uint8_t *da, const uint8_t *sa,
                         const uint8_t *payload, uint32_t plen, bool amsdu);
    void awdlRxBaTimeouts();
    void awdlRxBar(const uint8_t *f, uint32_t flen);
    void rxAwdlDeliver(const uint8_t *da, const uint8_t *sa, const uint8_t *payload, uint32_t plen, bool amsdu);
    void linkLost();
    void reportLink();
    void keepalive(bool status = false);
    void stallService();
    static void timerFired(OSObject *owner, IOTimerEventSource *sender);
    void tick();
    void publishW6();
    int netStage();
    void listInterrupts();
    void step(const char *state);
    void setNum(const char *key, uint64_t val, unsigned bits = 32);

    IOPCIDevice *pci = nullptr;
    IOMemoryMap *map = nullptr;
    volatile uint8_t *mmio = nullptr;
    uint32_t mmioLen = 0;
    bool chipConfirmed = false;         // CHIPID matched the row: only then do quiesce and stop write to the chip
    bool aspmOn = false, aspmDisableWanted = false;
    const MtkChip *chip = nullptr;      // set from the PCI device ID before the first register access
    uint32_t backupL1 = 0, backupL2 = 0;
    uint32_t badAccess = 0;

    IOMapper *mapper = nullptr;
    MtkRing txData, txMcu, txFwdl, rxMcu, rxData;
    MtkRing rxWa;                       // extra RX ring of some chips (MT7927 ring 7), drained in pollRx
    int irqIndex = -1;
    volatile uint32_t irqCount = 0, irqLastStatus = 0;
    uint32_t rxEvents = 0, rxUnmatched = 0, fwBytes = 0;
    uint8_t mcuSeq = 0;

    uint8_t mac[6] = {};
    uint32_t macChanges = 0;                   // station address changes applied through set_mac (MtkMacChanges)
    bool scanDone = false;
    uint32_t rxFrames = 0, rxBeacons = 0, rxOther = 0;

    // W1 scan machine and BSS cache
    MtkBss bss[MTK_BSS_CACHE];
    int nBss = 0;
    uint32_t bssGen = 0;                       // bumped per scan, see MtkBss::seenGen
    bool scanRunning = false, scanWanted = false, scanEverDone = false;
    uint32_t scanStartedAt = 0, scanDoneAt = 0, scanFinishedAt = 0, scanDeferAt = 0, lastFullScanOkAt = 0, scans = 0, scanFails = 0;
    uint8_t scanSeq = 0;
    bool scanCancelWanted = false, scanCancelSent = false;
    uint32_t scanCancelAt = 0, scanCancels = 0;
    uint32_t scanStaleSeq = 0, scanCancelGuardUntil = 0;
    uint8_t scanActiveSeq = 0, awdlScanActiveSeq = 0;
    uint8_t scanReqSsid[32] = {}, scanReqSsidLen = 0, scanReqCh = 0;
    uint8_t scanActiveSsid[32] = {}, scanActiveSsidLen = 0, scanActiveCh = 0;
    uint8_t lastFullScanSsid[32] = {}, lastFullScanSsidLen = 0;
    bool scanRunningDirected = false;
    uint32_t scanDirectedCount = 0;
    uint8_t devBand = 0;                       // MTK_Q_BAND_IDX chips: band_idx of the DEV_INFO record (0 2.4 GHz, 1 5 and 6 GHz)
    bool userScanPending = false;              // a userspace scan: the auto-open fallback waits for its outcome
    uint32_t userScanDoneAt = 0, firstScanDoneAt = 0;
    // firmware command health: uniCmd never runs inside the RX path, and a dead firmware stops the machines
    bool inDispatch = false, fwDead = false;
    uint32_t uniCmdInDispatch = 0, uniCmdTimeouts = 0, uniCmdTimeoutTotal = 0, uniCmdFails = 0;
    // firmware status of DEV_INFO, BSS_INFO and STA_REC answers: counted and published, the result is not acted on yet
    uint32_t uniCmdStatusSeen = 0, uniCmdStatusOdd = 0, uniCmdRefused = 0, uniCmdRefusedStatus = 0;
    uint8_t uniCmdRefusedCid = 0;
    volatile uint32_t irqStatusOr = 0;
    uint32_t evCount[256] = {};
    uint32_t evShort = 0, evDumps = 0;

    // W5 target BSS and join state (copied from the BSS cache by joinStart)
    char tgtSsid[33] = {};
    uint8_t tgtSsidLen = 0;
    bool tgtFound = false;
    uint8_t tgtBssid[6] = {}, tgtCh = 0;
    bool tgtRsn = false;                       // WPA2-PSK target (else open)
    uint8_t tgtGroup = 4;                      // its group cipher suite type
    uint8_t tgtInstantHsCap = 0;               // Apple Instant Hotspot Device IE cap byte (0 = omit)
    uint8_t tgtRsnIe[258];                     // its RSN element (beacon), for the message 3 check
    uint16_t tgtRsnIeLen = 0;
    int8_t tgtRssi = -127;
    uint16_t tgtBcnInt = 0, tgtCap = 0;
    uint8_t tgtIe[512];
    uint32_t tgtIeLen = 0;
    uint8_t apSupp = 0, apBasic = 0;
    uint8_t wantFc = 0;
    uint8_t mgmt[512];
    uint32_t mgmtLen = 0;
    volatile bool rocGrant = false;
    uint8_t rocStatus = 0xff, rocTok = 0;
    bool linkUp = false;                       // associated (802.11)
    bool portOpen = false;                     // data allowed: open network, or WPA2 keys installed
    bool joinedOnce = false;
    uint16_t aid = 0;

    // W1 join machine: 0 idle, 1 ROC, 2 auth, 3 assoc, 4 4-way handshake, 5 up
    uint8_t joinState = 0;
    uint8_t joinTries = 0;
    bool joinHtPass = false, rocHeld = false;
    uint32_t joinDeadline = 0, joinPhaseEnd = 0;
    uint32_t joins = 0, joinFailures = 0, lastResult = MTK_JOIN_OK, authTx = 0, assocTx = 0;
    // connection manager: the wanted network (ops v2 / user client) or an allow-listed open one
    bool wantActive = false, wantHasPmk = false, autoOpen = false;
    uint8_t wantSsid[32] = {}, wantSsidLen = 0, wantBssid[6] = {}, wantPmk[32] = {};
    uint8_t wantInstantHsCap = 0;
    char autoOpenSsids[4][33] = {};            // MtkAutoOpenSsids: exact SSIDs the fallback may join
    uint8_t nAutoOpenSsids = 0;
    struct AutoNet { uint8_t ssid[32]; uint8_t ssidLen; uint8_t pmk[32]; };
    AutoNet autoNets[4] = {};                  // MtkAutoNetworks: WPA2 networks the fallback may join, PMK only
    uint8_t nAutoNets = 0;
    bool autoAllowed() const { return nAutoOpenSsids + nAutoNets > 0; }
    uint32_t cmNextAt = 0, cmFails = 0, cmLastScanAt = 0, wantMissingSince = 0, cmRuns = 0, cmLastPickAt = 0, linkUpAt = 0;
    uint8_t cmLastBssid[6] = {};
    bool cmKick = false, switchPending = false, disconnectPending = false, rejoinPending = false;
    bool onFallback = false;                   // the current join is the open fallback, not the wanted network
    // the RX path only flags a deauth / disassoc; the tick tears the link down
    bool deauthPending = false;
    uint16_t deauthPendingReason = 0;
    // v2 front-end callbacks (the v1 table lives in fe)
    void (*feScanDone)(void *ctx, int status, uint32_t count) = nullptr;
    void (*feJoinResult)(void *ctx, int result, const uint8_t bssid[6]) = nullptr;

    // W2 WPA2-PSK
    mtk_supp supp = {};
    bool suppActive = false, ptkInstalled = false;
    uint8_t secCipher = 0;                     // BSS_INFO_SEC cipher: 0 open, 4 CCMP
    uint8_t gtkId = 0;
    // keys the supplicant handed over; installed from the tick once the last EAPOL frame has left (secInstallService)
    bool pendingTkSet = false, pendingGtkSet = false;
    uint8_t pendingTk[16] = {}, pendingGtk[32] = {}, pendingGtkLen = 0, pendingGtkId = 0, pendingGtkRsc[8] = {};
    int32_t eapolSlot = -1;                    // TX slot of the last EAPOL frame we sent, -1 = freed
    uint32_t eapolSentAt = 0, secInstalls = 0, secInstallFails = 0;
    // CCMP replay counters (mt76_check_ccmp_pn): 0-7 pairwise by TID, 8-15 group by TID; reset on key install
    uint64_t rxPn[16] = {};
    uint32_t rxPnReplays = 0;
    uint32_t rxNoPn = 0, rxIcvErr = 0, rxCipherMismatch = 0, rxUnprotDrop = 0, rxTransDrop = 0, rxPortDrop = 0,
             rxEapol = 0, txEapolCount = 0, txPortDrop = 0, eapolQDropped = 0;
    struct EapolEvt { uint16_t len; uint8_t f[MTK_EAPOL_MAX]; };
    EapolEvt eapolQ[4];
    uint8_t eapolQHead = 0, eapolQTail = 0;

    // W6 data path; the network interface belongs to the front end (fe, set through the ops table)
    IOWorkLoop *workLoop = nullptr;
    IOTimerEventSource *timer = nullptr;
    volatile bool pmJoined = false, quiesced = false, stopping = false;   // power plane membership, quiesce/stop once
    // attach recovery and the link supervisor (MtkSuper.c)
    uint32_t attachRecover = 0, attachFlr = 0, flrUnsupported = 0;
    mtk_super super = {};
    uint32_t stallReloadFails = 0, stallLastReloadMs = 0;
    bool stallFreezeRx = false;                // debug (kMtkUcStallTest): ignore the Rx ring so the supervisor trips
    IOService *frontEnd = nullptr;             // WTLWirelessEth child, created by startFrontEnd()
    mtk_fe_callbacks fe = {};                  // all null while no front end is registered
    // 0.10.0: front-end selection (MtkFrontEnd / boot-arg mtkfe). With "native" the core publishes itself and waits for
    // WTLWirelessNative to register; if it declines or stays away, the Ethernet front end starts (frontEndService)
    bool feNativeWanted = false, feDeclined = false, feFallbackDone = false, feClaimed = false;   // feClaimed: MTK_CORE_FE_CLAIM seen
    uint32_t feWantedAt = 0, feMode = MTK_FE_ETHERNET, feModeFlags = 0;
    thread_call_t feFallbackCall = nullptr;
    bool ifEnabled = false, linkReported = false, rxQueued = false, txStalled = false;
    uint8_t dataRate = 0;                      // MtkDataRate: 0 = firmware rate control (HT/VHT), 18-25 = fixed legacy rate
    uint32_t rxCtrl = 0;                       // DMA ctrl word of the last rxPoll
    uint32_t ticks = 0, lastTxTick = 0, rejoinAt = 0;
    bool txBusy[1024] = {};                    // 0.11.2: Tx data ring 1024 (was 256)
    bool txBusyAwdl[1024] = {}, txBusyPeer149[1024] = {}, txBusyEnqNext149[1024] = {}, txBusyAwdlAf[1024] = {};
    bool txBusyEnqRoc[1024] = {};
    int8_t txBusyPeerIdx[1024] = {};
    uint32_t txBusyPeerGen[1024] = {};
    uint8_t txBusyLevel[1024] = {}, txBusyEnqInF[1024] = {}, txBusyEnqCh[1024] = {}, txBusyAwdlAfPeer[1024][6] = {};
    uint16_t txBusyEnqRemMs[1024] = {};
    uint32_t txBusyAt[1024] = {}, txBusyEnqRocId[1024] = {}, txBusyEnqRocAge[1024] = {};
    uint32_t txPackets = 0, txStall = 0, txDrop = 0, txRingFull = 0, txFreeEvents = 0, txFreed = 0,
             txFreeBadVer = 0, txLostFree = 0, txFailed = 0;
    uint32_t rxPackets = 0, rxBad = 0, rxPartial = 0, rxTrans = 0, rxNonSnap = 0, rxProtected = 0,
             rxOwn = 0, rxDropped = 0;
    // translated (802.3) frames: subframes of one A-MSDU wait here, linked by nextpkt, until the last one
    mbuf_t amsduHead = nullptr, amsduTail = nullptr;
    int amsduTid = -1, amsduPnSlot = -1;
    uint16_t amsduSeq = 0;
    uint64_t amsduPn = 0;
    uint32_t amsduAt = 0, amsduCount = 0;
    uint32_t rxTransOk = 0, rxTransUndec = 0, rxTransAmsdu = 0, rxTransNoG4 = 0, rxTransLast = 0;
    uint32_t deauths = 0, lastDeauth = 0, rejoins = 0, keepalives = 0;
    uint32_t rxTypes[32] = {};
    bool rxDropOn = false;                     // boot-arg mtkrxdrop=1: count and sample the frames rxFrame drops (AWDL phase 0)
    mtk_rxdrop rxDrop = {};
    uint32_t txInFlight = 0, txInFlightPeak = 0, txCapped = 0, txQueued = 0;
    bool w6Pass = false;

    // W8 HT/VHT: the AP's capabilities from its beacon, and what the association settled on
    bool htOn = true;                          // MtkHt in Info.plist
    uint8_t maxBw = 2;                         // MtkMaxBw: 0 = 20, 1 = 40, 2 = 80 MHz
    bool apHt = false, apVht = false, htActive = false, vhtActive = false;
    uint16_t apHtCap = 0;
    uint8_t apAmpdu = 0, apRxMcs[10] = {}, apHtOp = 0;
    uint32_t apVhtCap = 0;
    uint16_t apVhtRx = 0xffff, apVhtTx = 0xffff;
    uint8_t chBw = 0, chCenter = 0, apNss = 1;  // bw: 0 = 20, 1 = 40, 2 = 80 MHz (CMD_CBW_*)
    uint32_t addbaDeclined = 0, rxAmsdu = 0;

    // 0.6.1 TX diagnostics: sampled TX status (rate, power, tries) and TX-free attempt counts
    uint32_t txsRecords = 0, txsAckErr = 0, txsCountSum = 0, txsSampleSeq = 0;
    uint32_t txsMode[16] = {}, txsMcs[16] = {}, txsNss[4] = {}, txsBw[4] = {};
    int32_t txsPwrSum = 0;
    uint32_t txsLast[8] = {};
    uint32_t tfHeaders = 0, tfAttempts = 0, tfStatErr = 0;
    uint32_t tfStatByCode[4] = {}, tfStatOnAwdl = 0, tfStatOnCh6 = 0, tfStatOnInfra = 0, tfStatLastPair = 0;

    // W9 block ack
    bool rxBaOn = true, txBaOn = true;         // MtkRxBa / MtkTxBa in Info.plist
    bool powerOn = true;                       // MtkPower in Info.plist
    int clcResult = 0;
    MtkRxTid rxTid[8] = {};
    uint8_t txBaState = 0;                     // 0 none, 1 requested, 2 operational, 3 refused
    uint8_t txBaDialog = 0;
    uint16_t txBaSsn = 0, txBaWin = 0;
    uint32_t txBaNextTick = 0, txBaRequests = 0, baTxStatus = 0xffff, baLastRc = 0;
    uint32_t baRxSessions = 0, baTxSessions = 0, baDup = 0, baBuffered = 0, baTimeoutRelease = 0;
    uint32_t barRx = 0, delbaRx = 0;
    // block-ack action frames wait here for tick(): firmware commands never run inside the RX path
    struct BaEvt { uint8_t f[40]; uint32_t len; };
    BaEvt baQ[8];
    uint8_t baQHead = 0, baQTail = 0;
    uint32_t baQDropped = 0;
    uint32_t txInflightMax = 32;               // txCapNoBa, or txCapBa while a TX block-ack session is up
    uint32_t txCapBa = 128, txCapNoBa = 32;    // 0.11.3: settable live (kMtkUcTune); 0.11.2's 512 / 64 was slower
    uint32_t txsDelaySum = 0, txsLastSeq = 0, txsSeqSpan = 0;

    // AWDL Stage 2: over-the-air Action frame TX/RX and social-channel dwell
    void (*feRxAction)(void *ctx, const uint8_t sa[6], const uint8_t *body, uint32_t bodyLen,
                       uint8_t channel, int8_t rssi) = nullptr;
    void (*feRxAwdlData)(void *ctx, const uint8_t *ethFrame, uint32_t len) = nullptr;
    void (*feAwdlAfStatus)(void *ctx, const uint8_t peer[6], uint8_t status) = nullptr;
    bool awdlOn = false, awdlVifUp = false;
    uint8_t awdlMac[6] = {};
    uint8_t awdlSocialCh = 6;
    bool awdlRocActive = false, awdlRocAborting = false, awdlRocGrantSeen = false, awdlPromiscOn = false, awdlKeepPmForSwitch = false;
    bool awdlScanRunning = false;
    volatile bool awdlScanDone = false;
    uint32_t awdlScanEndAt = 0;
    volatile bool awdlRocGrant = false;
    uint8_t awdlRocCh = 0, awdlRocTok = 0, awdlRocGrantTok = 0, awdlRocStatus = 0xff, awdlDwellPhase = 0;
    uint8_t rocBand = 0xff;
    int awdlDevRc = 0, awdlBssRc = 0, awdlFltRc = 0, awdlAcqRc = 0, awdlAbRc = 0;
    uint8_t lastTimeoutCid = 0;
    uint8_t awdlPmState = 0;
    uint32_t awdlRocStartAt = 0, awdlRocEndAt = 0, awdlRocDwell = 96, awdlNextDwellAt = 0, awdlDataActiveUntil = 0, awdlUnicastActiveUntil = 0, lastInfraTrafficAt = 0, awdlPmAt = 0, awdlLast149RocTick = 0, awdlLastDataDrainTick = 0, awdlRtgUntil = 0, awdlLastHomeTick = 0;
    uint8_t awdlHostRtgCh[16] = {};
    bool awdlHostRtgHasCh(uint8_t ch) const {
        if (!ch || awdlRtgUntil == 0 || (int32_t)(awdlRtgUntil - ticks) <= 0) return false;
        for (uint8_t i = 0; i < 16; i++)
            if (awdlHostRtgCh[i] == ch) return true;
        return false;
    }
    struct AwdlTxItem { uint32_t queuedAt; uint16_t len; uint8_t ch; uint8_t f[1600]; };
    static const uint32_t kAwdlTxQ = 64;
    AwdlTxItem *awdlTxQ = nullptr;
    uint8_t awdlTxIdx[kAwdlTxQ] = {};
    uint8_t awdlTxFree[kAwdlTxQ] = {};
    uint8_t awdlTxFreeTop = 0;
    bool awdlTxQInited = false;
    uint8_t awdlTxHead = 0, awdlTxTail = 0;
    void awdlTxQReset() {
        for (uint32_t i = 0; i < kAwdlTxQ; i++) {
            awdlTxIdx[i] = (uint8_t)i;
            awdlTxFree[i] = (uint8_t)(kAwdlTxQ - 1u - i);
        }
        awdlTxFreeTop = (uint8_t)kAwdlTxQ;
        awdlTxHead = awdlTxTail = 0;
        awdlTxQInited = true;
    }
    int awdlTxQAlloc() {
        if (!awdlTxQInited) awdlTxQReset();
        return awdlTxFreeTop ? (int)awdlTxFree[--awdlTxFreeTop] : -1;
    }
    void awdlTxQRelease(uint8_t slot) {
        if (slot < kAwdlTxQ && awdlTxFreeTop < kAwdlTxQ) awdlTxFree[awdlTxFreeTop++] = slot;
    }
    static const uint32_t kAwdlDataTxQ = 1024;
    struct AwdlDataTxItem { uint32_t queuedAt; uint16_t len; uint8_t snap; uint8_t f[1514]; };
    AwdlDataTxItem *awdlDataTxQ = nullptr;
    uint16_t awdlDataTxIdx[kAwdlDataTxQ] = {};
    uint16_t awdlDataFree[kAwdlDataTxQ] = {};
    uint16_t awdlDataFreeTop = 0;
    bool awdlDataQInited = false;
    uint16_t awdlDataTxHead = 0, awdlDataTxTail = 0;
    void awdlDataQReset() {
        for (uint32_t i = 0; i < kAwdlDataTxQ; i++) {
            awdlDataTxIdx[i] = (uint16_t)i;
            awdlDataFree[i] = (uint16_t)(kAwdlDataTxQ - 1u - i);
        }
        awdlDataFreeTop = (uint16_t)kAwdlDataTxQ;
        awdlDataTxHead = awdlDataTxTail = 0;
        awdlDataQInited = true;
    }
    int awdlDataQAlloc() {
        if (!awdlDataQInited) awdlDataQReset();
        return awdlDataFreeTop ? (int)awdlDataFree[--awdlDataFreeTop] : -1;
    }
    void awdlDataQRelease(uint16_t slot) {
        if (slot < kAwdlDataTxQ && awdlDataFreeTop < kAwdlDataTxQ) awdlDataFree[awdlDataFreeTop++] = slot;
    }
    bool awdlDataStalled = false;
    uint16_t awdlData80211Seq = 0, awdlDataSeq = 0;
    uint32_t awdlDataRxCount = 0, awdlDataTxCount = 0, awdlDataTxDrop = 0, awdlDataRxDup = 0, awdlDataPayDup = 0;
    uint32_t awdlDataTxExpired = 0, awdlDataTxHeld = 0;
    uint32_t awdlRxProtDrop = 0, awdlRxOtherBss = 0, awdlRxBadLlc = 0, awdlRxLongPay = 0, awdlRxHtNon = 0;
    uint32_t awdlRxBadShort = 0, awdlRxBadSnap = 0, awdlRxBadType = 0;
    uint32_t awdlRxSnapOk = 0, awdlRxSnapFull = 0, awdlRxSnapShort = 0, awdlRxFragFrames = 0;
    uint8_t awdlRxCtxFlags = 0;
    char awdlBadLlcHex[128] = {}, awdlBadLlcBigHex[128] = {}, awdlSnapDiagHex[128] = {};
    uint32_t awdlLlwTxsCount = 0, awdlLlwTxsErr = 0, awdlLlwTxsLast[8] = {}, awdlLlwLastRxTick = 0, awdlLlwLastTxTick = 0;
    bool awdlLlwRecent(uint32_t windowMs) const {
        return (awdlLlwLastRxTick != 0 && (uint32_t)(ticks - awdlLlwLastRxTick) < windowMs) ||
               (awdlLlwLastTxTick != 0 && (uint32_t)(ticks - awdlLlwLastTxTick) < windowMs);
    }
    char awdlLlwTxWireHex[160] = {}, awdlLlwTxIpHex[160] = {};
    char awdlLlwRxWireHex[160] = {}, awdlLlwRxIpHex[160] = {};
    struct AwdlDupSlot { uint8_t sa[6]; uint8_t tid; uint8_t used; uint16_t sc; };
    static constexpr uint8_t kAwdlDupSlots = 16;
    AwdlDupSlot awdlDupCache[kAwdlDupSlots] = {};
    uint8_t awdlDupNext = 0;
    struct AwdlPayDupSlot { uint8_t sa[6]; uint16_t seq; uint16_t mlen; uint32_t hash; uint32_t ts; uint8_t used; };
    static constexpr uint8_t kAwdlPayDupSlots = 32;
    AwdlPayDupSlot awdlPayDupCache[kAwdlPayDupSlots] = {};
    uint8_t awdlPayDupNext = 0;
    bool awdlDevDirty = false;
    uint32_t awdlRxCount = 0, awdlTxCount = 0, awdlTxDrop = 0, awdlRocCount = 0, awdlActionRaw = 0, awdlRocGrants = 0;
    uint32_t awdlDataRx149 = 0, awdlDataRx153 = 0, awdlRoc149 = 0, awdlRoc153 = 0, awdlHomeEvicts = 0, awdlGrantAtTick = 0, awdlGrantMsSum = 0, awdlGrantMsMax = 0;
    uint32_t awdlRocRxFrames = 0;
    uint32_t mgmtSub[16] = {};
    char awdlLastActionHex[64] = {};
    char awdlGrantHex[64] = {};
    static constexpr uint8_t kAwdlMaxPeers = 14;
    static constexpr uint16_t kAwdlPeerBaseWcid = 2;   // wcids 2..15 (AP=1, AWDL_BMC=18, BMC=19)
    uint32_t awdlPeerGenSeq = 0;
    struct AwdlPeer {
        bool used, active, pendingAdd, pendingDel, pendingEvict, evictTxBa, evictTxBa7;
        uint32_t gen;
        uint8_t mac[6], evictMac[6];
        uint8_t ch;
        int8_t rssi;
        int staRc;
        uint16_t wcid;
        uint32_t lastSeen;
        uint32_t schedRxTick;
        uint32_t schedRxLocalUs;
        uint32_t schedPhyTxUs;
        uint32_t schedG2[4];
        uint16_t schedTxDownTu;
        uint16_t schedAwSeq;
        uint16_t schedRemAwTu;
        uint8_t schedPres;
        uint8_t schedType;
        uint8_t schedCh[16];
        uint8_t schedHtLen, schedVhtLen;
        uint8_t schedHt[24], schedVht[16];
        bool schedG2Valid;
        uint32_t lastRxCh149Tick, lastRxDataTick, lastRxHomeTick, lastRxPeerChTick;
        uint8_t lastRxPeerCh;
        bool pendingCap, capApplied, qosOn, txDataSeen, hasTxsSeq;
        uint8_t txBaState, txBaDialog, txBaReqs;
        uint16_t txBaSsn, txBaWin, lastTxsSeq;
        uint32_t txBaNextTick, txUcCount;
        bool txLlwSeen, hasLlwTxsSeq;
        uint8_t txBa7State, txBa7Dialog, txBa7Reqs;
        uint16_t txBa7Ssn, txBa7Win, lastLlwTxsSeq;
        uint32_t txBa7NextTick, txLlwCount;
    };
    AwdlPeer awdlPeers[kAwdlMaxPeers] = {};
    struct AwdlRxSlot { uint32_t at; uint16_t len; uint16_t seq; uint8_t amsdu; uint8_t used; uint8_t da[6]; uint8_t sa[6]; uint8_t data[1600]; };
    static constexpr int kAwdlRxBaSlots = 6;
    struct AwdlRxBaSession {
        AwdlRxSlot *buf = nullptr;
        uint8_t peer[6] = {};
        uint16_t wcid = 0, head = 0, size = 0, n = 0;
        uint32_t lastRxTick = 0;
        uint8_t tid = 0;
        bool active = false, started = false;
    };
    AwdlRxBaSession awdlRxBa[kAwdlRxBaSlots] = {};
    uint32_t awdlBaRxSessions = 0, awdlBaTxSessions = 0, awdlBaDup = 0, awdlBaBuf = 0, awdlBaTimeout = 0, awdlBarRx = 0, awdlDelbaRx = 0;
    uint8_t awdlTuneCh = 0, awdlTuneMode = 0, awdlTuneFlt = 4, awdlTuneTx = 7;
    uint32_t awdlTuneDwell = 96, awdlTuneCooldown = 40;
    // T1/T2: CONTROL vs DATA isolation & runtime single-knob switches (defaults == L0 BASELINE)
    uint32_t awdlCtrlViolation = 0;
    uint8_t awdlLevel = 6;            // 0=L0 BASELINE, 1..6 (0.15.10 fast connect + L6 + UNI_RA_FIXED_RATE)
    bool awdlAutoLevel = false;       // reserved for T4 watchdog
    uint8_t awdlDataRateMode = 2;     // 0=FW RA (baseline), 1=fixed rate idx, 2=RA with mask (TXD1_FIXED_RATE=0)
    uint8_t awdlDataFixedRate = 0;    // MT_TXD6_TX_RATE table idx when awdlDataRateMode==1
    uint16_t awdlDataOfdmMask = (uint16_t)(0xf0u << 6);    // 0=baseline (0xf0<<6), else STA_REC_RA supp_rate
    uint16_t awdlDataHtMcsMask = 0xffffu;   // 0=baseline peer ht[5..6], else HT mcs[0..1]
    uint8_t awdlDataBw = 2;           // 0=BW20, 1=BW40, 2=BW80 (ch 149 ROC stays 20MHz)
    uint8_t awdlDataNss = 2;          // 0=baseline, 1=1SS, 2=2SS
    uint8_t awdlDataSgi = 0;          // 0=baseline, 1=off, 2=allow
    uint8_t awdlDataLdpc = 0;         // 0=baseline, 1=off, 2=allow
    uint8_t awdlDataStbc = 0;         // 0=baseline, 1=off, 2=allow
    uint8_t awdlDataQos = 2;          // 0=baseline per-peer, 1=off (0x08), 2=on (0x88)
    uint8_t awdlDataTid = 0;          // 0..7
    uint8_t awdlDataRetries = 7;      // 1..15 (DATA only; CONTROL locked at 15)
    bool awdlDataRxBa = true;         // true=baseline
    uint16_t awdlDataRxBaWin = 0;     // 0=MTK_BA_WIN (64)
    uint8_t awdlDataRxBaToMs = 16;    // 0=REORDER_TIMEOUT_TICKS; 16ms bounds missed-MPDU stall without breaking A-MPDU BA
    bool awdlDataTxBa = true;         // TX block ack enabled for A-MPDU
    uint8_t awdlDataTxAgg = 64;       // 0=MTK_BA_WIN (64), else max TX BA window
    uint8_t awdlCtrlWarmupPkts = 8;   // first N unicast pkts per peer stay on CONTROL
    uint16_t awdlSlotGuardUs = 4000;  // T5: stop enqueueing before off-149 slot end (0=legacy 3000/6000)
    uint8_t awdlNearEndCap = 6;       // T5: enable linear slot-time in-flight pacing near slot end (0=uncapped)
    bool awdlRaResetOnWin = false;    // T6: refresh STA_REC RA on new ch149 AW after silence
    uint8_t awdlAutoMaxLevel = 4;     // T4: highest auto-upgrade target level (default L4)
    uint16_t awdlRocDwellCapMs = 320; // 0=legacy 128ms sync span cap, >0=max contiguous 149 ROC dwell
    uint8_t awdlRocTxGuardMs = 12;    // 0=legacy 4ms/12ms abort wait, >0=early stop + drain guard before ROC abort
    bool awdlForceBaOnFixed = false;  // T2/exp: allow BA_DISABLE=0 on fixed-rate AWDL unicast DATA when status==false
    bool awdlRocBwEn = false;         // 1=apply awdlDataBw (40/80MHz) in UNI_ROC_ACQUIRE on non-149 5G channels; 0=20MHz ROC
    uint8_t awdlStaConnMode = 0;      // 0=IBSS_ADHOC (baseline), 1=STA_REC INFRA_AP+aid, 2=BSS+STA INFRA
    uint8_t awdlTxInflightCap = 32;   // 140: max txInFlight for AWDL DATA (default 32 keeps ROC abort clean)
    bool awdlSeqZero = true;          // 141: leave 802.11 seq 0 like en1 txFrame
    uint16_t awdlBeTxop = 94;         // 142: AC_BE TXOP limit (32us units) on AWDL_BSS_IDX
    uint8_t awdlRaFixed = 2;          // 143: 0=off/auto, 1=STA_REC_RA_UPDATE(FIXED), 2=UNI_RA_FIXED_RATE, 3=FIXED_MCS
    bool awdlRaFixedDirty = false;
    int16_t awdlRaFixedRc = 0;
    bool awdlFollowPeerCh = true;     // 144: follow peer schedCh across home/149/RTG channels for low-latency AWDL
    bool awdlCongestGuard = true;     // 146: adaptive congestion guard (release fixed MCS8, raise retries & slot guard)
    bool awdlCongestActive = false;
    uint8_t awdlCongestBadWins = 0, awdlCongestCleanWins = 0;
    uint32_t awdlCongestCount = 0, awdlCongestUntil = 0;
    uint32_t awdlWdLastFail = 0, awdlWdLastTxTo = 0;
    uint8_t awdlEffRaFixed() const {
        return (awdlCongestActive && awdlRaFixed == 2u && awdlDataFixedRate == 0u) ? 0u : awdlRaFixed;
    }
    uint8_t awdlEffDataRetries() const {
        uint8_t base = awdlDataRetries ? awdlDataRetries : 15u;
        return (awdlCongestActive && base < 14u) ? 14u : base;
    }
    uint32_t awdlEffSlotGuardUs() const {
        uint32_t base = awdlSlotGuardUs;
        return (awdlCongestActive && base > 0u && base < 6500u) ? 6500u : base;
    }
    // T4/T5/T7 telemetry & watchdog state
    uint16_t awdlTxsHistMask = 0;
    uint8_t awdlTxsHistIdx = 0, awdlTxsHistCount = 0;
    uint32_t awdlFallbackCount = 0, awdlLastFallbackTick = 0, awdlHoldL1Until = 0;
    uint32_t awdlWdNextTick = 0, awdlWdLastDataTx = 0, awdlWdLastTfErr = 0, awdlWdLastBaTo = 0;
    uint32_t awdlWdLastSyncHits = 0, awdlWdLastSyncSamples = 0, awdlLastDataRxTick = 0;
    uint32_t awdlBaToRing[4] = {};
    uint8_t awdlBaToIdx = 0, awdlCleanWindows = 0;
    char awdlLastLevelReason[32] = "init";
    uint32_t awdlTxTimeoutCount = 0, awdlTxFailTotal = 0, awdlErrOn149 = 0, awdlErrOff149 = 0;
    uint32_t awdlErrRocOff = 0, awdlErrPeerOff = 0, awdlErrLateEnq = 0, awdlErrMid149 = 0, awdlErrHome = 0, awdlErrOther = 0;
    char awdlLastErrAttr[128] = {};
    uint32_t awdlLvlTxOk[7] = {}, awdlLvlTxFail[7] = {};
    bool awdlLastSlotGated = false;
    uint32_t awdlTxsCount = 0, awdlTxsAckErr = 0, awdlTxsLast[8] = {};
    uint32_t awdlDataTxsCount = 0, awdlDataTxsAckErr = 0, awdlDataTxsLast[8] = {}, awdlDataTxsCountSum = 0;
    uint32_t awdlUcTxsCount = 0, awdlUcTxsAckErr = 0, awdlUcTxsCountSum = 0, awdlUcTxsLast[8] = {};
    uint32_t awdlUcTxsMode[16] = {}, awdlUcTxsMcs[16] = {}, awdlUcTxsNss[4] = {}, awdlUcTxsBw[4] = {};
    char awdlLastTxHex[96] = {};
    char awdlVendorHex[96] = {};
    char awdlLastSub13[128] = {};
    char awdlRocBadHex[96] = {};
    bool awdlSnifferOn = false;
    int awdlSnifRc = 0;
    uint32_t awdlRfcr1 = 0, awdlRawSig = 0, awdlRocTrans = 0;
    char awdlRawSigHex[96] = {};
    char awdlLastNonBa13[128] = {};
    char awdlLastTransHex[96] = {};
    char awdlLastDataHex[96] = {};
    uint32_t awdlSyncPredSamples = 0, awdlSyncPredHits = 0, awdlSyncPredMiss = 0;
    int32_t awdlSyncJitterSumUs = 0, awdlSyncJitterMaxUs = 0;
    bool awdlG2OffsetValid = false;
    uint32_t awdlG2OffsetUs = 0;
    uint32_t awdlG2WindowMin = 0, awdlG2WindowCnt = 0;
    uint32_t awdlSyncAlignWaits = 0, awdlSyncAlignUntil = 0;
    bool awdlSyncAlignForData = false;
    uint8_t awdlSyncConsecAlign = 0;
    char awdlTxsRawHex[160] = {};
    char awdlPeerRxHex[192] = {};
    char awdlTcpTraceHex[1024] = {};
    char awdlHexDump[768] = {};
};

#endif
