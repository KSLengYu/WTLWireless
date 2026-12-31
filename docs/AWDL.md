# AWDL, AirDrop, Sidecar & Watch Auto Unlock (`awdl0` / `llw0`) on MediaTek MT7925

**English** | [简体中文](AWDL.zh-CN.md)

Experimental Apple Wireless Direct Link (`awdl0`) and low-latency Wi-Fi (`llw0`) support alongside active infrastructure Wi-Fi (`en1`) on macOS Tahoe 26 (`25G332` / `25G342`, gated at compile time by `MTK_HAS_AWDL=1` and disabled at runtime unless `mtkawdl=1` is passed in `boot-args`). It covers bidirectional AirDrop, Apple Watch Auto Unlock, Sidecar, Instant Hotspot, and Continuity Camera.

When `mtkawdl=1` is not set (or on ABIs without AWDL headers such as `24H32`, `25G241`, and `25G416`), the controller stays on `core ops v6`, no `awdl0` / `llw0` interface or AWDL queues (`awdlTxQ`, `awdlDataTxQ`, `awdlRxBa[].buf`) are allocated, and normal Wi-Fi joins and scans do not run AWDL ROC. Core changes that still apply with AWDL off: MT7925 device-side ASPM off by default (`mtkaspm=1` keeps it on), Connac3 16-byte header / 48-byte stride `PKT_TYPE_TXS` parsing, `stop()` / `quiesce()` shutdown guards, carrying `rocBand` into `BSS_INFO` on MT7925, and the remaining AWDL control fields in `WTLWireless`.

Deep-idle off-home ROC pacing (`380/460 ms` cooldown after 10 s without AWDL/LLW traffic, `1 s` backoff on `UNI_ROC` timeout `-12`) and the PR 17 review backport are host/build verified only and not yet hardware-tested.

## Opt-in Boot-arg & Scope

- Add `mtkawdl=1` alongside `mtkfe=native mtknativeif=1` in `boot-args` to expose AWDL (`awdl0`, `role 6`) and LLW (`llw0`).
- Optional boot-args: `mtkranging=0` disables Apple Watch ranging/Auto Unlock; `mtkrangingrssi=<dBm>` sets the RSSI gate (default `-60`); `mtkaspm=1` keeps PCIe ASPM enabled on MT7925/MT7927 (default off, `mtkaspm=0` disables it).
- On macOS Tahoe, pair with `BtLeDlFix.kext` / `BtRpaFix` for iOS-to-Mac BLE discovery (`sharingd` `Found BLE device`).
- Current `IO80211VirtualInterface` / `IO80211AWDLProtocol` headers target `25G332` (`25G342` uses the same kernel ABI). Builds targeting `24H32`, `25G241`, or `25G416` compile with `MTK_HAS_AWDL=0` and keep request-slot stubs.
- Feature status and limits on MT7925 (`25G342`):
  - AirDrop (`awdl0`): bidirectional, 80 MHz on home/non-149 data, passive and broadcast ch 149 slot alignment plus a 20 s associated-AWDL full-scan cache (`43a0df7`, `82bcbbe`, `e7bbc8f`). On ch 153 with iPhone Wi-Fi OFF: `0.60–1.80 s` warm, `2.68 s` cold after 37 s idle (`1.18–1.48 s` warm reported on ch 161).
  - Apple Watch Auto Unlock: ch 6 Assisted Discovery, RSSI-gated ranging (`0xf1`/`0xf2`/`0xf3`), and `AWDL_DATA_PATH_STATE_TLV` (`0x0c`) `Rangeable` + `Ranging Discovery` patching (`e4c995d`). `1.86–3.86 s` total (`553–1111 ms` ranging), including unassociated `I:0` wakeups.
  - Sidecar (`llw0`): `WTLWirelessLlwIf` + TID 7 TX BA + stream channel isolation (`dbeacef`), expanded Skywalk pool/TX queues (`3fc9f12`, co-authored by [Game-5040](https://github.com/Game-5040): `kPoolPackets 256->2048`, `kTxCapacity 128->512`, `kTxBatch 32->64`, `kTxPending 256->512`), and adaptive congestion guard + off-149 home TX attribution (`e4e8e01`, `tune 146`, locally verified only and not isolated-verified in real dense environments; 32 ms off-home `txGuard 12->6 ms`). In a 20 s high-detail burst A/B test on Legion, `256/128` lost `5,960` packets (`58` FIR, `8.46%` peak 5 s PLR, `43.54 Mbps`, `10.68 ms` encode, `43.4 fps`) vs `2048/512` at `0` lost (`0` FIR, `0.00%` PLR, `18.65 Mbps`, `5.09 ms` encode, air `L6 = 37,927/0`). Holds `60 Mbps` `RemoteBWE` and `0%` PLR on a ch 149 AP; on a ch 153 AP it measures `0.00%` PLR and `24-54 Mbps` `RemoteBWE` with `18-22 ms` RTT jitter every 128 ms when the iPad hops to ch 149; on noisy or 50%-hop ch 161 APs (or during fast window dragging) it can still stutter (not confirmed fixed).
  - Instant Hotspot: Tahoe directed active scan (picks the first non-empty SSID from a multi-SSID request) plus the 13-byte Apple Device IE (`00:17:f2:0b`, `9558b3b`).
  - Continuity Camera: connects; video quality is still rough.

## Four-Layer Architecture

| Layer | Implementation |
|---|---|
| **1. Native Protocol & Skywalk (`src/native/`)** | Opt-in (`mtkawdl=1`) capability bits + allow-listed AWDL ioctls; creates `WTLWirelessAwdlIf` (`IO80211AWDLProtocol` / `IO80211VirtualInterface`, `role 6` -> `awdl0`) and dedicated Skywalk pool/queues (`abi/25G332/`), handling `490..557` AWDL request handlers (`AWDL_SYNC_*`, `AWDL_ELECTION_*`, `AWDL_OOB_REQUEST`, `AWDL_PEER_TRAFFIC_REGISTRATION`, etc.). |
| **2. Core Ops & Firmware VIF (`src/core/MtkCoreApi.h`)** | Adds `mtk_core_ops_v7` (AWDL state, Action TX/RX, channel dwell) and `mtk_core_ops_v8` (802.11 Data TX/RX), brings up a dedicated AWDL virtual interface (`AWDL_OM_IDX`), and dynamically tracks/reclaims per-peer `STA_REC` entries plus `AWDL_BMC_WCID`. |
| **3. Single-Radio Time-Slicing & Peer Sync (`MtkNet.cpp`)** | Cycles the shared MT7925 radio between the home AP channel (`en1` with `sendNullPm(true)` protection) and AWDL social channels (`ch 149` / `ch 6`) via `UNI_ROC` (`UNI_ROC_ACQUIRE` / `UNI_ROC_ABORT`), deferring background scans during active transfers; decodes peer `0x04` Sync Parameters TLVs + hardware G2 clocks (`rxd1`) to align TX onto peer `ch 149` slots; caps handshake alignment waits at `35 ms` (`220 ms` idle), limits multicast hold (`65 ms`), prioritizes active `ch 149` peers, expires stale Action frames (`> 1200 ms`), and unifies TXS slot attribution (`fillAwdlTxsSlotMeta`). |
| **4. 802.11 Framing, Block Ack & HW TX A-MPDU (`MtkBa.cpp`, `MtkJoin.cpp`)** | Encapsulates/decapsulates Apple `0x0403` LLC/SNAP frames (including A-MSDU RX unpacking and duplicate suppression); runs AWDL TID 0 `ADDBA`/`DELBA`, RX reorder, and HW TX aggregation up to 64 frames; fixes peer TX rate at VHT 2SS MCS8 (`20 MHz`, SGI, LDPC) via `UNI_CMD_RA` (`UNI_RA_FIXED_RATE 0x000f`) while keeping `TXD1_FIXED_RATE=0` so MT7925 hardware performs real TX A-MPDU bursts (`TXOP=94`). |

```text
macOS sharingd / mDNSResponder / wifip2pd
        |  AWDL control ioctls + Skywalk Ethernet/Action frames (awdl0)
        v
WTLWirelessAwdlIf (WTLWirelessNative.kext, when mtkawdl=1)
        |  PSF/MIF Action frames + 802.11 Ethernet bridge via mtk_core_ops_v8
        v
WTLWireless Core (MtkNet.cpp / MtkBa.cpp / MtkJoin.cpp)
  |- Radio Arbiter : UNI_ROC cycles between home AP (en1 + Null-PM) & ch 149 / ch 6
  |- Peer Sync     : Decodes peer 0x04 TLV + G2 clock -> aligns TX to peer ch 149 slots
  |- Fast Connect  : Caps handshake off-channel wait at 35 ms; prioritizes live ch 149 peers
  '- HW Data Path  : Apple 0x0403 LLC wrap + TID 0 BA + UNI_RA_FIXED_RATE (VHT 2SS MCS8)
                     with TXD1_FIXED_RATE=0 -> MT7925 HW TX A-MPDU burst
```

## Measured AirDrop Performance (Lenovo Legion 5 Pro 16" MT7925, macOS `25G332` <-> iPhone)

All tests carried ~35–37 MB transfers with `0 retransmitted bytes` while `en1` stayed online (`MtkState = W6 pass`):

| Scenario | Direction | Connect / QUIC | Transfer Time | Effective Speed |
|---|---|---|---|---|
| Companion Mac Wi-Fi OFF (`~100%` `ch 149` duty) | `iPhone -> Legion` | QUIC `13.0 ms` | `3.26 s` | `10.99 MB/s` |
| Companion Mac Wi-Fi OFF (`~100%` `ch 149` duty) | `Legion -> iPhone` | QUIC `26.1 ms` (`1.02 s` total) | `3.41 s` | `10.95 MB/s` |
| Only iPhone Wi-Fi disconnected (nearby Apple peers active on `153/36/44`) | `iPhone -> Legion` / `Legion -> iPhone` | `16.4–273 ms` | `5.89 s` / `5.17 s` | `6.07 MB/s` RX / `6.90 MB/s` TX |
| Separate Wi-Fi channels (`ch 153` + `ch 36`, `50%` duty) | `iPhone -> Legion` | QUIC `24.4 ms` (`1 ms` HELLO) | `8.75 s` | `4.09 MB/s` |
| Same `ch 36` Wi-Fi (`25%` RealTimeGroup duty) | `iPhone -> Legion` | `29–426 ms` | `20.90–21.53 s` | `1.66–1.75 MB/s` |

### Why Nearby Apple Devices Affect Speed

1. **RealTimeGroup (`25%`) & Duty Cycle (`25%` / `50%` / `~100%`)**: When another nearby Apple device (such as a second Mac on the same iCloud account) is connected to the same AP channel (`ch 36`), Apple shifts AWDL into `25%` RealTimeGroup scheduling (`4/16` slots on `ch 149`), capping physical throughput near `~1.7 MB/s`. Separating AP channels (`ch 153` vs `ch 36`) yields `50%` duty (`~4.1 MB/s`), and turning off nearby Apple peers' Wi-Fi unlocks `~100%` `ch 149` duty (`~11 MB/s`).
2. **Physical Link Cap (`ch 149` / `20 MHz` VHT 2SS MCS8)**: Data transfers use `20 MHz` on social channel `ch 149` (`~11 MB/s` after protocol + `en1` Null-PM keepalive overhead).

## Recent Changes

- `3fc9f12` (co-authored by [Game-5040](https://github.com/Game-5040)): Expanded `WTLWirelessLlwIf` Skywalk packet pool and TX queues (`kPoolPackets 256->2048`, `kTxCapacity 128->512`, `kTxBatch 32->64`, `kTxPending 256->512`) and replaced hardcoded `256` pending limits with `kTxPending` to prevent silent pre-driver drops on Sidecar IDR keyframes (20 s A/B: `5,960 -> 0` lost, `58 -> 0` FIR, `8.46% -> 0.00%` peak 5 s PLR, `10.68 -> 5.09 ms` encode, `43.4 fps` burst drop eliminated, air `L6 = 37,927/0`).
- `e4e8e01`: Added adaptive congestion guard (`tune 146`, releases fixed MCS8 and raises retries to `14` and slot guard to `6500 us` under congestion; locally verified only, not isolated-verified in real dense environments), fixed off-149 home TX failure attribution (`awdlErrHome`, `awdlTxFailTotal`), and lowered 32 ms off-home window `txGuard` from `12 ms` to `6 ms`.
- `e4c995d`: Fixed Watch Auto Unlock `Code=137` timeouts on `I:0` wakeups by patching `AWDL_DATA_PATH_STATE_TLV` (`0x0c`) instead of `0x06`, parsing optional fields before `extflags` (`0x0002` Ranging Discovery), and enabling ch 6 patching during Assisted Discovery.
- `e7bbc8f`: Shortened associated-AWDL full-scan dwell (`25/45 ms` vs `60/120 ms`) and served matching scans from cache for 20 s (`1.4–9.9 ms` `airportd` response, `0` new full scans over 4.5 min).
- `82bcbbe`: Extended off-home ch 149 alignment and gating to broadcast PSF/MIF and multicast mDNS with peak-slot lookahead (`maxPeakWaitUs`).
- `43a0df7`: Enabled passive off-home ch 149 ROC slot alignment (`awdlBestSyncCh149()`) and cancelled active full scans when AWDL TX starts.
- `dbeacef`: Isolated Sidecar `llw0` stream channels and fixed cross-Wi-Fi AirDrop on ch 149 APs.
- `53911c3`: Served directed full-channel scans from cache while Sidecar or AWDL streams are active.
- `9558b3b`: Fixed cold-boot `wifip2pd` race (`getAssocState`), boosted AirDrop 80 MHz pipelining, and added Instant Hotspot directed probing + 13-byte Apple Device IE.
- `df5d07d`: Added Apple Watch Auto Unlock ranging ioctls (`0xf1`–`0xf3`) and ch 6 scan cancellation (`3.91 s` unlock).
