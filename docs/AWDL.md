# AWDL & AirDrop (`awdl0`) on MediaTek MT7925

**English** | [简体中文](AWDL.zh-CN.md)

Experimental Apple Wireless Direct Link (`awdl0`) and bidirectional AirDrop support alongside active infrastructure Wi-Fi (`en1`) on macOS Tahoe 26 (`25G332`, gated at compile time by `MTK_HAS_AWDL=1` and disabled at runtime unless `mtkawdl=1` is passed in `boot-args`).

When `mtkawdl=1` is not set (or on ABIs without AWDL headers such as `24H32`, `25G241`, and `25G416`), the controller stays on `core ops v6`, no `awdl0` interface or AWDL queues (`awdlTxQ`, `awdlDataTxQ`, `awdlRxReorderBuf`) are allocated, and normal Wi-Fi joins and scans do not run AWDL ROC. Core changes that still apply with AWDL off: Connac3 16-byte header / 48-byte stride `PKT_TYPE_TXS` parsing (pending rebase once #20 or #29 lands), `stop()` / `quiesce()` shutdown guards (`stopping` and `fwDead` in `stop()`, `systemWillShutdown()`, and `txSend()`), carrying `rocBand` into `BSS_INFO` on MT7925, and the remaining AWDL control fields in `WTLWireless`.

## Opt-in Boot-arg & Scope

- Add `mtkawdl=1` to `boot-args` alongside `mtkfe=native mtknativeif=1` to expose AWDL capabilities (`awdl=1`) and allow `wifip2pd` / `IO80211AWDLPeerManager` to create `awdl0` (`role 6`).
- Current `IO80211VirtualInterface` / `IO80211AWDLProtocol` headers cover macOS `25G332` (`abi/25G332/`). Builds targeting `24H32`, `25G241`, or `25G416` compile cleanly with `MTK_HAS_AWDL=0` and keep request-slot stubs.
- Sidecar and Continuity Camera are untested.
- **Bluetooth LE advertising prerequisite (`iOS -> Mac` discovery on macOS 26 Tahoe)**: `WTLWireless` (`mtkawdl=1`) provides the Wi-Fi / `awdl0` transport (which already enables `Mac -> iOS` AirDrop). For iPhone/iPad to discover the Mac over BLE (`iOS -> Mac` AirDrop) on MT7925 (`THIRD_PARTY_DONGLE`, chipset `0`), macOS 26 `bluetoothd` also requires [`BtLeDlFix.kext`](https://github.com/thanhnndev/mt7925-macos/tree/main/kexts/BtLeDlFix) (`v1.4.0+`, BSD-3-Clause-Clear) alongside `BlueToolFixup.kext` and `WTLLegionBtFix` (`LegionBtFix.kext`) so `bluetoothd` enables BT 5.0 Extended Advertising Sets instead of stalling in `Server.LE.Advertise: Stack is not ready`.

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
