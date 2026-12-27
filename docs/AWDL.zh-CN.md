# MediaTek MT7925 上的原生 AWDL 与隔空投送（`awdl0`）

[English](AWDL.md) | **简体中文**

在保持 `en1` 主网正常连接与上网的前提下，为运行 macOS Tahoe 26（`25G332`）的 MediaTek MT7925 提供原生 `awdl0` 接口与高速双向隔空投送（AirDrop）实验性支持（编译期由 `MTK_HAS_AWDL` 控制，运行期**默认关闭**，需在 `boot-args` 中传入 `mtkawdl=1` 启用）。

未传入 `mtkawdl=1` 或构建于不含 AWDL 头文件的 ABI（如 `24H32`、`25G241`、`25G416`）时，驱动保持 `core ops v6`，不创建 `awdl0`，也不分配 AWDL 队列（`awdlTxQ`、`awdlDataTxQ`、`awdlRxReorderBuf`），常规入网与扫描不会触发 AWDL ROC。关闭 AWDL 时仍会生效的核心改动包括：Connac3 `PKT_TYPE_TXS` 16 字节头 / 48 字节步长解析（待 #20 或 #29 合入后 rebase 去除）、`stop()` / `quiesce()` 关机保护（`stop()`、`systemWillShutdown()`、`txSend()` 中的 `stopping` / `fwDead` 检查）、MT7925 将 `rocBand` 写入 `BSS_INFO`，以及 `WTLWireless` 中其余 AWDL 控制字段。

## 启用方式与适用范围

- 在原有 `boot-args`（`mtkfe=native mtknativeif=1`）基础上追加 **`mtkawdl=1`**，才会暴露 AWDL 能力并由 `wifip2pd` / `IO80211AWDLPeerManager` 按需创建 `awdl0`（`role 6`）。
- 当前 `IO80211VirtualInterface` / `IO80211AWDLProtocol` 接口定义适配 `25G332`（[abi/25G332/](../abi/25G332)）；针对 `24H32`、`25G241`、`25G416` 构建时自动以 `MTK_HAS_AWDL=0` 编译，不影响原有功能。
- Sidecar（随航）与 Continuity Camera（连续互通相机）尚未实测。
- **macOS 26 Tahoe 下双向发现（`iOS -> Mac`）的蓝牙前置条件**：`WTLWireless`（`mtkawdl=1`）负责 Wi-Fi / `awdl0` 数据通道（已可完成 `Mac -> iOS` 发送）。若需让 iPhone / iPad 通过 BLE 发现本机（`iOS -> Mac` 隔空投送），除 `BlueToolFixup.kext` 与 `WTLLegionBtFix`（`LegionBtFix.kext`）外，还需加载 [`BtLeDlFix.kext`](https://github.com/thanhnndev/mt7925-macos/tree/main/kexts/BtLeDlFix)（`v1.4.0+`，BSD-3-Clause-Clear），以让 macOS 26 的 `bluetoothd` 为第三方蓝牙芯片（MT7925 / `THIRD_PARTY_DONGLE`）启用 BT 5.0 Extended Advertising Sets，避免广播栈卡在 `Server.LE.Advertise: Stack is not ready`。

## 核心四层架构

| 模块层级 | 实现机制 |
| :--- | :--- |
| **1. 原生协议与 Skywalk 接口 (`src/native/`)** | 仅在 `mtkawdl=1`（且 `MTK_HAS_AWDL=1`）时对外声明 AWDL 能力；响应 macOS `role 6` 创建 `WTLWirelessAwdlIf`（`IO80211AWDLProtocol` / `IO80211VirtualInterface`，`awdl0`）与独立 Skywalk 收发队列，实现 `490..557` 槽位全部 AWDL 请求。 |
| **2. Core Ops 与固件虚拟接口 (`src/core/MtkCoreApi.h`)** | 新增 `mtk_core_ops_v7`（AWDL 状态、Action 收发与驻留）及 `mtk_core_ops_v8`（802.11 Data 收发）；在固件侧拉起专用 `AWDL_OM_IDX` 虚拟接口，随周边 Apple 设备动态分配/回收逐对端 `STA_REC` 与广播 `AWDL_BMC_WCID`。 |
| **3. 单射频多信道共存与快速建联 (`MtkNet.cpp`)** | 通过 `UNI_ROC`（`UNI_ROC_ACQUIRE` / `UNI_ROC_ABORT`）在主网 `en1`（离网前发送 `sendNullPm(true)` 省电帧）与 AWDL 社交信道（`ch 149` / `ch 6`）间按毫秒级切换，大流量传输期间延迟后台扫描；解析对端 `0x04` Sync TLV 与硬件 G2 时钟（`rxd1`）对齐对端 `ch 149` 窗口；握手期将切道盲等上限压到 `35 ms`（空闲 `220 ms`），多播保持 `65 ms`，优先直连在线对端、淘汰过期 Action 帧（`> 1200 ms`），并统一 TXS 时隙归因（`fillAwdlTxsSlotMeta`）。 |
| **4. 802.11 封装、Block Ack 与硬件 TX 聚合 (`MtkBa.cpp`, `MtkJoin.cpp`)** | 封装/解封装 Apple `0x0403` LLC/SNAP 数据帧（支持 A-MSDU 接收拆包与去重缓存）；协商 TID 0 `ADDBA`/`DELBA`、RX 重排与最多 `64` 帧硬件 TX 聚合；通过 `UNI_CMD_RA`（`UNI_RA_FIXED_RATE 0x000f`）锁定 VHT 2SS MCS8（`20 MHz` + SGI + LDPC），保持 `TXD1_FIXED_RATE=0` 触发 MT7925 **硬件 TX A-MPDU 突发聚合**（`TXOP=94`）。 |

```text
macOS 上层服务 (sharingd / mDNSResponder / wifip2pd)
        │  AWDL 控制 ioctl + Skywalk 以太网/Action 帧 (awdl0)
        ▼
WTLWirelessAwdlIf (WTLWirelessNative.kext，仅 mtkawdl=1 时启用)
        │  PSF/MIF 同步管理帧 + 802.11 数据桥接 (mtk_core_ops_v8)
        ▼
WTLWireless 核心驱动 (MtkNet.cpp / MtkBa.cpp / MtkJoin.cpp)
  ├─ 射频仲裁   : UNI_ROC 在主网 (en1 + Null-PM) 与 ch 149 / ch 6 间毫秒级切换
  ├─ 时隙同步   : 解析对端 0x04 TLV 与 G2 时钟 -> 数据帧对齐对端 ch 149 窗口发送
  ├─ 极速建联   : 握手切道对齐上限 35 ms，多播最长保持 65 ms，优先直连活跃对端
  └─ 硬件通路   : Apple 0x0403 LLC 封装 + TID 0 BA + UNI_RA_FIXED_RATE (VHT 2SS MCS8)
                  保持 TXD1_FIXED_RATE=0 -> 触发 MT7925 硬件 TX A-MPDU 突发发送
```

## 实测隔空投送速度（Lenovo Legion 5 Pro 16" MT7925 <-> iPhone）

测试平台：macOS `25G332`，测试文件约 `35–37 MB`，所有场景下 **`retransmitted bytes = 0`（零重传）且主网 `en1` 保持正常联通（`MtkState = W6 pass`）**：

| 测试场景 | 传输方向 | 建联 / QUIC 耗时 | 传输耗时 | 有效速率 |
| :--- | :--- | :--- | :--- | :--- |
| 关掉旁路同账号 Mac Wi-Fi（`~100%` 满占空） | `iPhone -> Legion` | QUIC `13.0 ms` | **`3.26 s`** | **`10.99 MB/s`** |
| 关掉旁路同账号 Mac Wi-Fi（`~100%` 满占空） | `Legion -> iPhone` | QUIC `26.1 ms`（总建联 `1.02 s`） | **`3.41 s`** | **`10.95 MB/s`** |
| 非全完美条件：仅断开 iPhone Wi-Fi（周边 Apple 设备仍占 `153/36/44` 槽） | `iPhone -> Legion` / `Legion -> iPhone` | `16.4–273 ms` | `5.89 s` / `5.17 s` | **`6.07 MB/s`** 收 / **`6.90 MB/s`** 发 |
| 手机与旁路 Mac 分连不同信道（`ch 153` + `ch 36`，`50%` 占空） | `iPhone -> Legion` | QUIC `24.4 ms`（`1 ms` HELLO） | **`8.75 s`** | **`4.09 MB/s`** |
| 手机与旁路 Mac 同连 `ch 36` Wi-Fi（`25%` RealTimeGroup） | `iPhone -> Legion` | `29–426 ms` | **`20.90–21.53 s`** | **`1.66–1.75 MB/s`** |

### 影响速度的环境因素

1. **旁路 Apple 设备与 `RealTimeGroup`（`25% / 50% / ~100%` 时隙占空）**：周边存在开着 Wi-Fi 的旁路 Apple 设备且与 iPhone 同在同一个路由器信道（例如 `ch 36`）时，系统会进入 `25%` RealTimeGroup 协同模式（16 槽中仅 4 槽在 `ch 149`），速率受限于物理占空在 `~1.7 MB/s`；分开信道升至 `50%` 占空（`~4.1 MB/s`）；关闭旁路 Apple 设备 Wi-Fi 后才释放近 `100%` `ch 149` 窗口达到 `~11 MB/s`。
2. **物理带宽上限（`ch 149` / `20 MHz` VHT 2SS MCS8）**：`~11 MB/s` 已接近 `20 MHz` VHT 2SS MCS8 扣除协议头与 `en1` 主网切频保活开销后的实际峰值。
