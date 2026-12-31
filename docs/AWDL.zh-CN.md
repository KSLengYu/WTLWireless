# MediaTek MT7925 上的原生 AWDL、随航与手表解锁（`awdl0` / `llw0`）

[English](AWDL.md) | **简体中文**

在保持 `en1` 主网连接的前提下，为运行 macOS Tahoe 26（`25G332` / `25G342`）的 MediaTek MT7925 提供原生 `awdl0` 和低延迟 `llw0` 接口实验性支持（编译期由 `MTK_HAS_AWDL` 控制，运行期默认关闭，需在 `boot-args` 中传入 `mtkawdl=1` 开启），覆盖双向隔空投送、Apple Watch 解锁、随航、个人热点和连续互通相机。

未传入 `mtkawdl=1` 或构建于不含 AWDL 头文件的 ABI（如 `24H32`、`25G241`、`25G416`）时，驱动保持 `core ops v6`，不创建 `awdl0` / `llw0`，也不分配 AWDL 队列（`awdlTxQ`、`awdlDataTxQ`、`awdlRxBa[].buf`），常规入网与扫描不会触发 AWDL ROC。关闭 AWDL 时仍会生效的核心改动包括：MT7925 默认关闭设备侧 PCIe ASPM（`mtkaspm=1` 保留开启）、Connac3 `PKT_TYPE_TXS` 16 字节头 / 48 字节步长解析、`stop()` / `quiesce()` 关机保护、MT7925 将 `rocBand` 写入 `BSS_INFO`，以及 `WTLWireless` 中其余 AWDL 控制字段。

非 149 主信道深度空闲 ROC 降频（无 AWDL/LLW 流量 10 s 后冷却 `380/460 ms`、`UNI_ROC` 超时 `-12` 后退避 `1 s`）及 PR 17 审查回移目前仅通过主机测试与编译校验，尚未在实机复测。

## 启用方式与适用范围

- 在原有 `boot-args`（`mtkfe=native mtknativeif=1`）基础上追加 `mtkawdl=1`，才会暴露 AWDL 能力并创建 `awdl0`（`role 6`）与 `llw0`。
- 可选启动参数：`mtkranging=0` 关闭 Apple Watch 解锁测距；`mtkrangingrssi=<dBm>` 调整 RSSI 门限（默认 `-60`）；`mtkaspm=1` 在 MT7925/MT7927 上保留 PCIe ASPM 开启（默认关闭，`mtkaspm=0` 强制关闭）。
- 在 macOS Tahoe 上需配合 `BtLeDlFix.kext` / `BtRpaFix`，iOS -> Mac 的蓝牙发现才会正常触发 `sharingd` `Found BLE device`。
- 当前 `IO80211VirtualInterface` / `IO80211AWDLProtocol` 接口定义适配 `25G332`（`25G342` 共用同一内核 ABI，见 [abi/25G332/](../abi/25G332)）；针对 `24H32`、`25G241`、`25G416` 构建时以 `MTK_HAS_AWDL=0` 编译，保留槽位桩代码。
- MT7925（`25G342`）各功能实测状态与局限：
  - 隔空投送（`awdl0`）：支持双向传输与非 149 主信道下 `80 MHz` 数据；`43a0df7`、`82bcbbe`、`e7bbc8f` 补齐了非 149 主信道下对 `ch 149` 的被动/广播时隙对齐及关联态 20 s 全信道扫描缓存。ch 153 主网 + iPhone 关 Wi-Fi 实测：热态 `0.60–1.80 s`，闲置 37 s 冷启 `2.68 s`（ch 161 反馈热态 `1.18–1.48 s`）。
  - Apple Watch 解锁：通过 ch 6 Assisted Discovery、RSSI 门控测距（`0xf1`/`0xf2`/`0xf3`）和 `AWDL_DATA_PATH_STATE_TLV`（`0x0c`）的 `Rangeable` / `Ranging Discovery` 位修补（`e4c995d`）实现；包括手表从 `I:0` 休眠唤醒在内，总解锁耗时 `1.86–3.86 s`（测距 `553–1111 ms`）。
  - 随航（`llw0`）：使用 `WTLWirelessLlwIf` + TID 7 TX BA 与流信道隔离（`dbeacef`），并扩容 Skywalk 包池与发送队列（`3fc9f12`，联合贡献：[Game-5040](https://github.com/Game-5040)；`kPoolPackets 256->2048`、`kTxCapacity 128->512`、`kTxBatch 32->64`、`kTxPending 256->512`），加自适应拥塞保护与非 149 主信道 TX 归因修复（`e4e8e01`，`tune 146`，仅本地验证，真实密集环境尚未隔离验证；32 ms off-home 窗口 `txGuard 12->6 ms`）。Legion 同画面 20 s 高细节突发 A/B 实测：`256/128` 丢包 `5,960`、`FIR 58`、峰值 5 s 丢包率 `8.46%`、码率滚至 `43.54 Mbps`、编码耗时 `10.68 ms`、帧率掉至 `43.4 fps`；`2048/512` 丢包 `0`、`FIR 0`、丢包率 `0.00%`、码率 `18.65 Mbps`、编码耗时 `5.09 ms`、空口 `L6 = 37,927/0`。主网在 ch 149 时稳在 `60 Mbps` `RemoteBWE`、`0%` 丢包；主网在 ch 153 时实测 `0.00%` 丢包、`24-54 Mbps` `RemoteBWE`，因 iPad 每 128 ms 跳去 ch 149，RTT 仍周期性抖到 `18-22 ms`；主网在干扰较大的 ch 161（50% 跳频）或无线随航快速拖动时仍可能卡顿（未确认完全修复）。
  - 个人热点：支持 Tahoe 定向主动扫描（从多 SSID 请求中取首个非空 SSID）与 13 字节 Apple Device IE（`00:17:f2:0b`，`9558b3b`）。
  - 连续互通相机：可正常连接，但视频画面质量仍较差。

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

## 近期改动

- `3fc9f12`（联合贡献：[Game-5040](https://github.com/Game-5040)）：将 `WTLWirelessLlwIf` 的 Skywalk 包池与发送队列扩容（`kPoolPackets 256->2048`、`kTxCapacity 128->512`、`kTxBatch 32->64`、`kTxPending 256->512`），并用 `kTxPending` 替换硬编码的 `256` 上限，避免高码率随航 IDR 关键帧在进驱动前静默丢包（20 s A/B：丢包 `5,960 -> 0`、`FIR 58 -> 0`、峰值 5 s 丢包率 `8.46% -> 0.00%`、编码 `10.68 -> 5.09 ms`，空口 `L6 = 37,927/0`）。
- `e4e8e01`：新增自适应拥塞保护（`tune 146`，拥塞时释放固定 MCS8 并拉高重试次数至 `14`、槽位保护至 `6500 us`；仅本地验证，真实密集环境尚未隔离验证），修复非 149 主信道 home TX 丢包归因（`awdlErrHome`、`awdlTxFailTotal`），并将 32 ms off-home 窗口 `txGuard` 从 `12 ms` 降至 `6 ms`。
- `e4c995d`：将 Watch 解锁 TLV 修补目标从 `0x06` 更正为真正的 `AWDL_DATA_PATH_STATE_TLV`（`0x0c`），按可选字段偏移定位 `extflags` 并置位 `Ranging Discovery`（`0x0002`），同时在 ch 6 Assisted Discovery 阶段提前修补，解决手表 `I:0` 唤醒偶发 `Code=137` 超时。
- `e7bbc8f`：关联且 AWDL 开启时缩短全信道扫描驻留（`25/45 ms` 对比 `60/120 ms`），并将匹配的全信道后台扫描缓存 20 s 返回（4.5 分钟窗口 `airportd` 均 `1.4–9.9 ms` 走缓存，新增全信道扫描 `0` 次）。
- `82bcbbe`：将非 149 主信道的 `ch 149` 对齐与门控扩展到广播 PSF/MIF 与组播 mDNS，并增加峰值槽位短窗口前瞻（`maxPeakWaitUs`）。
- `43a0df7`：被动发现阶段调用 `awdlBestSyncCh149()` 对齐近场 peer 的 `ch 149` 槽位，并在 AWDL 发包时取消进行中的全信道扫描。
- `dbeacef`：隔离随航 `llw0` 流信道并修复主网在 `ch 149` AP 时的跨网段隔空投送。
- `53911c3`：随航或 AWDL 传输期间由缓存直接应答定向全信道扫描。
- `9558b3b`：修复冷启动 `wifip2pd` 竞态（`getAssocState`）、提升 `80 MHz` 隔空投送流水线吞吐，并加入个人热点多 SSID 定向扫描与 Apple Device IE。
- `df5d07d`：实现 Apple Watch 自动解锁测距 ioctl（`0xf1`–`0xf3`）与扫描取消（实测 `3.91 s` 解锁）。
