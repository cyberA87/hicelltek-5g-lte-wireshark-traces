# 5G NR & 4G LTE Air-Interface Wireshark Captures (`.pcapng`, 3GPP Rel-18)

**Zero-plugin Wireshark 4.x reference captures (`LINKTYPE_WIRESHARK_UPPER_PDU = 252`), display-filter playbook, and rooted Qualcomm Snapdragon compatibility matrix.**

---

## Why This Repository Exists

Every RF optimization engineer, RAN troubleshooter, and cellular power-user knows the same quiet frustration.

Your phone displays a crisp **5G** icon on the status bar while downlink throughput crawls at `4 Mbps`. Or a newly integrated sector passes every OSS counter check (`CSSR 99.6%`, `HOSR 99.1%`), yet voice calls drop in the lobby and the vendor bridge call ends with the sentence every field engineer hates most: *"Our counters are green. Not reproducible. Go test it again."*

Android's public telephony APIs hide the truth on purpose:
- They do not tell you whether that `5G` icon is a real `nr-SecondaryCellGroupConfig` carrier or just `SIB2 upperLayerIndication-r15 = true` riding on congested 4G LTE.
- They do not show whether `RRCConnectionReconfiguration` actually carried a handover (`mobilityControlInfo` / `reconfigurationWithSync`) or just reconfigured measurements while `T304` expired on target RACH.
- They do not expose which exact LTE CA or EN-DC band combinations your handset's carrier policy (`UECapabilityInformation`) silently stripped out.

Normally, getting that proof meant strapping a laptop, USB cables, and desktop post-processing dongles onto a passenger seat.

We built **[HiCellTek: 5G Signal & Layer 3](https://play.google.com/store/apps/details?id=com.hicelltek.monitor&referrer=utm_source%3Dgithub_pcapng_repo%26utm_medium%3Dreadme%26utm_campaign%3Dlaunch_242)** so a single compatible **rooted 64-bit Qualcomm Snapdragon** smartphone can decode **2G/3G/4G/5G Release 18 RRC, NAS, and SIP** live in your hand, lock bands/PCIs per SIM with journaled one-tap recovery, and export standard **Wireshark `.pcapng`** files that open on any laptop with **zero custom dissectors or plugins**.

---

## Included `.pcapng` Reference Traces (`traces/`)

All captures in [`traces/`](./traces/) use standard IETF **PCAPNG** with `LINKTYPE_WIRESHARK_UPPER_PDU (252)` (`exported_pdu`). Open them directly in **Wireshark 4.0+** (`10.0.0.1` = UE, `10.0.0.2` = Network):

| File | Protocol Stack | What You Can Inspect in Wireshark |
| :--- | :--- | :--- |
| [`01_5g_nr_sa_rrc_setup_registration_reconfig.pcapng`](./traces/01_5g_nr_sa_rrc_setup_registration_reconfig.pcapng) | `nr-rrc` + `nas-5gs` (TS 38.331 / TS 24.501) | NR `MIB` (`BCCH-BCH`) -> `RRCSetup` (`DL-CCCH`) -> 5GS `Registration request` (`nas-5gs`) -> `MeasurementReport` (`UL-DCCH`) -> `RRCReconfiguration` (`DL-DCCH` carrying `CellGroupConfig` / `spCellConfig`). |
| [`02_4g_lte_sib1_ue_capability_and_rrc_reconfig.pcapng`](./traces/02_4g_lte_sib1_ue_capability_and_rrc_reconfig.pcapng) | `lte_rrc` (TS 36.331) | LTE `MIB` -> `SystemInformationBlockType1` (`PLMN-IdentityList`, `trackingAreaCode`, `cellIdentity`) -> `RRCConnectionSetup` -> `UECapabilityInformation` -> `RRCConnectionReconfiguration`. |
| [`03_lte_nas_attach_auth_smc_and_paging.pcapng`](./traces/03_lte_nas_attach_auth_smc_and_paging.pcapng) | `lte_rrc.pcch` + `nas-eps` (TS 24.301) | `Paging` -> EPS `Attach request` -> `Authentication request` (RAND / AUTN) -> `Security mode command` (selectedEEA / selectedEIA). |

> Want to decode a single hex PDU in your browser without Wireshark installed? Paste any raw hex frame into the free online **[HiCellTek 3GPP Release 19 RRC & NAS Decoder](https://hicelltek.com/en/decoder/)**.

---

## Companion Guides & CLI Tool in This Repo

1. **[Zero-Dependency Python 3GPP `.pcapng` Inspector (`tools/inspect_3gpp_pcapng.py`)](./tools/inspect_3gpp_pcapng.py)** : inspect any exported `LINKTYPE_WIRESHARK_UPPER_PDU (252)` `.pcapng` capture from the terminal (`--json` supported, plus automatic `tshark` 3GPP decoding when Wireshark CLI is installed) and extract raw 3GPP hex PDUs ready to paste into the online decoder:
   ```bash
   python tools/inspect_3gpp_pcapng.py traces/
   ```
2. **[Wireshark 3GPP Display Filters Cheatsheet](./WIRESHARK-3GPP-FILTERS-CHEATSHEET.md)** : copy-paste filters for LTE/NR handovers, `T304` / `T310` failures, `SCGFailureInformationNR`, `UECapabilityInformation`, and 4G/5G NAS reject causes.
3. **[Optional Wireshark Lua Plugins](./plugins/README.md)** : derived handover/RLF and EPS/5GS NAS alert fields for Wireshark 4.x.
4. **[Rooted Qualcomm Snapdragon Compatibility Matrix](./COMPATIBLE-SNAPDRAGON-DEVICES.md)** : tested chipsets, Android 7 to Android 16 (`16 KB` page size support), Magisk / KernelSU / APatch setup checklist, and community device reports.

---

## Working on Laptop / OSS / iPhone (Without a Rooted Snapdragon)?

If you audit multi-vendor RAN clusters from OSS exports on Windows/macOS or carry an iPhone/Exynos/Tensor handset, pair these UE-side `.pcapng` traces with our standalone **RAN Parameter & PM Counter Audit Kits** on [`takwasebai.com`](https://takwasebai.com/en/toolkits/?utm_source=github_wireshark_repo&utm_medium=readme_toolkits):

- **Free Multi-Vendor Calculators:** [Ericsson / Nokia / Huawei Event A3 Offset Scaling](https://takwasebai.com/en/ericsson-nokia-huawei-event-a3-offset-scaling/?utm_source=github_wireshark_repo&utm_medium=readme_free_a3) &middot; [All 9 Free 4G/5G RAN Calculators](https://takwasebai.com/en/calculators/?utm_source=github_wireshark_repo&utm_medium=readme_free_calcs)
- **Carrier Aggregation Vendor Audit Kits (`€19` each or `€39` 3-Vendor Master Pack):**
  - [Ericsson LTE SCell SINR & Deactivation Audit Kit (`€19`)](https://takwasebai.com/en/ericsson-lte-scell-sinr-deactivation-audit-kit/?utm_source=github_wireshark_repo&utm_medium=readme_kit_ericsson)
  - [Huawei LTE & 5G CA `CaMgtCfg` + High-Risk MML Audit Kit (`€19`)](https://takwasebai.com/en/huawei-lte-5g-ca-camgtcfg-high-risk-mml-audit-kit/?utm_source=github_wireshark_repo&utm_medium=readme_kit_huawei)
  - [Nokia LTE CA & `LTE1894` RS De-Boosting Rollback Kit (`€19`)](https://takwasebai.com/en/nokia-lte-carrier-aggregation-lte1894-rs-deboosting-rollback-kit/?utm_source=github_wireshark_repo&utm_medium=readme_kit_nokia)
  - [Multi-Vendor Carrier Aggregation Master Pack (`€39`)](https://takwasebai.com/en/multi-vendor-carrier-aggregation-master-pack/?utm_source=github_wireshark_repo&utm_medium=readme_kit_mvca)
- **Handover Root-Cause Playbook:** [5G Handover Evidence: 12 Real Cases + Excel Register (`€29`)](https://takwasebai.com/en/5g-handover-evidence-12-cases/?utm_source=github_wireshark_repo&utm_medium=readme_kit_ho12)

---

## Get the Android App (Free Daily Tier `€0`, True Hardware Modem Data, Zero Ads)

| Capability | Consumer Signal Apps (Unrooted) | Paid-Only Root Suites | **HiCellTek: 5G Signal & Layer 3** |
| :--- | :--- | :--- | :--- |
| **Data Source** | Throttled Android `TelephonyManager` / `CellInfo` OS APIs (`1-2 Hz` averaged RSRP, fake `upperLayerIndication` 5G icon) | Qualcomm baseband interface | **True Qualcomm Snapdragon hardware baseband telemetry** (`RB`, `MCS`, `256QAM %`, `BLER`, `MIMO`, `CQI`, `PUSCH/PUCCH` Tx, `PDCP/RLC/MAC/PHY` throughput) |
| **Free Daily Tier** | Basic cell IDs (often ad-supported) | Key locks & Layer 3 locked behind steep monthly paywalls | **`€0` Free 15 min / rolling 24h** (zero ads, no credit card, includes live L3 preview + per-SIM `RAT` & `Band Lock`) |
| **3GPP Layer 3 & Exports** | None | Proprietary log formats | **3GPP Release 18 `RRC/NAS/SIP`** on-device + zero-plugin **Wireshark `.pcapng`** (`LINKTYPE_WIRESHARK_UPPER_PDU = 252`) in Pro |
| **Android 15 / 16 Support** | Standard APK | Varies | **Native `16 KB` page-size ELF alignment** (`Magisk`, `KernelSU`, `APatch`) |

- **Google Play Store:** [HiCellTek: 5G Signal & Layer 3 ](https://play.google.com/store/apps/details?id=com.hicelltek.monitor&referrer=utm_source%3Dgithub_pcapng_repo%26utm_medium%3Dfooter%26utm_campaign%3Dlaunch_242)
- **Hardware requirement:** 64-bit (`arm64-v8a`) Qualcomm Snapdragon Android smartphone (Android 7.0 to Android 16) with root access (`Magisk`, `KernelSU`, or `APatch`). Exynos, Google Tensor (Pixel 6+), and MediaTek chipsets do not expose Qualcomm modem diagnostics.
- **Free vs Pro:** Free includes **15 cumulative minutes of live radio & Layer 3 analysis every rolling 24 hours** (`€0`, zero ads, no credit card, no auto-renewing trial trap) so you can verify your exact device and ROM on live air before ever subscribing.

Found a quirk on a specific Snapdragon ROM or want to add your handset to the compatibility table? Open an Issue with your device model, SoC, Android version, and root manager.
