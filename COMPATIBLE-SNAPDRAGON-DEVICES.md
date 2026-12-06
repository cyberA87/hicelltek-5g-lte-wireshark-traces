# Rooted Qualcomm Snapdragon Compatibility Matrix

**HiCellTek: 5G Signal & Layer 3** (`com.hicelltek.monitor`) interfaces directly with Qualcomm Snapdragon modem diagnostics on rooted 64-bit Android devices (`arm64-v8a`, Android 7.0 to Android 16, compiled with native **16 KB page-size alignment**).

---

## 1. Mandatory Requirements Before Installing

1. **SoC:** 64-bit **Qualcomm Snapdragon** (`SM8xxx`, `SM7xxx`, `SM6xxx`, `SDM845/855/865/765G`, etc.).
   - *Not supported:* Google Tensor (Pixel 6 / 7 / 8 / 9 / 10 use Samsung Exynos Shannon modems), Samsung Exynos regional variants, MediaTek Dimensity/Helio, HiSilicon Kirin, Unisoc.
2. **Root Access (`su`):** Active root granted via **Magisk**, **KernelSU**, or **APatch**.
3. **Kernel / Firmware Modem Interface:** Stock-based ROMs (OxygenOS, ColorOS, Xiaomi HyperOS / MIUI, Realme UI, ASUS ROG/ZenUI, Sony Xperia, Nothing OS) almost universally retain the Qualcomm diagnostic driver in the kernel. Some stripped AOSP custom kernels compile without Qualcomm diag drivers; use the **Free 15 min / 24h tier** first to confirm your exact ROM/kernel exposes live metrics and locks before considering Pro.

---

## 2. Field-Verified Reference Families

| Brand / Line | Representative Models / SoCs | Root Managers Tested | Notes |
| :--- | :--- | :--- | :--- |
| **OnePlus** | OnePlus 8 / 8T (`KB2003`, SM8250), 9 / 9 Pro, 10T / 11 (`SM8550`), 12 (`SM8650`), 13 (`SM8750`), Nord (Snapdragon variants) | Magisk, KernelSU, APatch | Excellent OxygenOS / ColorOS modem interface stability across Dual-SIM 4G/5G SA & NSA. |
| **Xiaomi / Redmi / POCO** | Xiaomi 12 / 13 / 14 / 14 Ultra (`SM8650`), POCO F3 / F4 / F5 (`SM7475`) / F6 (`SM8635`), Mi MIX 3 5G | Magisk, KernelSU, APatch | HyperOS & MIUI global/EU builds expose full L1/L2 + Rel-18 RRC/NAS + per-SIM Band/PCI Lock. |
| **Samsung Galaxy (Snapdragon only)** | Galaxy S20 / S21 / S22 / S23 / S24 Snapdragon editions (unlocked bootloader regions) | Magisk / APatch | Verify Snapdragon SoC (`qcom`) first; European Exynos S20/S21/S22/S24/S24+ models are non-Qualcomm. Note: US/Canada carrier-locked bootloaders cannot be rooted. |
| **Sony / ASUS / Nothing / Motorola** | Xperia 1 / 5 series, Zenfone / ROG Phone, Nothing Phone (1) / (2), Moto Edge Snapdragon | Magisk, KernelSU | Clean near-AOSP vendor trees with standard Qualcomm baseband nodes. |

---

## 3. Submit a Community Compatibility Report

Tested the Free tier on your rooted Snapdragon device? Open a GitHub Issue with:
- **Device & Model Code** (e.g. `POCO F5 / marble`)
- **SoC** (e.g. `SM7475-AB Snapdragon 7+ Gen 2`)
- **ROM & Android Version** (e.g. `HyperOS 2.0 / Android 15`)
- **Root Manager** (`Magisk 28.1` / `KernelSU` / `APatch`)
- **Verified Modules** (`Live RF & L1/L2`, `Layer 3 RRC/NAS`, `UE Caps & CA Combos`, `RAT/Band/PCI Lock`, `PCAPNG Export`)
