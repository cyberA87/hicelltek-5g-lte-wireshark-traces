# Wireshark 3GPP LTE & 5G NR Display Filters Cheatsheet

All `.pcapng` files exported by **[HiCellTek: 5G Signal & Layer 3](https://play.google.com/store/apps/details?id=com.hicelltek.monitor&referrer=utm_source%3Dgithub_cheatsheet%26utm_medium%3Ddoc%26utm_campaign%3Dlaunch_242)** use Wireshark's native `LINKTYPE_WIRESHARK_UPPER_PDU (252)` dissector tags (`lte_rrc.*`, `nr-rrc.*`, `nas-eps`, `nas-5gs`, `gsm_a_dtap`, `sip`). No external Lua scripts or custom plugins are required in Wireshark 4.x.

---

## 1. Separate Real Handovers from Ordinary RRC Reconfigurations

Most `RRCConnectionReconfiguration` (4G) and `RRCReconfiguration` (5G) messages on a live network are **not** handovers (they add/modify DRBs, measurement objects, or SCells). Filter for true cell-change commands only:

```text
# 4G LTE Intra/Inter-frequency Handover (TS 36.331)
lte_rrc.mobilityControlInfo_element

# 5G NR SA Handover / SpCell Sync Reconfiguration (TS 38.331)
nr_rrc.reconfigurationWithSync_element

# Both 4G and 5G real handover commands in one filter
lte_rrc.mobilityControlInfo_element || nr_rrc.reconfigurationWithSync_element
```

---

## 2. Expose the "Fake 5G Icon" (`upperLayerIndication-r15` vs Real NR SCG)

Check whether the serving LTE cell advertises `upperLayerIndication-r15` in `SIB2` without ever configuring an NR Secondary Cell Group (`nr-SecondaryCellGroupConfig`):

```text
# Step 1: Check SIB2 upperLayerIndication-r15
lte_rrc.upperLayerIndication_r15

# Step 2: Verify whether an actual 5G NR SCG was ever added in EN-DC
lte_rrc.nr_Config_r15 || lte_rrc.nr_SecondaryCellGroupConfig_r15 || nr_rrc.spCellConfig_element
```

---

## 3. Catch Radio Link Failures (RLF), T304 Handover Drops & 5G NSA SCG Failures

```text
# Silent 5G NSA leg drops (SCGFailureInformationNR: T310 expiry, synchReconfigFailure-SCG, randomAccessProblem)
lte_rrc.scgFailureInformationNR_r15_element || lte_rrc.failureType_r15

# 4G & 5G RRC Re-establishment attempts (prove whether drop happened before or after HO command)
lte_rrc.rrcConnectionReestablishmentRequest_element || nr_rrc.rrcReestablishmentRequest_element

# RRC Release with redirect (e.g. EPS Fallback from 5G SA to 4G LTE for voice)
lte_rrc.redirectedCarrierInfo || nr_rrc.redirectedCarrierInfo
```

---

## 4. Audit NAS Reject Causes (4G EPS & 5G 5GS)

When a SIM refuses to camp, drops data roaming, or loops on registration:

```text
# Any 4G EMM/ESM or 5G 5GMM/5GSM cause value
nas_eps.emm.cause || nas_eps.esm.cause || nas_5gs.mm.5gmm_cause || nas_5gs.sm.5gsm_cause

# 5G SA Registration Request -> Accept -> Reject flow
nas_5gs.mm.message_type == 0x41 || nas_5gs.mm.message_type == 0x42 || nas_5gs.mm.message_type == 0x44
```

---

## 5. Inspect UE Capabilities & Carrier Aggregation / EN-DC Combos

```text
# UECapabilityEnquiry & UECapabilityInformation across LTE and NR
lte_rrc.ueCapabilityEnquiry_element || lte_rrc.ueCapabilityInformation_element || nr_rrc.ueCapabilityEnquiry_element || nr_rrc.ueCapabilityInformation_element
```

---

## 6. VoLTE / VoNR IMS SIP Call Setup & Drop Diagnosis

```text
# Full SIP signaling (INVITE, 183 Session Progress, PRACK, 200 OK, BYE, CANCEL, 503/486 errors)
sip

# Check SDP codec negotiation (AMR-WB vs EVS)
sdp.media.format || sdp
```
