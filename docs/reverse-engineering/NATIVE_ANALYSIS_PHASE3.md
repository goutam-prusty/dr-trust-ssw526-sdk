# Phase 3 Native Reverse Engineering Report (`arm64-v8a` Split Libraries)

**Device Source**: `samsung SM-A556E` (serial `RZCY50G1ZCF`, Android `17`, `SDK 37`, ABI `arm64-v8a`)  
**Package**: `com.nurecausa.drtrustscaleconnect` v`7.4.9` (`versionCode=190`)  
**Evidence Levels**: **[Confirmed]** = directly observed in pulled ELF / disassembly / Unicorn execution; **[Strongly Inferred]** = corroborated across JADX & ELF; **[Hypothesis]** = unverified against live `SSW526` RF traffic.

---

## 1. Split APK & `arm64-v8a` Native Library Inventory `[Confirmed]`

Pulled via ADB (`adb shell pm path com.nurecausa.drtrustscaleconnect`) into gitignored `input/apk/device_pull/` (all originals preserved unmodified):

| Split File | Size (Bytes) | SHA-256 |
|---|---:|---|
| `base.apk` | `172,193,263` | `11852609CFD93D8A73736FE25E7DEB273242A00422C52BD9727A4A9B115B6C3C` |
| `split_config.arm64_v8a.apk` | `33,142,099` | `2809179F89FC5449FE5C3ADE3F995C117D53A78B100CFCA04A9EEC4A64B557C5` |
| `split_config.en.apk` | `164,249` | `77DDE1DCC32EE19C20587354B33011D605ABB1CFE5929A3942AF5AC80174BF82` |
| `split_config.xxhdpi.apk` | `7,445,095` | `A1D7E6E2AFEA502775813577404E38493DE5602455ADFF5289075C12DAE4F706` |

All 13 `EM_AARCH64` (`ELFCLASS64`, little-endian) shared libraries were extracted read-only into gitignored `analysis/native-libraries/arm64-v8a/` and indexed in [extracted_so_inventory.json](file:///d:/dr-trust-reverse-engineering/analysis/native-libraries/extracted_so_inventory.json) and [native_elf_summary.json](file:///d:/dr-trust-reverse-engineering/analysis/native-libraries/native_elf_summary.json):

| Shared Library | Size (Bytes) | JNI Exports | Icomon C++ Funcs | `DT_NEEDED` / Role |
|---|---:|---:|---:|---|
| `libICBleProtocol.so` | `1,886,056` | `6` | `821` | `liblog, libm, libdl, libc` — **Icomon BLE packet codecs & TEA/XXTea** |
| `libICBodyFatAlgorithms.so` | `690,848` | `15` | `298` | `liblog, libm, libdl, libc` — **Icomon multi-metric BIA engine + LZ4** |
| `libICLogger.so` | `1,075,368` | `7` | `390` | Icomon internal logger (`xlog`/mmap) |
| `libaicare-lib.so` | `122,344` | `20` | `0` | Legacy AiCare/Swan SDK (not `SSW526`) |
| `libalgorithm-lib.so` | `121,280` | `2` | `0` | Legacy non-Icomon scale math |
| `libchipsea_bias_v331.so` | `22,208` | `1` | `0` | Legacy Chipsea SDK |
| `libAesJni.so` | `22,432` | `2` | `0` | Realsil OTA DFU AES helper |
| `libcountjni.so` | `46,944` | `80` | `0` | UI/utility JNI helper |
| `libminilzo.so` | `235,576` | `1` | `0` | Compression utility |
| `librealm-jni.so` | `11,048,416` | `687` | `0` | Realm local DB |
| `librealmc.so` | `12,156,648` | `761` | `0` | Realm core C API |
| `libtensorflowlite_jni.so` | `3,549,384` | `56` | `0` | TFLite runtime |
| `libtensorflowlite_gpu_jni.so` | `2,025,864` | `6` | `0` | TFLite GPU delegate |

SHA-256 digests of target Icomon binaries:
- `libICBleProtocol.so`: `A3AEC3A3C8AEBC3B614F7E5ECA8526D270677243F92F40F3F6251CEABF4B8E7C` (`version()` = `"1.1.0_build_615_122fd14_20260907110553"`)
- `libICBodyFatAlgorithms.so`: `6DA49045FD8E8BB97CE9A5D9B1378601F2B9C2161463370C53701CAAEE30D060`
- `libICLogger.so`: `3830750998AF772EFBEFABECD21561AD6D9987EBD909556CAB5D973C4C1B594A`

---

## 2. Complete JNI-to-Java Bindings `[Confirmed]`

Full 1,644-symbol mapping generated in [jni_mapping.json](file:///d:/dr-trust-reverse-engineering/analysis/native-libraries/jni_mapping.json). For `SSW526` (`SCALE526`):

### 2.1 `libICBleProtocol.so` -> [ICBleProtocol.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/cn/icomon/icbleprotocol/ICBleProtocol.java)
- `JNI_OnLoad @ 0x198f88` (`28B`), `JNI_OnUnload @ 0x198fa4` (`4B`)
- `Java_cn_icomon_icbleprotocol_ICBleProtocol_decode @ 0x199584` (`492B`) -> `List<Map<String, Object>> decode(byte[], int, int, Object)`
- `Java_cn_icomon_icbleprotocol_ICBleProtocol_encode @ 0x199770` (`364B`) -> `List<byte[]> encode(Map<String, Object>, int, int)`
- `Java_cn_icomon_icbleprotocol_ICBleProtocol_getProtocolData @ 0x198fa8` (`1500B`) -> `Map<String, Object> getProtocolData(List<byte[]>, byte[], Object, int)`
- `Java_cn_icomon_icbleprotocol_ICBleProtocol_procotolVersion @ 0x1998dc` (`192B`) -> `String procotolVersion()` -> `"1.1.0_build_615_122fd14_20260907110553"`

### 2.2 `libICBodyFatAlgorithms.so` -> [ICBodyFatAlgorithms.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/com/icomon/icbodyfatalgorithms/ICBodyFatAlgorithms.java)
- `JNI_OnLoad @ 0x705c4` (`36B`)
- `native_1getBMI @ 0x705e8` -> `_ZN18ICBodyFatAlgorithm6getBMIEdi26__ICBodyFatAlgorithmType__i`
- `native_1getBodyFatPercent @ 0x705f8` -> `_ZN18ICBodyFatAlgorithm17getBodyFatPercentEdiiddi26__ICBodyFatAlgorithmType__i`
- `native_1getSubcutaneousFatPercent @ 0x70610` -> `_ZN18ICBodyFatAlgorithm25getSubcutaneousFatPercentEdiiddi...`
- `native_1getVisceralFat @ 0x70628` -> `_ZN18ICBodyFatAlgorithm14getVisceralFatEdiiddi...`
- `native_1getMusclePercent @ 0x70640` -> `_ZN18ICBodyFatAlgorithm16getMusclePercentEdiiddi...`
- `native_1getBMR @ 0x70658` -> `_ZN18ICBodyFatAlgorithm6getBMREdiiddi...` (`int`)
- `native_1getBoneMass @ 0x70670` -> `_ZN18ICBodyFatAlgorithm11getBoneMassEdiiddi...`
- `native_1getMoisturePercent @ 0x70688` -> `_ZN18ICBodyFatAlgorithm18getMoisturePercentEdiiddi...`
- `native_1getPhysicalAge @ 0x706a0` -> `_ZN18ICBodyFatAlgorithm14getPhysicalAgeEdiiddi...` (`int`)
- `native_1getProtein @ 0x706b8` -> `_ZN18ICBodyFatAlgorithm10getProteinEdiiddi...`
- `native_1getSkeletalMuscle @ 0x706d0` -> `_ZN18ICBodyFatAlgorithm17getSkeletalMuscleEdiiddi...`
- `native_1calc @ 0x706e8` (`18,316B`) -> `_ZN18ICBodyFatAlgorithm4calcE28__ICBodyFatAlgorithmParams__` (`0x36e98`, `6,840B`)
- `native_1calc_1other @ 0x74e74` (`17,932B`) -> `_ZN18ICBodyFatAlgorithm10calc_otherEdiiiidi` (`0x38950`, `4,492B`)
- `Java_com_icomon_others_ICLZ4Alg_native_1compress @ 0x79480` (`252B`)

---

## 3. Native BIA Engine (`libICBodyFatAlgorithms.so`) Architecture `[Confirmed]`

### 3.1 Java -> JNI Preprocessing Pipeline
1. `UtilsKt` (`getWeightInKg`, `getHeightInCm` capping `>269`, `getAge`, `getAiFitSex`) + [IcomonRepositoryImp.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/com/nurecausa/drtrustscaleconnect/repository/scale/IcomonRepositoryImp.java) (`getICUserInfo`: hardcodes `userId = 1L`, `peopleType = ICPeopleTypeNormal`).
2. When a stabilized scale measurement arrives in `IcomonRepositoryImp.onReceiveWeightData`, if `weightData.imp <= 0.0`, it falls back to `552.0` (`DEFAULT_FALLBACK_IMPEDANCE_OHM`) before calling `reCalcBodyFatWithWeightData`.
3. [ICAlgorithmManager.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/cn/icomon/icdevicemanager/common/ICAlgorithmManager.java) maps `ICUserInfo` (`weight`, `height`, `age`, `sex.ordinal()`, `bfaType`, `peopleType`, `imp1..5`, `imps`) into [ICBodyFatAlgorithmsParams.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/com/icomon/icbodyfatalgorithms/ICBodyFatAlgorithmsParams.java) (14 fields).

### 3.2 Recovered C++ Struct Layouts (`native_1calc @ 0x706e8`)
- **Input struct `__ICBodyFatAlgorithmParams__` (`0x118` = 280 bytes)**:
  - `+0x00` `double weight`, `+0x08` `uint32 height`, `+0x0c` `int32 sex`, `+0x10` `int32 age`
  - `+0x14` `int32 algType`, `+0x18` `int32 peopleType`, `+0x1c` `int32 enableGirth`, `+0x20` `int32 reserved(0)`
  - `+0x28..+0x48` `double imp1..imp5`, `+0x50..+0x10f` `double imps[24]`, `+0x110` `int32 impCount`, `+0x114` `int32 standard`
- **Dispatch (`ICBodyFatAlgorithm::calc @ 0x36e98`, `[x0, #0x14]`)**:
  - `1 (WLA02)` -> `ICBodyFatAlgorithmInter::calc` *(Dr Trust 360 / Icomon SDK default!)*
  - `2 (WLA03)` -> `ICBodyFatAlgorithmN1::calc`, `3 (WLA04)` -> `N2::calc`, `6 (WLA07)` -> `WLA07::calc`
  - `24 (WLA25)` -> `WLA25::calc`, `33..36 (WLA34..37)` -> `WLA34..37::calc`, `42 (WLA43)` -> `WLA43::calc`
- **Output struct `__ICBodyFatAlgorithmResult__` (`0x24c` = 588 bytes, 77 fields)** extracted verbatim in [bfa_result_struct_layout.json](file:///d:/dr-trust-reverse-engineering/analysis/native-libraries/reports/bfa_result_struct_layout.json) (`+0x00` `bmi` through `+0x248` `code`).
- **Key finding (`ICBodyFatAlgorithmInter`)**: When `imp1 < 10.0`, `calc` sets `code = 2` and computes BMI/standard weight only; when `imp1 >= 10.0`, `calc` sets `code = 0` and computes full 4-electrode metrics (`bfr`, `muscle`, `subcutfat`, `vfal`, `bone` at 2 decimals vs scalar `0.1`, `water`, `protein`, `sm`, `bmr`, `age`, `bodyScore`, `bodyType`, `obesityDegree`, and min/max standard ranges). Furthermore, `ICBodyFatAlgorithmInter::getBMI` rounds half-up at `0.5` tenths (`70.0 / 1.75^2 = 22.857 -> 22.9`), unlike Java `ICCommon.ceil` (`22.8`).

---

## 4. Independent Unicorn ARM64 Harness (`tools/decoding/native_bfa_harness.py`) `[Confirmed]`

Because `libICBodyFatAlgorithms.so` only imports standard C library and math symbols (`malloc`, `free`, `calloc`, `realloc`, `memcpy`, `memmove`, `memset`, `pow`, `fmod`, `fmodf`, `getauxval`, TLS stack canary `TPIDR_EL0+0x28`), **direct Python emulation via Unicorn ARM64 works cleanly on Windows without root, phone execution, or cross-compilation**:
- Harness implementation: [native_bfa_harness.py](file:///d:/dr-trust-reverse-engineering/tools/decoding/native_bfa_harness.py)
- Automated test suite: [test_native_harness.py](file:///d:/dr-trust-reverse-engineering/tests/algorithms/test_native_harness.py)
- Verified sample (`weight=70.0, height=175, sex=1, age=30, imp1=500.0, alg_type=1`): `code=0`, `bmi=22.9`, `bfr=19.3%`, `muscle=75.7%`, `subcutfat=13.2%`, `vfal=6.5`, `bone=2.94kg`, `water=54.9%`, `protein=21.5%`, `sm=55.5%`, `bmr=1592`, `age=29`, `bodyScore=75.0`, `bodyType=5`, `weightStandard=67.4kg`, `obesityDegree=103`, matching all 11 scalar `native_get*` calls.

---

## 5. `libICBleProtocol.so` Native Framing & Cryptography Findings `[Confirmed in Library / Hypothesis for SSW526]`

Deep disassembly in [ble_deep_disasm.txt](file:///d:/dr-trust-reverse-engineering/analysis/native-libraries/reports/ble_deep_disasm.txt) and [ble_split_and_init_disasm.txt](file:///d:/dr-trust-reverse-engineering/analysis/native-libraries/reports/ble_split_and_init_disasm.txt) confirmed:
- `ICBleProtocolFactory::init` registers parsers `100` (`ICBleScaleProtocol`), `101` (`ICBleBroadcastScaleProtocol`), `102` (`BM15`), `103` (`AE`), `104` (`A4`), `105` (`ScaleNew`), `106` (`ScaleNew2` / `Scale27`), `107` (`WeightGeneral`), `108` (`WeightGeneralV2`).
- `ICBleHandler` classifies scanned `0xAC`/`0xCA` advertisements from byte 1 (`(b1 >> 7)` connect/broadcast, `(b1 & 0x70) >> 4` major, `(b1 & 0x0f)` subtype) and handles the 16-byte `FFB0` `[14]==0xAC && [15]==0x26` block swap -> implemented in [icomon_adv_decoder.py](file:///d:/dr-trust-reverse-engineering/tools/ble/icomon_adv_decoder.py).
- `ICBleScaleNewProtocol::getProtocolData` (`0x173ba0`) handles signed `cmd < 0` XOR deobfuscation (`^ cmd`) and 5-bit trailer verification (`sum & 0x1F == trailer & 0x1F`), while `splitData` (`0x173a6c`, `0x18027c`) appends `sum(payload[2:8]) & 0xFF`.
- `ICCommon::decrypt_tea` (`0x9f170`) and `XXTea::decrypt` (`0xdd2e8`) exist in native protocol code for protected/general/OTA frames.
- Live phone BT HCI snoop (`adb settings get secure bluetooth_hci_log`) is currently disabled (`null`); physical `SSW526` capture is required next to confirm which protocol ID (`100`/`104`/`105`/`106`/`107`) hardware `W52625020515735` speaks on the air.
