#!/usr/bin/env python3
"""Generate structured, evidence-linked Phase 1 static analysis JSON inventories.

Reads the already-extracted APK metadata, AndroidManifest, JADX Java sources,
Apktool Smali/XML files, and raw DEX UUID/URL inventories to build:
  - analysis/apk-metadata/components_inventory.json
  - analysis/bluetooth/ble_inventory.json
  - analysis/strings/api_endpoints.json
  - analysis/algorithms/algorithms_inventory.json

Every finding preserves class/method/file/line provenance.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
ANALYSIS_DIR = PROJECT_ROOT / "analysis"
JADX_SOURCES = ANALYSIS_DIR / "jadx" / "sources"
APKTOOL_DIR = ANALYSIS_DIR / "apktool"
MANIFEST_PATH = ANALYSIS_DIR / "manifest" / "AndroidManifest.xml"
APK_META_PATH = ANALYSIS_DIR / "apk-metadata" / "apk_metadata.json"

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
UUID_RE = re.compile(r'"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"')
NATIVE_METHOD_RE = re.compile(r'^\s*(public|private|protected)?\s*(static\s+)?native\s+([^\(;]+?)\s+([A-Za-z0-9_]+)\(([^)]*)\);')
JNI_LOADLIB_RE = re.compile(r'System\.loadLibrary\("([^"]+)"\)')
RETROFIT_ANN_RE = re.compile(r'^\s*@(GET|POST|PUT|DELETE|PATCH|HTTP)\(([^)]*)\)')
RETROFIT_SIG_RE = re.compile(r'^\s*(?:Call|Object|[A-Za-z0-9_<>.]+)\s+([A-Za-z0-9_]+)\((.*)\);')

BLE_APIS = (
    "BluetoothAdapter",
    "BluetoothDevice",
    "BluetoothGatt",
    "BluetoothGattCallback",
    "BluetoothGattCharacteristic",
    "BluetoothGattService",
    "BluetoothLeScanner",
    "ScanCallback",
    "writeCharacteristic",
    "readCharacteristic",
    "onCharacteristicChanged",
    "onServicesDiscovered",
)


def rel_path(path: Path) -> str:
    try:
        return path.relative_to(PROJECT_ROOT).as_posix()
    except ValueError:
        return path.as_posix()


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def build_components_inventory() -> dict[str, Any]:
    apk_meta = json.loads(APK_META_PATH.read_text(encoding="utf-8")) if APK_META_PATH.exists() else {}
    manifest_info: dict[str, Any] = {
        "manifest_file": rel_path(MANIFEST_PATH),
        "package": apk_meta.get("package"),
        "version_name": apk_meta.get("version_name"),
        "version_code": apk_meta.get("version_code"),
        "min_sdk": apk_meta.get("min_sdk"),
        "target_sdk": apk_meta.get("target_sdk"),
        "sha256": apk_meta.get("sha256"),
        "size_bytes": apk_meta.get("size_bytes"),
        "required_split_types": None,
        "application": {},
        "permissions": [],
        "uses_features": [],
        "activities": [],
        "services": [],
        "receivers": [],
        "providers": [],
        "network_security": {},
    }

    if MANIFEST_PATH.exists():
        tree = ET.parse(MANIFEST_PATH)
        root = tree.getroot()
        manifest_info["required_split_types"] = root.attrib.get(f"{ANDROID_NS}requiredSplitTypes")

        for perm in root.findall("uses-permission"):
            name = perm.attrib.get(f"{ANDROID_NS}name")
            entry: dict[str, Any] = {"name": name}
            for k, v in perm.attrib.items():
                short_k = k.replace(ANDROID_NS, "")
                if short_k != "name":
                    entry[short_k] = v
            manifest_info["permissions"].append(entry)

        for feat in root.findall("uses-feature"):
            manifest_info["uses_features"].append(
                {
                    "name": feat.attrib.get(f"{ANDROID_NS}name"),
                    "required": feat.attrib.get(f"{ANDROID_NS}required"),
                }
            )

        app_el = root.find("application")
        if app_el is not None:
            manifest_info["application"] = {
                "name": app_el.attrib.get(f"{ANDROID_NS}name"),
                "allowBackup": app_el.attrib.get(f"{ANDROID_NS}allowBackup"),
                "usesCleartextTraffic": app_el.attrib.get(f"{ANDROID_NS}usesCleartextTraffic"),
                "networkSecurityConfig": app_el.attrib.get(f"{ANDROID_NS}networkSecurityConfig"),
            }
            for md in app_el.findall("meta-data"):
                if md.attrib.get(f"{ANDROID_NS}name") == "com.android.vending.splits.required":
                    manifest_info["splits_required_meta"] = md.attrib.get(f"{ANDROID_NS}value")

            for tag, key in (
                ("activity", "activities"),
                ("service", "services"),
                ("receiver", "receivers"),
                ("provider", "providers"),
            ):
                for el in app_el.findall(tag):
                    item: dict[str, Any] = {
                        "name": el.attrib.get(f"{ANDROID_NS}name"),
                        "exported": el.attrib.get(f"{ANDROID_NS}exported"),
                    }
                    perm_attr = el.attrib.get(f"{ANDROID_NS}permission")
                    if perm_attr:
                        item["permission"] = perm_attr
                    fgs_type = el.attrib.get(f"{ANDROID_NS}foregroundServiceType")
                    if fgs_type:
                        item["foregroundServiceType"] = fgs_type
                    manifest_info[key].append(item)

    nsc_path = APKTOOL_DIR / "res" / "xml" / "network_security_config.xml"
    if nsc_path.exists():
        manifest_info["network_security"] = {
            "file": rel_path(nsc_path),
            "raw_xml": nsc_path.read_text(encoding="utf-8", errors="replace").strip(),
        }

    manifest_info["ble_related_permissions"] = [
        p for p in manifest_info["permissions"]
        if any(tok in (p.get("name") or "") for tok in ("BLUETOOTH", "LOCATION", "ACCESS_COARSE", "ACCESS_FINE"))
    ]
    return manifest_info


def extract_bluetooth_scale_device_types() -> list[dict[str, Any]]:
    target = JADX_SOURCES / "com/nurecausa/drtrustscaleconnect/models/scale/BluetoothScaleDeviceType.java"
    results: list[dict[str, Any]] = []
    if not target.exists():
        return results
    pattern = re.compile(
        r'^\s*([A-Z0-9_]+)\("([^"]*)",\s*"([^"]*)",\s*"([^"]*)",\s*BluetoothConnectionProvider\.([A-Z0-9_]+)\)'
    )
    for idx, line in enumerate(target.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        m = pattern.match(line)
        if m:
            results.append(
                {
                    "enum_name": m.group(1),
                    "bluetooth_name": m.group(2),
                    "friendly_name": m.group(3),
                    "short_name": m.group(4),
                    "provider": m.group(5),
                    "source": {"file": rel_path(target), "line": idx},
                }
            )
    return results


def parse_worker_file(java_path: Path) -> dict[str, Any]:
    text = java_path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()

    uuid_constants: dict[str, list[dict[str, Any]]] = {}
    const_re = re.compile(r'static final String ([A-Z0-9_]+)\s*=\s*"([0-9a-fA-F-]+)"')
    proto_ver_re = re.compile(r'ICBleProtocolVer\.[A-Za-z0-9_]+')
    proto_vers: set[str] = set()
    ops: list[dict[str, Any]] = []

    for idx, line in enumerate(lines, 1):
        cm = const_re.search(line)
        if cm:
            name, val = cm.group(1), cm.group(2).upper()
            uuid_constants.setdefault(val, []).append({"constant": name, "line": idx})
        for um in UUID_RE.finditer(line):
            val = um.group(1).upper()
            uuid_constants.setdefault(val, []).append({"constant": None, "line": idx})
        for pm in proto_ver_re.finditer(line):
            proto_vers.add(pm.group(0))
        stripped = line.strip()
        for op in ("setNotify(", "writeData(", "readData(", "encodeData(", "decodeData(", "postWorkerEvent(", "ICAlgorithmManager.calc("):
            if op in stripped:
                ops.append({"operation": op.rstrip("("), "line": idx, "snippet": stripped[:160]})

    # Also check Smali fallback if handlePacketData failed JADX decompilation
    jadx_failed = "Method not decompiled" in text or "Type inference failed" in text
    smali_ops: list[dict[str, Any]] = []
    rel_class = java_path.relative_to(JADX_SOURCES).with_suffix(".smali")
    for smali_root in APKTOOL_DIR.glob("smali*"):
        sp = smali_root / rel_class
        if sp.exists():
            slines = sp.read_text(encoding="utf-8", errors="replace").splitlines()
            for sidx, sline in enumerate(slines, 1):
                for um in UUID_RE.finditer(sline):
                    val = um.group(1).upper()
                    uuid_constants.setdefault(val, []).append({"constant": "smali", "line": sidx, "smali": rel_path(sp)})
                if jadx_failed and any(k in sline for k in ("encodeData", "decodeData", "writeData", "setNotify", "readData", "ICAlgorithmManager")):
                    smali_ops.append({"file": rel_path(sp), "line": sidx, "snippet": sline.strip()[:140]})
            break

    # Deduplicate constant refs
    clean_uuids = []
    for uuid_val, refs in sorted(uuid_constants.items()):
        names = sorted({r["constant"] for r in refs if r["constant"]})
        # Infer probable role from constant name
        role = "unknown"
        joined = " ".join(names).upper()
        if "NOTIFY" in joined:
            role = "notify"
        elif "WRITE" in joined:
            role = "write"
        elif "READ" in joined:
            role = "read"
        elif "SERVICE" in joined:
            role = "service"
        elif any(x in joined for x in ("MAC", "MODEL", "SN", "FIRMWARE", "HARDWARE", "SOFTWARE", "MANF", "DEVINFO")):
            role = "device_info_read"
        clean_uuids.append(
            {
                "uuid": uuid_val,
                "role_hint": role,
                "constant_names": names,
                "lines": sorted({r["line"] for r in refs}),
            }
        )

    return {
        "class_name": java_path.stem,
        "file": rel_path(java_path),
        "protocol_versions": sorted(proto_vers),
        "uuids": clean_uuids,
        "operations_sample": ops[:60],
        "jadx_partial_decompile": jadx_failed,
        "smali_ops_sample": smali_ops[:40],
    }


def scan_ble_api_entrypoints() -> list[dict[str, Any]]:
    target_prefixes = (
        "com/nurecausa/drtrustscaleconnect",
        "cn/icomon",
        "com/icomon",
        "aicare",
        "cn/net/aicare",
        "com/senssun",
        "com/nureca",
    )
    entries: list[dict[str, Any]] = []
    for prefix in target_prefixes:
        base = JADX_SOURCES / prefix
        if not base.exists():
            continue
        for java_file in sorted(base.rglob("*.java")):
            txt = java_file.read_text(encoding="utf-8", errors="replace")
            matched_apis = [api for api in BLE_APIS if api in txt]
            if not matched_apis:
                continue
            lines = txt.splitlines()
            call_sites = []
            for idx, l in enumerate(lines, 1):
                s = l.strip()
                if s.startswith("import "):
                    continue
                for api in matched_apis:
                    if api in s:
                        call_sites.append({"api": api, "line": idx, "snippet": s[:140]})
                        break
            entries.append(
                {
                    "file": rel_path(java_file),
                    "class": java_file.relative_to(JADX_SOURCES).with_suffix("").as_posix().replace("/", "."),
                    "matched_apis": matched_apis,
                    "call_sites": call_sites[:30],
                }
            )
    return entries


def build_ble_inventory() -> dict[str, Any]:
    icomon_workers_dir = JADX_SOURCES / "cn/icomon/icdevicemanager/manager/worker/scale"
    workers = []
    if icomon_workers_dir.exists():
        for wf in sorted(icomon_workers_dir.glob("*.java")):
            workers.append(parse_worker_file(wf))

    # Extract scan filter UUIDs from ICDeviceManager.java
    icdm_path = JADX_SOURCES / "cn/icomon/icdevicemanager/ICDeviceManager.java"
    scan_filters = []
    if icdm_path.exists():
        for idx, line in enumerate(icdm_path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            for um in UUID_RE.finditer(line):
                scan_filters.append({"uuid": um.group(1).upper(), "file": rel_path(icdm_path), "line": idx})

    # Inspect other SDK service UUID definitions (WBYService, Sensun)
    other_sdks: list[dict[str, Any]] = []
    for candidate in (
        JADX_SOURCES / "aicare/net/cn/iweightlibrary/wby/WBYService.java",
        JADX_SOURCES / "aicare/net/p028cn/iweightlibrary/wby/WBYService.java",
        JADX_SOURCES / "cn/icomon/icdevicemanager/manager/ble/ICBleHandler.java",
    ):
        if candidate.exists():
            txt = candidate.read_text(encoding="utf-8", errors="replace")
            uuids = []
            for idx, l in enumerate(txt.splitlines(), 1):
                for um in UUID_RE.finditer(l):
                    uuids.append({"uuid": um.group(1).upper(), "line": idx, "snippet": l.strip()[:120]})
            other_sdks.append({"file": rel_path(candidate), "uuids": uuids[:40]})

    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "target_model": {
            "bluetooth_name": "SSW526",
            "enum": "BluetoothScaleDeviceType.SCALE526",
            "provider": "BluetoothConnectionProvider.ICOMON",
            "sdk_manager": "cn.icomon.icdevicemanager.ICDeviceManager",
            "app_repository": "com.nurecausa.drtrustscaleconnect.repository.scale.IcomonRepositoryImp",
        },
        "device_type_mapping": extract_bluetooth_scale_device_types(),
        "icomon_scan_filter_uuids": scan_filters,
        "icomon_scale_workers": workers,
        "other_sdk_ble_services": other_sdks,
        "bluetooth_api_entrypoints": scan_ble_api_entrypoints(),
    }


def parse_retrofit_interface(java_path: Path) -> list[dict[str, Any]]:
    endpoints = []
    if not java_path.exists():
        return endpoints
    lines = java_path.read_text(encoding="utf-8", errors="replace").splitlines()
    pending_method = None
    pending_path = None
    pending_line = None
    for idx, line in enumerate(lines, 1):
        am = RETROFIT_ANN_RE.match(line)
        if am:
            pending_method = am.group(1)
            pending_path = am.group(2).strip().strip('"')
            pending_line = idx
            continue
        if pending_method:
            stripped = line.strip()
            if stripped.startswith("@"):
                continue
            sm = RETROFIT_SIG_RE.match(stripped)
            method_name = sm.group(1) if sm else stripped[:80]
            endpoints.append(
                {
                    "http_method": pending_method,
                    "path": pending_path,
                    "interface_method": method_name,
                    "signature": stripped[:180],
                    "file": rel_path(java_path),
                    "line": pending_line,
                }
            )
            pending_method = None
    return endpoints


def build_api_endpoints_inventory() -> dict[str, Any]:
    network_dir = JADX_SOURCES / "com/nurecausa/drtrustscaleconnect/network"
    retrofit_files = sorted(network_dir.glob("*ApiInterface*.java")) if network_dir.exists() else []
    endpoints = []
    for rf in retrofit_files:
        endpoints.extend(parse_retrofit_interface(rf))

    scale_endpoints = [
        e for e in endpoints
        if any(k in (e["path"] + " " + e["signature"]).lower() for k in ("scale", "fat", "product", "paired"))
    ]

    retrofit_instance = network_dir / "RetrofitInstance.java"
    base_urls_in_code = []
    if network_dir.exists():
        url_re = re.compile(r'https?://[^\s"\'<>]+')
        for nf in sorted(network_dir.glob("*.java")):
            for idx, l in enumerate(nf.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                for um in url_re.finditer(l):
                    base_urls_in_code.append({"url": um.group(0), "file": rel_path(nf), "line": idx})

    # Include filtered URLs from BuildConfig or dex_urls.json
    dex_urls_path = ANALYSIS_DIR / "strings" / "dex_urls.json"
    drtrust_urls = []
    if dex_urls_path.exists():
        raw_urls = json.loads(dex_urls_path.read_text(encoding="utf-8"))
        items = raw_urls.get("urls", raw_urls) if isinstance(raw_urls, dict) else raw_urls
        for u in items:
            s = u if isinstance(u, str) else u.get("url", "")
            if any(k in s.lower() for k in ("drtrust", "nureca", "icomon", "welland", "aicare", "senssun", "192.168", "3.38.")):
                drtrust_urls.append(s)

    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "retrofit_instance_file": rel_path(retrofit_instance) if retrofit_instance.exists() else None,
        "base_urls_in_network_pkg": base_urls_in_code,
        "drtrust_and_sdk_urls": sorted(set(drtrust_urls)),
        "scale_and_product_endpoints": scale_endpoints,
        "all_retrofit_endpoints_count": len(endpoints),
        "all_retrofit_endpoints": endpoints,
    }


def extract_native_methods(java_path: Path) -> dict[str, Any]:
    if not java_path.exists():
        return {}
    lines = java_path.read_text(encoding="utf-8", errors="replace").splitlines()
    libs = []
    natives = []
    methods = []
    for idx, line in enumerate(lines, 1):
        lm = JNI_LOADLIB_RE.search(line)
        if lm:
            libs.append({"library": f"lib{lm.group(1)}.so", "line": idx})
        nm = NATIVE_METHOD_RE.match(line)
        if nm:
            natives.append(
                {
                    "name": nm.group(4),
                    "return_type": nm.group(3).strip(),
                    "params": nm.group(5).strip(),
                    "line": idx,
                }
            )
        elif re.match(r'^\s*(public|private|protected)\s+(static\s+)?[A-Za-z0-9_<>\[\], .]+\s+[A-Za-z0-9_]+\(', line) and not line.strip().endswith(";"):
            methods.append({"line": idx, "signature": line.strip()[:140]})
    return {
        "file": rel_path(java_path),
        "loaded_native_libraries": libs,
        "native_methods": natives,
        "java_methods": methods,
    }


def extract_public_fields(java_path: Path) -> list[dict[str, Any]]:
    """Extract public field declarations with file/line provenance."""
    if not java_path.exists():
        return []
    field_re = re.compile(r'^\s*public\s+([A-Za-z0-9_<>\[\].$]+)\s+([A-Za-z0-9_]+)(?:\s*=.*)?;')
    fields: list[dict[str, Any]] = []
    for idx, line in enumerate(java_path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if "(" in line:
            continue
        m = field_re.match(line)
        if m:
            fields.append({"name": m.group(2), "type": m.group(1), "line": idx})
    return fields


def build_algorithms_inventory() -> dict[str, Any]:
    ic_bfa_java = JADX_SOURCES / "com/icomon/icbodyfatalgorithms/ICBodyFatAlgorithms.java"
    ic_bfa_params = JADX_SOURCES / "com/icomon/icbodyfatalgorithms/ICBodyFatAlgorithmsParams.java"
    ic_bfa_result = JADX_SOURCES / "com/icomon/icbodyfatalgorithms/ICBodyFatAlgorithmsResult.java"
    ic_proto_java = JADX_SOURCES / "cn/icomon/icbleprotocol/ICBleProtocol.java"
    ic_weight_data = JADX_SOURCES / "cn/icomon/icdevicemanager/model/data/ICWeightData.java"
    ic_user_info = JADX_SOURCES / "cn/icomon/icdevicemanager/model/device/ICUserInfo.java"
    ic_alg_mgr = JADX_SOURCES / "cn/icomon/icdevicemanager/common/ICAlgorithmManager.java"
    ic_alg_impl = JADX_SOURCES / "cn/icomon/icdevicemanager/manager/algorithms/ICBodyFatAlgorithmsImpl.java"
    ic_common = JADX_SOURCES / "cn/icomon/icdevicemanager/common/ICCommon.java"
    icomon_repo = JADX_SOURCES / "com/nurecausa/drtrustscaleconnect/repository/scale/IcomonRepositoryImp.java"
    scale_calc = JADX_SOURCES / "com/nurecausa/drtrustscaleconnect/utils/ScaleCalculateUtils.java"
    convert_utils = JADX_SOURCES / "com/nurecausa/drtrustscaleconnect/ConvertUtils.java"

    # Extract protocol versions from ICBleProtocol.java
    proto_versions = []
    if ic_proto_java.exists():
        for idx, line in enumerate(ic_proto_java.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            m = re.match(r'^\s*(ICBleProtocolVer[A-Za-z0-9_]+)\s*(?:\((\d+)\))?', line)
            if m:
                proto_versions.append({"name": m.group(1), "code": int(m.group(2)) if m.group(2) else None, "line": idx})

    # Extract ICBFAType constants
    bfa_types = []
    ic_const = JADX_SOURCES / "cn/icomon/icdevicemanager/model/other/ICConstant.java"
    if ic_const.exists():
        for idx, line in enumerate(ic_const.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            m = re.match(r'^\s*(ICBFAType[A-Za-z0-9_]+)\((\d+)\)', line)
            if m:
                bfa_types.append({"name": m.group(1), "value": int(m.group(2)), "line": idx})

    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "calculation_architecture": {
            "primary_bia_engine": "Native JNI library libICBodyFatAlgorithms.so (com.icomon.icbodyfatalgorithms.ICBodyFatAlgorithms)",
            "secondary_postprocessing": [
                "cn.icomon.icdevicemanager.common.ICAlgorithmManager (BMI via ICCommon.ceil truncated to 1 decimal, invokes ICBodyFatAlgorithms.calc / calc_other)",
                "com.nurecausa.drtrustscaleconnect.repository.scale.IcomonRepositoryImp (defaults imp<=0 to 552.0 for reCalcBodyFatWithWeightData; computes muscleMass, fatFreeMass; formats via ConvertUtils.formatDouble)",
                "com.nurecausa.drtrustscaleconnect.utils.ScaleCalculateUtils (Watson water formula, standard weight, obesity level helpers)",
            ],
            "remote_server_calculations": "None observed. FatScaleDataRequest uploads already-calculated body composition fields to POST scale/reading/add (CaloriesTrackerApiInterface.saveFatSclaeData).",
            "native_libraries_in_base_apk": "Absent from input/apk/DrTrust 360.apk due to Play App Bundle ABI split (android:requiredSplitTypes=\"base__abi,base__density\"); must be pulled from ABI split APK on device.",
        },
        "ic_body_fat_algorithms_jni": {
            **extract_native_methods(ic_bfa_java),
            "params_class_file": rel_path(ic_bfa_params),
            "params_fields": extract_public_fields(ic_bfa_params),
            "result_class_file": rel_path(ic_bfa_result),
            "result_fields": extract_public_fields(ic_bfa_result),
            "bfa_types": bfa_types,
        },
        "ic_ble_protocol_jni": {
            **extract_native_methods(ic_proto_java),
            "protocol_versions": proto_versions,
        },
        "sdk_models": {
            "ICWeightData": {
                "file": rel_path(ic_weight_data),
                "fields": extract_public_fields(ic_weight_data),
            },
            "ICUserInfo": {
                "file": rel_path(ic_user_info),
                "fields": extract_public_fields(ic_user_info),
            },
        },
        "java_calculation_components": {
            "ICAlgorithmManager": extract_native_methods(ic_alg_mgr),
            "ICBodyFatAlgorithmsImpl": {"file": rel_path(ic_alg_impl)} if ic_alg_impl.exists() else {},
            "ICCommon": extract_native_methods(ic_common),
            "IcomonRepositoryImp": extract_native_methods(icomon_repo),
            "ScaleCalculateUtils": extract_native_methods(scale_calc),
            "ConvertUtils": extract_native_methods(convert_utils),
        },
        "reference_assets": {
            "welland_8_electrode_spreadsheet": "analysis/algorithms/Welland_Eight-electrode_algorithm_standard.json",
        },
    }


def main() -> None:
    components = build_components_inventory()
    write_json(ANALYSIS_DIR / "apk-metadata" / "components_inventory.json", components)

    ble = build_ble_inventory()
    write_json(ANALYSIS_DIR / "bluetooth" / "ble_inventory.json", ble)

    api = build_api_endpoints_inventory()
    write_json(ANALYSIS_DIR / "strings" / "api_endpoints.json", api)

    algos = build_algorithms_inventory()
    write_json(ANALYSIS_DIR / "algorithms" / "algorithms_inventory.json", algos)

    print(
        f"Generated inventories:\n"
        f"  components: {len(components['activities'])} activities, {len(components['services'])} services, "
        f"{len(components['ble_related_permissions'])} BLE permissions\n"
        f"  ble: {len(ble['device_type_mapping'])} scale models, {len(ble['icomon_scale_workers'])} Icomon scale workers, "
        f"{len(ble['bluetooth_api_entrypoints'])} BLE entrypoints\n"
        f"  api: {len(api['scale_and_product_endpoints'])} scale/product endpoints / {api['all_retrofit_endpoints_count']} total\n"
        f"  algorithms: {len(algos['ic_body_fat_algorithms_jni'].get('native_methods', []))} BIA JNI methods, "
        f"{len(algos['ic_ble_protocol_jni'].get('native_methods', []))} BLE protocol JNI methods"
    )


if __name__ == "__main__":
    main()
