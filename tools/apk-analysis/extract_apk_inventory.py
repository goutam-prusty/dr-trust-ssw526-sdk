"""Static APK metadata, manifest, assets, and DEX pre-inventory extractor.

Reads the immutable APK under input/apk/ using androguard, zipfile, and openpyxl
and generates structured JSON/XML/text reports under analysis/.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import re
import zipfile
from pathlib import Path
from typing import Any

from androguard.core.apk import APK
from androguard.core.dex import DEX
from loguru import logger
import openpyxl

# Silence noisy androguard debug logs
logger.remove()
logging.getLogger("androguard").setLevel(logging.WARNING)

DEFAULT_APK = Path("input/apk/DrTrust 360.apk")

UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
URL_RE = re.compile(r"https?://[^\s\"'<>\\]+")
KEYWORDS = [
    "ssw526",
    "w526",
    "526",
    "legend",
    "welland",
    "icomon",
    "yolanda",
    "qingniu",
    "qnscale",
    "chipsea",
    "ailink",
    "elink",
    "lefu",
    "vtrump",
    "drtrust",
    "nureca",
    "bluetooth",
    "bluetoothgatt",
    "writecharacteristic",
    "readcharacteristic",
    "oncharacteristicchanged",
    "onservicesdiscovered",
    "scancallback",
    "impedance",
    "bodyfat",
    "visceral",
    "muscle",
    "bmr",
    "protein",
    "bonemass",
    "water",
    "subcutaneous",
    "metabolic",
    "algorithm",
    "calculate",
    "eight-electrode",
]


def sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of a file without modifying it."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def inspect_excel_asset(data: bytes) -> dict[str, Any]:
    """Extract sheet names and sample rows from an embedded Excel workbook."""
    from io import BytesIO

    wb = openpyxl.load_workbook(BytesIO(data), data_only=False)
    sheets: dict[str, Any] = {}
    for name in wb.sheetnames:
        ws = wb[name]
        rows = []
        for row in ws.iter_rows(values_only=True):
            if any(v is not None for v in row):
                rows.append([str(v) if v is not None else "" for v in row])
        sheets[name] = {
            "max_row": ws.max_row,
            "max_column": ws.max_column,
            "non_empty_rows": rows[:200],
        }
    return sheets


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract APK metadata and DEX inventory.")
    parser.add_argument("--apk", type=Path, default=DEFAULT_APK)
    parser.add_argument("--out", type=Path, default=Path("analysis"))
    args = parser.parse_args()

    apk_path = args.apk.resolve()
    out_root = args.out.resolve()
    (out_root / "apk-metadata").mkdir(parents=True, exist_ok=True)
    (out_root / "manifest").mkdir(parents=True, exist_ok=True)
    (out_root / "strings").mkdir(parents=True, exist_ok=True)
    (out_root / "algorithms").mkdir(parents=True, exist_ok=True)
    (out_root / "bluetooth").mkdir(parents=True, exist_ok=True)

    apk = APK(str(apk_path))
    manifest_xml = apk.get_android_manifest_axml().get_xml()
    (out_root / "manifest" / "AndroidManifest.xml").write_bytes(manifest_xml)

    manifest_etree = apk.get_android_manifest_xml()
    meta_data = []
    for elem in manifest_etree.findall(".//meta-data"):
        meta_data.append(dict(elem.attrib))

    with zipfile.ZipFile(apk_path, "r") as zf:
        zip_entries = [
            {
                "name": info.filename,
                "size": info.file_size,
                "compressed_size": info.compress_size,
            }
            for info in zf.infolist()
        ]
        native_libs = [e for e in zip_entries if e["name"].startswith("lib/")]
        assets = [e for e in zip_entries if e["name"].startswith("assets/")]

        for asset in assets:
            if asset["name"].lower().endswith(".xlsx"):
                excel_data = zf.read(asset["name"])
                excel_summary = inspect_excel_asset(excel_data)
                safe_name = Path(asset["name"]).stem.replace(" ", "_") + ".json"
                (out_root / "algorithms" / safe_name).write_text(
                    json.dumps(excel_summary, indent=2, ensure_ascii=False),
                    encoding="utf-8",
                )

    metadata = {
        "filename": apk_path.name,
        "size_bytes": apk_path.stat().st_size,
        "sha256": sha256_file(apk_path),
        "package_name": apk.get_package(),
        "app_name": apk.get_app_name(),
        "version_name": apk.get_androidversion_name(),
        "version_code": apk.get_androidversion_code(),
        "min_sdk": apk.get_min_sdk_version(),
        "target_sdk": apk.get_target_sdk_version(),
        "max_sdk": apk.get_max_sdk_version(),
        "permissions": sorted(set(apk.get_permissions())),
        "activities": sorted(apk.get_activities()),
        "services": sorted(apk.get_services()),
        "receivers": sorted(apk.get_receivers()),
        "providers": sorted(apk.get_providers()),
        "meta_data": meta_data,
        "dex_files": sorted(apk.get_dex_names()),
        "native_libs": native_libs,
        "assets": assets,
        "total_zip_entries": len(zip_entries),
    }
    (out_root / "apk-metadata" / "apk_metadata.json").write_text(
        json.dumps(metadata, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (out_root / "apk-metadata" / "zip_non_res_entries.json").write_text(
        json.dumps(
            [e for e in zip_entries if not e["name"].startswith("res/")],
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    # Scan DEX files for packages, classes, UUIDs, URLs, and domain keywords
    package_counts: dict[str, int] = {}
    interesting_classes: list[dict[str, str]] = []
    uuids_found: dict[str, list[str]] = {}
    urls_found: dict[str, list[str]] = {}
    keyword_hits: dict[str, list[dict[str, str]]] = {kw: [] for kw in KEYWORDS}

    class_filter_terms = (
        "scale",
        "ble",
        "bluetooth",
        "weight",
        "fat",
        "body",
        "impedance",
        "welland",
        "yolanda",
        "qn",
        "icomon",
        "chipsea",
        "drtrust",
        "nureca",
        "ssw",
        "526",
        "legend",
        "gatt",
        "device",
        "measure",
        "algo",
        "calc",
        "bia",
    )

    for dex_name in sorted(apk.get_dex_names()):
        dex_bytes = apk.get_dex() if dex_name == "classes.dex" else apk.get_file(dex_name)
        dex = DEX(dex_bytes)
        for cls in dex.get_classes():
            cname = cls.get_name()  # Lpkg/Class;
            clean = cname.lstrip("L").rstrip(";").replace("/", ".")
            parts = clean.split(".")
            prefix = ".".join(parts[:3]) if len(parts) >= 3 else clean
            package_counts[prefix] = package_counts.get(prefix, 0) + 1
            low = clean.lower()
            if any(t in low for t in class_filter_terms):
                interesting_classes.append({"dex": dex_name, "class": clean})

        for s_raw in dex.get_strings():
            if not isinstance(s_raw, str):
                continue
            s = s_raw.strip()
            if not s or len(s) > 400:
                continue
            if UUID_RE.match(s):
                uuids_found.setdefault(s.lower(), []).append(dex_name)
            for m in URL_RE.findall(s):
                urls_found.setdefault(m, []).append(dex_name)
            slow = s.lower()
            for kw in KEYWORDS:
                if kw in slow and len(keyword_hits[kw]) < 250:
                    keyword_hits[kw].append({"dex": dex_name, "string": s})

    package_summary = sorted(
        [{"package_prefix": k, "class_count": v} for k, v in package_counts.items()],
        key=lambda x: x["class_count"],
        reverse=True,
    )
    (out_root / "apk-metadata" / "dex_package_summary.json").write_text(
        json.dumps(package_summary, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (out_root / "bluetooth" / "interesting_classes.json").write_text(
        json.dumps(interesting_classes, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (out_root / "bluetooth" / "dex_uuids.json").write_text(
        json.dumps(
            {k: sorted(set(v)) for k, v in sorted(uuids_found.items())},
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    (out_root / "strings" / "dex_urls.json").write_text(
        json.dumps(
            {k: sorted(set(v)) for k, v in sorted(urls_found.items())},
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    (out_root / "strings" / "dex_keyword_hits.json").write_text(
        json.dumps(keyword_hits, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(f"Done. Classes matched: {len(interesting_classes)}, UUIDs: {len(uuids_found)}, URLs: {len(urls_found)}")


if __name__ == "__main__":
    main()
