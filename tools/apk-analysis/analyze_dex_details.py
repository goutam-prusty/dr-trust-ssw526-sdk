"""Deep DEX cross-reference inspector for DrTrust 360.

Uses androguard DEX parsing (without requiring full decompilation to finish)
to locate exact classes, methods, and string references for SSW526, BLE GATT
callbacks, and body composition algorithms.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from androguard.core.apk import APK
from androguard.core.dex import DEX
from loguru import logger

logger.remove()
logging.getLogger("androguard").setLevel(logging.WARNING)

APK_PATH = Path("input/apk/DrTrust 360.apk")
OUT_DIR = Path("analysis/bluetooth")

SEARCH_TOKENS = (
    "SSW526",
    "SCALE526",
    "scale_526",
    "Smart Scale 526",
    "2f5261f9-14d0-4a09-8793-bb5d477b73a8",
    "CountGetVisceralFat",
    "STABLE_AND_STARTED_MEASURING_IMPEDANCE",
)


def main() -> None:
    apk = APK(str(APK_PATH))
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    token_hits: dict[str, list[dict[str, str]]] = {t: [] for t in SEARCH_TOKENS}
    native_methods: list[dict[str, str]] = []
    target_class_methods: dict[str, list[str]] = {}

    prefixes = (
        "Lcom/nurecausa/drtrustscaleconnect/services/",
        "Lcom/nurecausa/drtrustscaleconnect/ui/activities/smartScale/",
        "Lcn/icomon/icbleprotocol/",
        "Lcom/icomon/icbodyfatalgorithms/",
        "Lcn/icomon/icdevicemanager/manager/algorithms/",
        "Lcn/net/aicare/",
        "Laicare/net/cn/",
        "Lcom/senssun/ssble/",
    )

    for dex_name in sorted(apk.get_dex_names()):
        dex_bytes = apk.get_dex() if dex_name == "classes.dex" else apk.get_file(dex_name)
        dex = DEX(dex_bytes)
        for cls in dex.get_classes():
            cname = cls.get_name()
            collect_methods = any(cname.startswith(p) for p in prefixes)
            if collect_methods and "$" not in cname:
                target_class_methods[cname] = []

            for m in cls.get_methods():
                flags = m.get_access_flags_string()
                m_sig = f"{m.get_name()}{m.get_descriptor()} [{flags}]"
                if "native" in flags:
                    native_methods.append(
                        {"dex": dex_name, "class": cname, "method": m_sig}
                    )
                if collect_methods and "$" not in cname:
                    target_class_methods[cname].append(m_sig)

                code = m.get_code()
                if not code:
                    continue
                bc = code.get_bc()
                for ins in bc.get_instructions():
                    op = ins.get_name()
                    if "const-string" in op:
                        out = ins.get_output()
                        for tok in SEARCH_TOKENS:
                            if tok in out:
                                token_hits[tok].append(
                                    {
                                        "dex": dex_name,
                                        "class": cname,
                                        "method": f"{m.get_name()}{m.get_descriptor()}",
                                        "const_string": out,
                                    }
                                )

    (OUT_DIR / "ssw526_dex_xrefs.json").write_text(
        json.dumps(token_hits, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (OUT_DIR / "native_methods_inventory.json").write_text(
        json.dumps(native_methods, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (OUT_DIR / "scale_sdk_methods.json").write_text(
        json.dumps(target_class_methods, indent=2, sort_keys=True, ensure_ascii=False),
        encoding="utf-8",
    )
    print(
        f"Native methods: {len(native_methods)}, "
        f"Target classes: {len(target_class_methods)}, "
        f"SSW526 hits: {len(token_hits['SSW526'])}, "
        f"SCALE526 hits: {len(token_hits['SCALE526'])}"
    )


if __name__ == "__main__":
    main()
