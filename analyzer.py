# analyzer.py — Rule-based Analyzer (lower FP + hash lookup)
import json
import re
import os
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any, Optional

from hash_lookup import lookup_virustotal

LOG_FILE = Path("analysis_log.jsonl")
CONFIG_FILE = Path("analyzer_config.json")

def now_iso() -> str:
    return datetime.utcnow().isoformat() + "Z"

def write_log(entry: Dict[str, Any]) -> None:
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except Exception:
        pass

def _basename_and_norm(s: Optional[str]) -> str:
    if not s:
        return ""
    s = str(s).strip().strip('"').strip("'")
    try:
        p = Path(s)
        if p.name:
            return p.name.lower()
    except Exception:
        pass
    return s.lower()

DEFAULT_CONFIG = {
    "profiles": {
        "default": {
            "thresholds": {"high": 71, "medium": 41},
            "min_positive_signals_for_high": 2,
            "negative_signal_penalty": 40
        }
    },
    "profile_name": "default",
    "whitelist": {
        "paths": [
            "c:\\program files\\",
            "c:\\program files (x86)\\",
            "c:\\windows\\",
            "%windir%\\system32\\"
        ],
        "services": [],
        "publishers": []
    },
    "rule_overrides": {}
}

try:
    CONFIG = json.loads(CONFIG_FILE.read_text(encoding="utf-8")) if CONFIG_FILE.exists() else DEFAULT_CONFIG
except Exception:
    CONFIG = DEFAULT_CONFIG

PROFILE = CONFIG.get("profiles", {}).get(CONFIG.get("profile_name", "default"), DEFAULT_CONFIG["profiles"]["default"])
WHITELIST = CONFIG.get("whitelist", DEFAULT_CONFIG["whitelist"])
RULE_OVERRIDES = CONFIG.get("rule_overrides", {})

RAW_RULES = [
    {"id": "R01", "description": "Run value in user-space path (AppData/Temp/Roaming)", "artifact_type": "registry_run", "field": "value", "pattern": r"(appdata|\\appdata\\|%appdata%|temp|\\temp\\|roaming)", "weight": 30, "signal": "path_user"},
    {"id": "R02", "description": "Run value uses PowerShell encoded command", "artifact_type": "registry_run", "field": "value", "pattern": r"powershell\s+(-enc|-encodedcommand|-e|EncodedCommand)", "weight": 60, "signal": "powershell_exec"},
    {"id": "R03", "description": "Run value masquerading legit name", "artifact_type": "registry_run", "field": "name", "pattern": r"^(update|chrome|host|service|driver)$", "weight": 25, "signal": "suspicious_name"},
    {"id": "R04", "description": "IFEO/Debugger hijack indicator", "artifact_type": "registry_run", "pattern": r"(image file execution options|debugger)", "weight": 80, "signal": "ifeo_debug"},

    {"id": "R05", "description": "Service ImagePath in user profile (non-system folder)", "artifact_type": "service", "field": "image_path", "pattern": r"(\\users\\|\\appdata\\|appdata|users)", "weight": 50, "signal": "service_user_path"},
    {"id": "R06", "description": "Service name typosquatting system process", "artifact_type": "service", "field": "name", "pattern": r"^(svch0st|expl0rer|lsasss|taskh0st|winlog0n|sp00lsv)$", "weight": 70, "signal": "typosquat"},
    {"id": "R07", "description": "Service image path uses LOLBins", "artifact_type": "service", "field": "image_path", "pattern": r"(cmd\.exe|powershell|mshta|rundll32|regsvr32|bitsadmin|wmic)", "weight": 50, "signal": "lolbin_use"},

    {"id": "R08", "description": "Startup script-like extension", "artifact_type": "startup_file", "field": "path", "pattern": r"\.(vbs|bat|ps1|cmd)$", "weight": 30, "signal": "script_startup"},
    {"id": "R09", "description": "Startup executable in user-space with suspicious name", "artifact_type": "startup_file", "field": "path", "pattern": r"(appdata|temp|roaming).*(update|helper|chrome|install).*\.?(lnk|exe|ps1|bat)$", "weight": 40, "signal": "startup_user_path"},

    {"id": "R10", "description": "Task executes PowerShell or LOLBins", "artifact_type": "scheduled_task", "pattern": r"(powershell|EncodedCommand|cmd\.exe|mshta|rundll32)", "weight": 50, "signal": "task_exec"},
    {"id": "R11", "description": "Task created by non-admin user", "artifact_type": "scheduled_task", "field": "author", "pattern": r"(\\user$|\\guest$|localaccount)", "weight": 20, "signal": "task_nonadmin"},

    {"id": "R12", "description": "WMI consumer uses script/command", "artifact_type": "wmi_consumer", "pattern": r"(Activescripteventconsumer|commandlineeventconsumer|powershell|cmd\.exe|cscript|wscript)", "weight": 60, "signal": "wmi_script"},

    {"id": "R13", "description": "COM CLSID -> DLL in user-space path", "artifact_type": "com_object", "field": "dll_path", "pattern": r"(appdata|temp|roaming|public|programdata)", "weight": 40, "signal": "com_non_system"},
    {"id": "R13b", "description": "COM DLL masquerades system DLL name", "artifact_type": "com_object", "field": "dll_path", "pattern": r"(shell32|user32|kernel32|advapi32)\.dll$", "weight": 40, "signal": "dll_masquerade"},

    {"id": "R14", "description": "DLL in non-system dir masquerading system dll", "artifact_type": "dll_file", "field": "path", "pattern": r"(appdata|temp|roaming).*(shell32|user32|kernel32|advapi32)\.dll$", "weight": 80, "signal": "dll_masquerade"},
    {"id": "R15", "description": "Recently modified executable/script", "artifact_type": "generic_file", "field": "path", "pattern": r".*", "weight": 20, "signal": "recent_mod"}
]

for r in RAW_RULES:
    if r["id"] in RULE_OVERRIDES:
        r.update(RULE_OVERRIDES[r["id"]])

RULES: List[Dict[str, Any]] = []
for r in RAW_RULES:
    try:
        compiled = re.compile(r["pattern"], flags=re.IGNORECASE)
    except Exception:
        compiled = re.compile(re.escape(r["pattern"]), flags=re.IGNORECASE)
    entry = dict(r)
    entry["re"] = compiled
    RULES.append(entry)

NEGATIVE_RULES = [
    {"id": "N01", "description": "Path under trusted system folders", "field": "path", "pattern": r"(c:\\program files\\|c:\\windows\\|\\system32\\)", "penalty": PROFILE.get("negative_signal_penalty", 50), "signal": "trusted_path"},
    {"id": "N02", "description": "Whitelisted service name", "field": "name", "pattern": None, "penalty": PROFILE.get("negative_signal_penalty", 40), "signal": "whitelist_service"},
    {"id": "N03", "description": "Signed by trusted publisher", "field": "signed", "pattern": None, "penalty": PROFILE.get("negative_signal_penalty", 60), "signal": "trusted_signature"}
]

def is_path_whitelisted(path: str) -> bool:
    if not path:
        return False
    p = os.path.expandvars(path).lower()
    for w in WHITELIST.get("paths", []):
        if w.lower() in p:
            return True
    return False

def is_service_whitelisted(name: str) -> bool:
    if not name:
        return False
    ln = name.lower()
    for s in WHITELIST.get("services", []):
        if s.lower() == ln:
            return True
    return False

def enrich_file_info(artifact: Dict[str, Any]) -> Dict[str, Any]:
    info: Dict[str, Any] = {}
    p = artifact.get("path") or artifact.get("image_path") or artifact.get("value") or artifact.get("dll_path") or ""
    if p:
        p = os.path.expandvars(str(p)).strip().strip('"').strip("'")
    info["path"] = p
    info["sha256"] = artifact.get("sha256", "")
    try:
        if p and os.path.exists(p):
            info["exists"] = True
            try: info["size"] = os.path.getsize(p)
            except Exception: info["size"] = None
            try: info["mtime"] = os.path.getmtime(p)
            except Exception: info["mtime"] = None
            info["signed"] = False
            info["signer"] = None
        else:
            info["exists"] = False
            info["signed"] = False
            info["signer"] = None
    except Exception:
        info["exists"] = False
        info["signed"] = False
        info["signer"] = None
    return info

def analyze_artifact(artifact: Dict[str, Any], all_artifacts: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    atype = artifact.get("type", "")
    matched: List[str] = []
    matched_snippets: List[Dict[str, str]] = []
    positive_signals: set = set()
    total_positive_score = 0
    total_negative_score = 0

    enrich = enrich_file_info(artifact)

    if enrich.get("path") and is_path_whitelisted(enrich["path"]):
        entry = {
            "artifact": artifact,
            "score": 0,
            "risk": "Info",
            "matched_rules": [],
            "snippets": [],
            "action_hint": "Whitelisted path",
            "enrichment": enrich
        }
        write_log({"timestamp": now_iso(), "artifact_type": atype, "reason": "path_whitelisted", "path": enrich["path"]})
        return entry

    # Hash lookup (VirusTotal)
    sha = artifact.get("sha256") or enrich.get("sha256")
    hash_result = None
    if sha:
        hash_result = lookup_virustotal(sha)
        if hash_result.get("found"):
            stats = hash_result["stats"]
            mal = int(stats.get("malicious", 0))
            sus = int(stats.get("suspicious", 0))
            if mal > 0 or sus > 0:
                total_positive_score += 30
                matched.append("HASH_MALICIOUS")
                matched_snippets.append({"rule_id": "HASH_MALICIOUS", "snippet": f"VirusTotal malicious={mal} suspicious={sus}"})
            else:
                total_negative_score += 30
                matched.append("HASH_CLEAN")
                matched_snippets.append({"rule_id": "HASH_CLEAN", "snippet": "VirusTotal reports clean"})
        elif hash_result.get("error"):
            matched_snippets.append({"rule_id": "HASH_ERROR", "snippet": hash_result["error"]})

    # Positive rules
    for rule in RULES:
        if rule["artifact_type"] != atype:
            continue
        field = rule.get("field")
        hay = ""
        if field:
            hay = artifact.get(field, "")
            if not hay and field == "path":
                hay = artifact.get("value") or artifact.get("image_path") or artifact.get("dll_path") or ""
        else:
            try:
                hay = json.dumps(artifact, ensure_ascii=False)
            except Exception:
                hay = str(artifact)
        if not hay:
            continue
        m = rule["re"].search(str(hay))
        if m:
            rid = rule["id"]
            if rid not in matched:
                matched.append(rid)
                snippet = str(hay)[max(0, m.start()-30):m.end()+30]
                matched_snippets.append({"rule_id": rid, "snippet": snippet})
                weight = rule.get("weight", 0)
                total_positive_score += weight
                positive_signals.add(rule.get("signal", rid))
                write_log({"timestamp": now_iso(), "artifact_type": atype, "rule_id": rid, "rule_desc": rule.get("description"), "weight": weight, "example_snippet": snippet})

    # Negative rules (penalties)
    for nr in NEGATIVE_RULES:
        nid = nr["id"]
        if nr["field"] == "path":
            path_val = enrich.get("path") or artifact.get("path") or artifact.get("image_path") or artifact.get("value") or ""
            if path_val and re.search(nr["pattern"], path_val, flags=re.IGNORECASE):
                total_negative_score += nr.get("penalty", PROFILE.get("negative_signal_penalty", 40))
                write_log({"timestamp": now_iso(), "artifact_type": atype, "negative_rule": nid, "desc": nr["description"], "path": path_val})
        elif nr["field"] == "name":
            name_val = artifact.get("name", "")
            if name_val and is_service_whitelisted(name_val):
                total_negative_score += nr.get("penalty", PROFILE.get("negative_signal_penalty", 40))
                write_log({"timestamp": now_iso(), "artifact_type": atype, "negative_rule": nid, "desc": nr["description"], "name": name_val})
        elif nr["field"] == "signed":
            if enrich.get("signed"):
                total_negative_score += nr.get("penalty", PROFILE.get("negative_signal_penalty", 60))
                write_log({"timestamp": now_iso(), "artifact_type": atype, "negative_rule": nid, "desc": nr["description"], "signer": enrich.get("signer")})

    # Enforcement: require existence for path-based COM/DLL
    def _exists(p: str) -> bool:
        try:
            p = os.path.expandvars(str(p)).strip().strip('"').strip("'")
            return os.path.exists(p)
        except Exception:
            return False

    if "com_object" == atype and ("R13" in matched or "R13b" in matched):
        dllpath = artifact.get("dll_path") or ""
        if not dllpath or not _exists(dllpath):
            for rid in ("R13", "R13b"):
                if rid in matched:
                    w = next((r["weight"] for r in RULES if r["id"] == rid), 40)
                    total_positive_score = max(0, total_positive_score - w)
                    matched.remove(rid)
            matched.append("R13_unverified")
            matched_snippets.append({"rule_id": "R13_unverified", "snippet": f"dll_path missing or not found: {dllpath}"})

    if "R05" in matched:
        ip = artifact.get("image_path") or ""
        if ip and re.search(r"\\windows\\system32\\", ip, flags=re.IGNORECASE):
            w = next((r["weight"] for r in RULES if r["id"] == "R05"), 50)
            total_positive_score = max(0, total_positive_score - w)
            matched.remove("R05")
            matched_snippets.append({"rule_id": "R05_downgraded", "snippet": "image_path under System32"})

    # Context correlation
    if all_artifacts:
        name = artifact.get("name") or artifact.get("taskname") or artifact.get("path") or artifact.get("image_path") or ""
        name_norm = _basename_and_norm(name)
        if name_norm:
            correlated = False
            for other in all_artifacts:
                if other is artifact:
                    continue
                for fld in ("name", "path", "image_path", "value", "taskname"):
                    val = other.get(fld)
                    if not val:
                        continue
                    if name_norm == _basename_and_norm(val):
                        correlated = True
                        break
                if correlated:
                    break
            if correlated:
                total_positive_score += 10
                positive_signals.add("ctx_correlation")
                matched_snippets.append({"rule_id": "CTX_CORRELATION", "snippet": f"correlated name {name_norm}"})
                write_log({"timestamp": now_iso(), "artifact_type": atype, "rule_id": "CTX_CORRELATION", "desc": "correlated name across artifacts", "name": name_norm})

    # Final score + multi-signal
    score_raw = int(max(total_positive_score - total_negative_score, 0))
    score = max(0, min(score_raw, 100))
    pos_signal_count = len(positive_signals)
    high_threshold = PROFILE.get("thresholds", {}).get("high", 71)
    medium_threshold = PROFILE.get("thresholds", {}).get("medium", 41)
    min_for_high = PROFILE.get("min_positive_signals_for_high", 2)

    if score >= high_threshold and pos_signal_count >= min_for_high:
        risk = "High"
    elif score >= medium_threshold:
        risk = "Medium"
    elif score > 0:
        risk = "Low"
    else:
        risk = "Info"

    if score >= high_threshold and pos_signal_count < min_for_high:
        risk = "Medium"
        write_log({"timestamp": now_iso(), "artifact_type": atype, "note": "downgraded_due_to_insufficient_signals", "score": score, "pos_signals": list(positive_signals)})

    if risk == "High":
        hint = "High risk — quarantine/remove after manual verification"
    elif risk == "Medium":
        hint = "Medium risk — investigate and consider isolating or disabling"
    elif risk == "Low":
        hint = "Low risk — monitor"
    else:
        hint = "Informational"

    return {
        "artifact": artifact,
        "score": score,
        "risk": risk,
        "matched_rules": matched,
        "snippets": matched_snippets,
        "positive_signals": sorted(list(positive_signals)),
        "negative_penalty": int(total_negative_score),
        "action_hint": hint,
        "enrichment": enrich,
        "hash_result": hash_result or {}
    }

def analyze_scan(scan_json_path: str) -> Dict[str, Any]:
    with open(scan_json_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    arts = data.get("artifacts", []) or []
    results: List[Dict[str, Any]] = []
    for art in arts:
        try:
            res = analyze_artifact(art, all_artifacts=arts)
        except Exception as e:
            res = {"artifact": art, "score": 0, "risk": "Error", "matched_rules": [], "action_hint": f"analysis error: {e}"}
        results.append(res)
    output = {
        "scan_id": data.get("scan_id", "unknown"),
        "analyzed_at": now_iso(),
        "results": results
    }
    return output

def save_results(out: Dict[str, Any], path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2, ensure_ascii=False)

if __name__ == "__main__":
    inp = "scan_output.json"
    outp = "analysis_output.json"
    import sys
    if len(sys.argv) > 1:
        inp = sys.argv[1]
    if len(sys.argv) > 2:
        outp = sys.argv[2]
    out = analyze_scan(inp)
    save_results(out, outp)
    print(f"✅ Analysis saved to {outp}")
