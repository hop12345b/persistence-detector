# remediator.py — Real remediation with backup & rollback (with SHA256)
import os
import shutil
import json
import hashlib
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Optional, Dict, Any, Tuple

BASE_DIR = Path(os.getcwd())
EVIDENCE_DIR = BASE_DIR / "evidence"
QUARANTINE_DIR = BASE_DIR / "quarantine"
LOG_FILE = BASE_DIR / "remediation_log.jsonl"

EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)

def now_iso() -> str:
    return datetime.utcnow().isoformat() + "Z"

def sha256_file(p: Path) -> str:
    try:
        h = hashlib.sha256()
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return ""

def write_log(entry: Dict[str, Any]) -> None:
    try:
        def _convert(obj):
            if isinstance(obj, Path): return str(obj)
            if isinstance(obj, dict): return {k: _convert(v) for k, v in obj.items()}
            if isinstance(obj, list): return [_convert(x) for x in obj]
            return obj
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(_convert(entry), ensure_ascii=False) + "\n")
    except Exception:
        pass

def run(cmd: list[str], timeout: int = 20) -> Tuple[int, str, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, shell=False)
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except Exception as e:
        return -1, "", str(e)

def powershell(ps_cmd: str, timeout: int = 25) -> Tuple[int, str, str]:
    return run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_cmd], timeout=timeout)

def safe_copy(src: Path, dst: Path) -> bool:
    try:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        return True
    except Exception:
        return False

def safe_move(src: Path, dst: Path) -> bool:
    try:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src), str(dst))
        return True
    except Exception:
        return False

def _normalize_path(p: str) -> str:
    if not p:
        return ""
    p = p.strip().strip('"').strip("'")
    p = os.path.expandvars(os.path.expanduser(p))
    return p

def backup_registry_value(root_and_path: str, case_id: str) -> Optional[Path]:
    try:
        if not root_and_path:
            return None
        out_dir = EVIDENCE_DIR / case_id
        out_dir.mkdir(parents=True, exist_ok=True)
        out_reg = out_dir / "registry_backup.reg"
        rc, so, se = run(["reg", "export", root_and_path, str(out_reg), "/y"], timeout=30)
        if rc == 0 and out_reg.exists():
            return out_reg
        return None
    except Exception:
        return None

def backup_file(src_path: str, case_id: str) -> Dict[str, Any]:
    result = {"copied": False, "evidence_path": "", "sha256": ""}
    try:
        src_norm = _normalize_path(src_path)
        if not src_norm:
            return result
        src = Path(src_norm)
        if not src.exists() or not src.is_file():
            return result
        dst = EVIDENCE_DIR / case_id / src.name
        ok = safe_copy(src, dst)
        result["copied"] = ok
        if ok:
            result["evidence_path"] = str(dst)
            result["sha256"] = sha256_file(dst)
    except Exception:
        pass
    return result

def quarantine_move(src_path: str, case_id: str) -> Dict[str, Any]:
    try:
        src_norm = _normalize_path(src_path)
        if not src_norm:
            return {"moved": False, "quarantine_path": "", "sha256": ""}
        src = Path(src_norm)
        if not src.exists():
            return {"moved": False, "quarantine_path": "", "sha256": ""}
        dst = QUARANTINE_DIR / case_id / src.name
        if safe_move(src, dst):
            return {"moved": True, "quarantine_path": str(dst), "sha256": sha256_file(dst)}
        return {"moved": False, "quarantine_path": "", "sha256": ""}
    except Exception:
        return {"moved": False, "quarantine_path": "", "sha256": ""}

def _reg_delete_value(root_and_path: str, value_name: str) -> Tuple[int, str, str]:
    if not root_and_path:
        return -1, "", "Missing registry key"
    if not value_name:
        return run(["reg", "delete", root_and_path, "/f"])
    return run(["reg", "delete", root_and_path, "/v", value_name, "/f"])

def remediate_registry_run(artifact: Dict[str, Any], case_id: str) -> Dict[str, Any]:
    root = artifact.get("root", "HKCU")
    key_path = artifact.get("key_path") or artifact.get("path") or ""
    value_name = artifact.get("name") or ""
    value_data = artifact.get("value") or ""
    full_key = f"{root}\\{key_path}".rstrip("\\")
    reg_backup = backup_registry_value(full_key, case_id)
    file_backup = {}
    val_clean = (value_data or "").strip().strip('"').strip("'")
    if val_clean.lower().endswith((".exe", ".dll", ".ps1", ".bat", ".vbs")):
        file_backup = backup_file(val_clean, case_id)
    rc, so, se = _reg_delete_value(full_key, value_name)
    return {
        "action": "registry_delete_value",
        "target": f"{full_key}\\{value_name}",
        "result": "OK" if rc == 0 else "FAIL",
        "stdout": so,
        "stderr": se,
        "evidence": {
            "reg_backup": str(reg_backup) if reg_backup else "",
            "file_backup": file_backup
        },
        "rollback": {"hint": "Use 'reg import registry_backup.reg' to restore key"}
    }

def _sc_stop(name: str): return run(["sc", "stop", name])
def _sc_config_disable(name: str): return run(["sc", "config", name, "start=", "disabled"])
def _sc_delete(name: str): return run(["sc", "delete", name])

def remediate_service(artifact: Dict[str, Any], case_id: str) -> Dict[str, Any]:
    name = artifact.get("name") or ""
    img = artifact.get("image_path") or ""
    svc_key = f"HKLM\\SYSTEM\\CurrentControlSet\\Services\\{name}"
    reg_backup = backup_registry_value(svc_key, case_id)
    file_backup = backup_file(img, case_id) if img else {}
    stop_rc, stop_out, stop_err = _sc_stop(name)
    dis_rc, dis_out, dis_err = _sc_config_disable(name)
    del_rc, del_out, del_err = _sc_delete(name)
    run(["reg", "delete", svc_key, "/f"])
    qmove = quarantine_move(img, case_id) if img else {"moved": False, "quarantine_path": "", "sha256": ""}
    return {
        "action": "service_removed_fully",
        "target": name,
        "result": "OK" if (del_rc == 0 or qmove["moved"]) else "FAIL",
        "stdout": "\n".join([stop_out, dis_out, del_out]).strip(),
        "stderr": "\n".join([stop_err, dis_err, del_err]).strip(),
        "evidence": {
            "reg_backup": str(reg_backup) if reg_backup else "",
            "file_backup": file_backup,
            "quarantine": qmove
        }
    }

def export_task_xml(task_name: str, case_id: str) -> Optional[Path]:
    try:
        if not task_name:
            return None
        out_dir = EVIDENCE_DIR / case_id
        out_dir.mkdir(parents=True, exist_ok=True)
        out_xml = out_dir / "task_backup.xml"
        rc, so, se = run(["schtasks", "/Query", "/TN", task_name, "/XML"], timeout=30)
        if rc == 0 and so:
            out_xml.write_text(so, encoding="utf-8")
            return out_xml
        return None
    except Exception:
        return None

def delete_task(task_name: str):
    return run(["schtasks", "/Delete", "/TN", task_name, "/F"])

def disable_task(task_name: str):
    return run(["schtasks", "/Change", "/TN", task_name, "/Disable"])

def remediate_scheduled_task(artifact: Dict[str, Any], case_id: str, hard_delete: bool = True) -> Dict[str, Any]:
    tn = artifact.get("taskname") or artifact.get("name") or ""
    xml_backup = export_task_xml(tn, case_id)
    if hard_delete:
        rc, so, se = delete_task(tn)
        action = "scheduled_task_delete"
    else:
        rc, so, se = disable_task(tn)
        action = "scheduled_task_disable"
    return {
        "action": action,
        "target": tn,
        "result": "OK" if rc == 0 else "FAIL",
        "stdout": so,
        "stderr": se,
        "evidence": {"xml_backup": str(xml_backup) if xml_backup else ""},
        "rollback": {"hint": "Import XML in Task Scheduler to restore"}
    }

def remediate_startup_file(artifact: Dict[str, Any], case_id: str) -> Dict[str, Any]:
    p = artifact.get("path") or ""
    qmove = quarantine_move(p, case_id)
    return {
        "action": "startup_file_quarantine",
        "target": p,
        "result": "OK" if qmove["moved"] else "FAIL",
        "evidence": {"quarantine": qmove},
        "rollback": {"hint": "Move file back from quarantine if legit."}
    }

def remediate_wmi_consumer(artifact: Dict[str, Any], case_id: str) -> Dict[str, Any]:
    name = artifact.get("name") or ""
    namespace = artifact.get("namespace") or "root\\subscription"
    out_dir = EVIDENCE_DIR / case_id
    out_dir.mkdir(parents=True, exist_ok=True)
    cli_xml = out_dir / f"wmi_{name}.clixml"
    ps_backup = f"Get-WmiObject -Namespace '{namespace}' -Class __EventConsumer | Export-CliXml -Path '{cli_xml}'"
    powershell(ps_backup)
    ps_remove = f"""
    $ns='{namespace}';
    $n='{name}';
    $b = Get-WmiObject -Namespace $ns -Class __FilterToConsumerBinding | Where-Object {{$_.Consumer -match $n}};
    $b | ForEach-Object {{ $_.Delete() }} | Out-Null;
    $c = Get-WmiObject -Namespace $ns -Class __EventConsumer | Where-Object {{$_.Name -eq $n}};
    $c | ForEach-Object {{ $_.Delete() }} | Out-Null;
    """
    rc, so, se = powershell(ps_remove)
    return {
        "action": "wmi_consumer_remove",
        "target": f"{namespace}\\{name}",
        "result": "OK" if rc == 0 else "FAIL",
        "stdout": so,
        "stderr": se,
        "evidence": {"backup_clixml": str(cli_xml) if cli_xml.exists() else ""},
        "rollback": {"hint": "Recreate WMI consumer/binding if required."}
    }

def remediate_file(artifact: Dict[str, Any], case_id: str) -> Dict[str, Any]:
    p = artifact.get("path") or artifact.get("value") or artifact.get("image_path") or ""
    fb = backup_file(p, case_id) if p else {}
    qmove = quarantine_move(p, case_id) if p else {"moved": False, "quarantine_path": "", "sha256": ""}
    return {
        "action": "file_quarantine",
        "target": p,
        "result": "OK" if qmove["moved"] else "FAIL",
        "evidence": {"file_backup": fb, "quarantine": qmove},
        "rollback": {"hint": "Move back from quarantine if legit."}
    }

def remediate_artifact(artifact: Dict[str, Any]) -> Dict[str, Any]:
    case_id = f"CASE-{datetime.utcnow().strftime('%Y%m%d-%H%M%S')}"
    atype = (artifact.get("type") or "").lower()
    if not atype:
        entry = {
            "timestamp": now_iso(),
            "case_id": case_id,
            "artifact": artifact,
            "action": "unknown",
            "result": "FAIL",
            "error": "Missing artifact type"
        }
        write_log(entry)
        return entry
    try:
        if atype == "registry_run":
            result = remediate_registry_run(artifact, case_id)
        elif atype == "service":
            result = remediate_service(artifact, case_id)
        elif atype == "scheduled_task":
            result = remediate_scheduled_task(artifact, case_id, hard_delete=True)
        elif atype == "startup_file":
            result = remediate_startup_file(artifact, case_id)
        elif atype in ("dll_file", "generic_file"):
            result = remediate_file(artifact, case_id)
        elif atype == "wmi_consumer":
            result = remediate_wmi_consumer(artifact, case_id)
        elif atype == "com_object":
            # COM remediation could be risky; generally manual check advised
            result = {"action": "noop", "target": artifact.get("clsid", ""), "result": "FAIL", "stderr": "COM removal not automated", "evidence": {}, "rollback": {}}
        else:
            result = {"action": "noop", "target": atype, "result": "FAIL", "stderr": f"Unsupported type: {atype}", "evidence": {}, "rollback": {}}

        entry = {
            "timestamp": now_iso(),
            "case_id": case_id,
            "artifact": artifact,
            **result
        }
        write_log(entry)
        return entry
    except Exception as e:
        entry = {
            "timestamp": now_iso(),
            "case_id": case_id,
            "artifact": artifact,
            "action": "exception",
            "result": "FAIL",
            "stderr": str(e),
            "evidence": {},
            "rollback": {}
        }
        write_log(entry)
        return entry
