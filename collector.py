# collector.py — Advanced Persistence Artifact Collector (v2, with SHA256)
import json
import os
import subprocess
import sys
import csv
import io
import hashlib
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Dict, Any, Optional

try:
    import winreg
except Exception:
    winreg = None

BASE_DIR = Path(os.getcwd())
LOG_FILE = BASE_DIR / "collector_log.jsonl"

def now_iso() -> str:
    return datetime.utcnow().isoformat() + "Z"

def write_log(event: str, detail: Any = "") -> None:
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps({"time": now_iso(), "event": event, "detail": detail}, ensure_ascii=False) + "\n")
    except Exception:
        pass

def sha256_file(p: Path) -> str:
    try:
        h = hashlib.sha256()
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return ""

# ========== 1. Registry Run / RunOnce ==========
def collect_registry_run() -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    if winreg is None:
        return results

    roots = [
        ("HKCU", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        ("HKCU_RunOnce", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        ("HKLM_RunOnce", winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
    ]

    for name, root, path in roots:
        try:
            key = winreg.OpenKey(root, path)
        except Exception:
            continue
        try:
            i = 0
            while True:
                try:
                    vn, vv, vt = winreg.EnumValue(key, i)
                except OSError:
                    break
                results.append({
                    "type": "registry_run",
                    "root": name,
                    "key_path": path,
                    "name": vn,
                    "value": vv,
                    "sha256": "",  # không tính được SHA trực tiếp từ value
                    "collected_at": now_iso(),
                    "category": "registry",
                    "source": "Run/RunOnce key"
                })
                i += 1
        finally:
            try: key.Close()
            except Exception: pass
    write_log("collect_registry_run", f"{len(results)} entries")
    return results

# ========== 2. Windows Services ==========
def collect_services() -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    if winreg is None:
        return results
    base = r"SYSTEM\CurrentControlSet\Services"
    try:
        services_key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base)
    except Exception:
        return results
    i = 0
    while True:
        try:
            svc_name = winreg.EnumKey(services_key, i)
        except OSError:
            break
        i += 1
        try:
            sk = winreg.OpenKey(services_key, svc_name)
            image_path, start_type = "", None
            try: image_path, _ = winreg.QueryValueEx(sk, "ImagePath")
            except Exception: pass
            try: start_type, _ = winreg.QueryValueEx(sk, "Start")
            except Exception: pass
            # SHA256 từ ImagePath nếu là file thực (best effort)
            sha = ""
            try:
                p = Path(os.path.expandvars(str(image_path)).strip('"'))
                if p.exists() and p.is_file():
                    sha = sha256_file(p)
            except Exception:
                pass
            results.append({
                "type": "service",
                "name": svc_name,
                "image_path": image_path,
                "sha256": sha,
                "start": start_type,
                "collected_at": now_iso(),
                "category": "service",
                "source": "HKLM\\SYSTEM\\CurrentControlSet\\Services"
            })
        except Exception:
            continue
    try: services_key.Close()
    except Exception: pass
    write_log("collect_services", f"{len(results)} entries")
    return results

# ========== 3. Startup Folder ==========
def collect_startup_folder() -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    paths = [
        os.path.join(os.getenv("APPDATA") or "", r"Microsoft\Windows\Start Menu\Programs\Startup"),
        os.path.join(os.getenv("PROGRAMDATA") or "", r"Microsoft\Windows\Start Menu\Programs\Startup")
    ]
    for p in paths:
        if not p or not os.path.isdir(p):
            continue
        try:
            for fn in os.listdir(p):
                full = os.path.join(p, fn)
                sha = ""
                try:
                    pf = Path(full)
                    if pf.exists() and pf.is_file():
                        sha = sha256_file(pf)
                except Exception:
                    pass
                results.append({
                    "type": "startup_file",
                    "path": full,
                    "name": fn,
                    "sha256": sha,
                    "collected_at": now_iso(),
                    "category": "startup",
                    "source": p
                })
        except Exception:
            continue
    write_log("collect_startup_folder", f"{len(results)} entries")
    return results

# ========== 4. Scheduled Tasks ==========
def collect_schtasks() -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    try:
        proc = subprocess.run(["schtasks", "/Query", "/FO", "CSV", "/V"], capture_output=True, text=True, timeout=20)
        out = proc.stdout or ""
        if not out.strip():
            raise RuntimeError("schtasks returned empty output")
        reader = csv.DictReader(io.StringIO(out))
        for row in reader:
            taskname = row.get("TaskName") or row.get("Task Name") or ""
            results.append({
                "type": "scheduled_task",
                "taskname": taskname,
                "status": row.get("Status") or "",
                "author": row.get("Author") or "",
                "run_as_user": row.get("Run As User") or row.get("RunAsUser") or "",
                "sha256": "",  # scheduled task command not a file consistently
                "collected_at": now_iso(),
                "category": "task",
                "source": "schtasks"
            })
    except Exception as e:
        results.append({"type": "scheduled_task_unavailable", "error": str(e), "collected_at": now_iso()})
    write_log("collect_schtasks", f"{len(results)} entries")
    return results

# ========== 5. WMI Consumers (basic) ==========
def collect_wmi_consumers() -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    try:
        ps = 'Get-WmiObject -Namespace root\\subscription -Class __EventConsumer | Select-Object Name,Class,CommandLineTemplate,ScriptText | ConvertTo-Json -Depth 3'
        proc = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=20)
        raw = (proc.stdout or "").strip()
        data = json.loads(raw) if raw else []
        if isinstance(data, dict):
            data = [data]
        for c in data:
            results.append({
                "type": "wmi_consumer",
                "name": c.get("Name"),
                "class": c.get("__CLASS") or c.get("Class"),
                "command": c.get("CommandLineTemplate") or c.get("ScriptText") or "",
                "sha256": "",
                "collected_at": now_iso(),
                "category": "wmi",
                "source": "root\\subscription"
            })
    except Exception as e:
        results.append({"type": "wmi_consumer_unavailable", "error": str(e), "collected_at": now_iso()})
    write_log("collect_wmi_consumers", f"{len(results)} entries")
    return results

# ========== 6. COM Hijacking ==========
def collect_com_hijack() -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    if winreg is None:
        return results
    bases = [
        (winreg.HKEY_CLASSES_ROOT, r"CLSID"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes\CLSID")
    ]
    seen = set()
    for hive, base in bases:
        try:
            root = winreg.OpenKey(hive, base)
        except Exception:
            continue
        i = 0
        while True:
            try:
                clsid = winreg.EnumKey(root, i)
            except OSError:
                break
            i += 1
            if clsid in seen:
                continue
            seen.add(clsid)
            dll_path = ""
            try:
                sub = winreg.OpenKey(hive, f"{base}\\{clsid}\\InprocServer32")
                try:
                    val, _ = winreg.QueryValueEx(sub, None)
                    if val:
                        dll_path = str(val)
                except Exception:
                    pass
                try: sub.Close()
                except Exception: pass
            except Exception:
                pass
            if dll_path:
                dll_path = os.path.expandvars(dll_path).strip().strip('"').strip("'")
                sha = ""
                try:
                    p = Path(dll_path)
                    if p.exists() and p.is_file():
                        sha = sha256_file(p)
                except Exception:
                    pass
                # Chỉ thêm những DLL nằm user-space để giảm noise
                if any(x in dll_path.lower() for x in ("appdata", "temp", "roaming", "programdata", "users")):
                    results.append({
                        "type": "com_object",
                        "clsid": clsid,
                        "dll_path": dll_path,
                        "sha256": sha,
                        "collected_at": now_iso(),
                        "category": "com",
                        "source": f"{base}\\{clsid}\\InprocServer32"
                    })
    write_log("collect_com_hijack", f"{len(results)} entries")
    return results

# ========== 7. Recently Modified Executables ==========
def collect_recent_files(hours: int = 24, skip_dirs: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    home = Path(os.getenv("USERPROFILE") or "")
    if not home.exists():
        write_log("collect_recent_files", "userprofile missing")
        return results
    now = datetime.utcnow()
    skip_dirs = [s.lower() for s in (skip_dirs or ["C:\\Windows", "C:\\Program Files", "C:\\Program Files (x86)"])]
    for root, dirs, files in os.walk(home):
        try:
            lower_root = root.lower()
            if any(skip in lower_root for skip in skip_dirs):
                continue
            for fn in files:
                if fn.lower().endswith((".exe", ".dll", ".ps1", ".bat")):
                    try:
                        path = Path(root) / fn
                        mtime = datetime.utcfromtimestamp(path.stat().st_mtime)
                        if now - mtime < timedelta(hours=hours):
                            results.append({
                                "type": "generic_file",
                                "path": str(path),
                                "sha256": sha256_file(path),
                                "modified_time": mtime.isoformat() + "Z",
                                "collected_at": now_iso(),
                                "category": "file",
                                "source": "recent_modification"
                            })
                    except Exception:
                        continue
        except Exception:
            continue
    write_log("collect_recent_files", f"{len(results)} entries (within {hours}h)")
    return results

# ========== Tổng hợp ==========
def collect_all() -> Dict[str, Any]:
    artifacts: List[Dict[str, Any]] = []
    artifacts += collect_registry_run()
    artifacts += collect_services()
    artifacts += collect_startup_folder()
    artifacts += collect_schtasks()
    artifacts += collect_wmi_consumers()
    artifacts += collect_com_hijack()
    artifacts += collect_recent_files(12)

    result = {
        "scan_id": f"scan-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}",
        "collected_at": now_iso(),
        "artifacts": artifacts
    }
    write_log("collect_all", f"Total artifacts: {len(artifacts)}")
    return result

# ========== Lưu file JSON ==========
def save_json(data: Dict[str, Any], path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)

if __name__ == "__main__":
    out = collect_all()
    fn = "scan_output.json"
    if len(sys.argv) > 1:
        fn = sys.argv[1]
    save_json(out, fn)
    print(f"✅ Saved scan results to {fn}")
