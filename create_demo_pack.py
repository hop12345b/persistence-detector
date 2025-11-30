#!/usr/bin/env python3
"""
create_demo_pack.py
Tạo mẫu mô phỏng persistence (SAFE by default).
- Không thay đổi registry, không tạo service, không đăng ký scheduled task, không đặt shortcut vào Startup.
- Tất cả file tạo trong %USERPROFILE%/DemoPersistence
Usage:
  python create_demo_pack.py        # tạo các file mô phỏng
  python create_demo_pack.py --clean  # xóa thư mục DemoPersistence
"""
import os
import json
import getpass
import shutil
from datetime import datetime
import argparse

USER = getpass.getuser()
HOME = os.path.expanduser("~")
BASE = os.path.join(HOME, "DemoPersistence")

MAL_DIR = os.path.join(BASE, "malicious_simulated")
BEN_DIR = os.path.join(BASE, "benign_samples")

def ensure_dirs():
    os.makedirs(MAL_DIR, exist_ok=True)
    os.makedirs(BEN_DIR, exist_ok=True)

def write_bin(path, content=b""):
    with open(path, "wb") as f:
        f.write(content)

def write_text(path, text):
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)

def create_malicious_simulated():
    # 1) Placeholder binary (vô hại)
    write_bin(os.path.join(MAL_DIR, "fake_updater.exe"), b"REM placeholder binary - harmless\n")

    # 2) .reg sample that would add a Run key (file only, do not import)
    reg_content = r"""Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run]
"ChromeUpdater"="\"%USERPROFILE%\\AppData\\Local\\chromeupdater.exe\" --background"
""".replace("%USERPROFILE%", os.path.expanduser("~"))
    write_text(os.path.join(MAL_DIR, "fake_run_entry.reg"), reg_content)

    # 3) Service creation command sample (text)
    sc_cmd = r"""REM sample (DO NOT RUN on host)
sc create svchost_fake binPath= "\"C:\Users\{user}\DemoPersistence\malicious_simulated\fake_updater.exe\"" start= auto DisplayName= "svchost Fake"
REM To remove: sc delete svchost_fake
""".format(user=USER)
    write_text(os.path.join(MAL_DIR, "fake_service_create.cmd"), sc_cmd)

    # 4) Scheduled Task XML (runs PowerShell with "encoded" command)
    # Note: this is just an XML file sample (do NOT register on host)
    sch_xml = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Date>{date}</Date>
    <Author>Demo</Author>
    <Description>Demo scheduled task running encoded PowerShell</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Actions Context="Author">
    <Exec>
      <Command>powershell.exe</Command>
      <Arguments>-NoProfile -WindowStyle Hidden -EncodedCommand {b64}</Arguments>
    </Exec>
  </Actions>
</Task>
""".format(date=datetime.utcnow().isoformat(), b64="U29tZStFbmNvZGVkKFN0cmluZyk=")
    write_text(os.path.join(MAL_DIR, "fake_schtask.xml"), sch_xml)

    # 5) Startup shortcut info and a harmless VBS file (VBS just writes a harmless log)
    vbs_content = r"""Set fso = CreateObject("Scripting.FileSystemObject")
Set f = fso.OpenTextFile("%USERPROFILE%\DemoPersistence\malicious_simulated\fake_vbs_log.txt", 8, True)
f.WriteLine "Demo VBS ran at " & Now()
f.Close
"""
    write_text(os.path.join(MAL_DIR, "payload.vbs"), vbs_content.replace("%USERPROFILE%", os.path.expanduser("~")))

    shortcut_info = (
        "Shortcut example (do NOT place into Startup on host):\n"
        "Target: \"{user_profile}\\DemoPersistence\\malicious_simulated\\payload.vbs\"\n"
        "Description: This is a simulated .lnk that would be placed into Startup to run a VBS payload.\n"
        "If you want to test on a VM, copy the .lnk target path into a real .lnk in the VM's Startup folder.\n"
    ).format(user_profile=os.path.expanduser("~"))
    write_text(os.path.join(MAL_DIR, "fake_startup_shortcut_info.txt"), shortcut_info)

    # 6) simulated_artifacts.json with entries analyzer-like
    artifacts = [
        # Registry Run entry sample (simulated)
        {
            "artifact": {
                "type": "registry_run",
                "name": "ChromeUpdater",
                "path": r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run",
                "value": r'"%USERPROFILE%\AppData\Local\chromeupdater.exe" --background',
                "extra": {"source": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"}
            },
            "score": 0,
            "risk": "High",
            "matched_rules": ["run_key_appdata_exe"]
        },
        # Service sample: image path pointing to user DemoPersistence
        {
            "artifact": {
                "type": "service",
                "name": "svchost_fake",
                "path": r'System\CurrentControlSet\Services\svchost_fake',
                "value": r'"C:\Users\{user}\DemoPersistence\malicious_simulated\fake_updater.exe"'.format(user=USER),
                "extra": {"image_path": r"C:\Users\{user}\DemoPersistence\malicious_simulated\fake_updater.exe".format(user=USER)}
            },
            "score": 0,
            "risk": "High",
            "matched_rules": ["service_nonstandard_path"]
        },
        # Scheduled Task simulated entry
        {
            "artifact": {
                "type": "scheduled_task",
                "name": "DemoPayloadTask",
                "path": r"\\DemoHost\\Tasks\\DemoPayloadTask",
                "value": r'powershell.exe -NoProfile -EncodedCommand U29tZStFbmNvZGVkKFN0cmluZyk=',
                "extra": {"xml_file": "fake_schtask.xml"}
            },
            "score": 0,
            "risk": "High",
            "matched_rules": ["schtask_encoded_ps"]
        },
        # Startup shortcut simulated
        {
            "artifact": {
                "type": "startup_shortcut",
                "name": "DemoStartupVBS",
                "path": r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\Demo.vbs.lnk",
                "value": r'"%USERPROFILE%\DemoPersistence\malicious_simulated\payload.vbs"'
            },
            "score": 0,
            "risk": "High",
            "matched_rules": ["startup_shortcut_user_profile"]
        }
    ]
    # add timestamp
    for a in artifacts:
        a["ts"] = datetime.utcnow().isoformat() + "Z"

    write_text(os.path.join(MAL_DIR, "simulated_artifacts.json"), json.dumps(artifacts, indent=2, ensure_ascii=False))
    print("[+] Created malicious_simulated samples")

def create_benign_samples():
    # benign samples descriptions (text + .reg example)
    write_text(os.path.join(BEN_DIR, "one_drive_service_info.txt"),
               "Example benign service: OneDrive service typically runs from Program Files and is signed.")
    write_text(os.path.join(BEN_DIR, "microsoft_task_info.txt"),
               "Example benign scheduled task: Microsoft\\Windows\\UpdateOrchestrator\\ScheduleScan")
    legit_reg = r"""Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run]
"OneDrive"="\"C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe\" /background"
"""
    write_text(os.path.join(BEN_DIR, "legit_run_entries.reg"), legit_reg)
    print("[+] Created benign_samples")

def create_readme():
    txt = f"""
DemoPersistence - mô phỏng Persistence (AN TOÀN)
Thư mục: {BASE}

Mục tiêu:
- Tạo file mô phỏng kỹ thuật persistence (Registry Run, Service image path, Scheduled Task XML, Startup shortcut)
- Không thay đổi hệ thống khi script chạy (mặc định).
- Nếu bạn muốn thử "thực tế", làm theo hướng dẫn dưới đây trên một VM đã snapshot:

Hướng dẫn (nếu muốn áp vào VM):
1) Copy toàn bộ thư mục DemoPersistence vào VM (không dùng shared folder trừ khi bạn biết rủi ro).
2) IMPORT file .reg (ví dụ fake_run_entry.reg) bằng regedit hoặc reg import (chỉ trên VM).
3) ĐĂNG KÝ scheduled task bằng: schtasks /Create /XML fake_schtask.xml /TN "DemoPayloadTask" (chỉ trên VM).
4) TẠO service bằng lệnh trong fake_service_create.cmd (chỉ trên VM).
5) Đặt shortcut manual vào %APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup nếu muốn test startup.

Rollback trên VM:
- Xóa service: sc delete <name>
- Xóa scheduled task: schtasks /Delete /TN "DemoPayloadTask" /F
- Xóa registry: reg delete "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" /v ChromeUpdater /f
- Revert VM snapshot.

LƯU Ý: KHÔNG CHẠY NHỮNG LỆNH TRÊN TRÊN MÁY THẬT.
"""
    write_text(os.path.join(BASE, "README_SIMULATION.txt"), txt)
    print("[+] Wrote README_SIMULATION.txt")

def cleanup():
    if os.path.exists(BASE):
        shutil.rmtree(BASE)
        print(f"[+] Removed {BASE}")

def main():
    parser = argparse.ArgumentParser(description="Create safe demo persistence artifacts (files only).")
    parser.add_argument("--clean", action="store_true", help="Remove DemoPersistence directory.")
    args = parser.parse_args()

    if args.clean:
        cleanup()
        return

    ensure_dirs()
    create_malicious_simulated()
    create_benign_samples()
    create_readme()
    print(f"[+] Demo created at: {BASE}")
    print("[!] Remember: script did NOT change your system; it only created files for inspection.")

if __name__ == "__main__":
    main()
