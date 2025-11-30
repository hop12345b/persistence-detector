\
# simulate_artifacts.py
# Script tạo file JSON mô phỏng artifacts (dùng khi không chạy trên Windows / không có quyền)
import json
from datetime import datetime
def now():
    return datetime.utcnow().isoformat() + "Z"
sample = {
    "scan_id": "simulated-scan-001",
    "collected_at": now(),
    "artifacts": [
        {"type":"registry_run","root":"HKCU","key_path":"Software\\Microsoft\\Windows\\CurrentVersion\\Run","name":"ChromeUpdate","value":"C:\\Users\\User\\AppData\\chromeupdater.exe","collected_at":now()},
        {"type":"service","name":"svch0st","image_path":"C:\\Users\\User\\AppData\\svchost.exe","start":2,"collected_at":now()},
        {"type":"startup_file","path":"C:\\Users\\User\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\update.lnk","name":"update.lnk","collected_at":now()},
        {"type":"scheduled_task","taskname":"\\Microsoft\\Windows\\Defender\\WindowsUpdate","status":"Ready","author":"User","raw":{"Task To Run":"powershell -EncodedCommand ABCDEF==" },"collected_at":now()}
    ]
}
with open("scan_output.json","w",encoding="utf-8") as f:
    json.dump(sample,f,indent=2,ensure_ascii=False)
print("Wrote simulated scan_output.json")
