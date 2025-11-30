# hash_lookup.py — VirusTotal hash lookup integration
import requests

# TODO: đặt API key của bạn tại đây
VT_API_KEY = "fc53c3d6f5da39b6396094c8b762b90c1153b888b61c4083555371f0689c6fd0"

def lookup_virustotal(sha256: str, timeout: int = 15) -> dict:
    """
    Lookup SHA256 on VirusTotal v3 API.
    Returns dict:
      - {"found": True, "stats": {...}} when data returned
      - {"found": False} when 404
      - {"error": "..."} on network/api error
    """
    if not VT_API_KEY or VT_API_KEY.strip() == "YOUR_VIRUSTOTAL_API_KEY":
        return {"error": "Missing VirusTotal API key"}
    url = f"https://www.virustotal.com/api/v3/files/{sha256}"
    headers = {"x-apikey": VT_API_KEY}
    try:
        r = requests.get(url, headers=headers, timeout=timeout)
        if r.status_code == 200:
            data = r.json()
            attrs = data.get("data", {}).get("attributes", {}) if isinstance(data, dict) else {}
            stats = attrs.get("last_analysis_stats", {}) or {}
            verdict = {
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "undetected": stats.get("undetected", 0),
                "harmless": stats.get("harmless", 0),
                "timeout": stats.get("timeout", 0)
            }
            return {"found": True, "stats": verdict}
        elif r.status_code == 404:
            return {"found": False}
        else:
            return {"error": f"HTTP {r.status_code}: {r.text[:200]}"}
    except Exception as e:
        return {"error": str(e)}
