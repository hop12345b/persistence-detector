# reporter.py — Advanced Analysis Reporter (v2)
# Tạo báo cáo tổng hợp, biểu đồ thống kê cho Persistence Detector

import json
import os
from datetime import datetime
from collections import Counter, defaultdict
import matplotlib.pyplot as plt
from pathlib import Path

# ====== Đường dẫn ======
BASE_DIR = Path(os.getcwd())
REPORT_DIR = BASE_DIR / "reports"
REPORT_DIR.mkdir(exist_ok=True)
SUMMARY_FILE = REPORT_DIR / "summary.json"

# ====== Hàm tiện ích ======
def now_iso():
    return datetime.utcnow().isoformat() + "Z"

def safe_filename(name: str):
    return "".join(c if c.isalnum() or c in "_-" else "_" for c in name)

def load_analysis_result(path: str):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

# ====== Tạo thống kê tổng hợp ======
def summarize_analysis(data):
    results = data.get("results", [])
    risk_count = Counter()
    type_count = Counter()
    details_by_risk = defaultdict(list)

    for r in results:
        risk = r.get("risk", "Info")
        atype = r.get("artifact", {}).get("type", "unknown")
        name = r.get("artifact", {}).get("name") or r.get("artifact", {}).get("taskname") or r.get("artifact", {}).get("path", "")
        hint = r.get("action_hint", "")
        matched = "; ".join(r.get("matched_rules", []))
        risk_count[risk] += 1
        type_count[atype] += 1
        details_by_risk[risk].append({
            "type": atype,
            "name": name,
            "score": r.get("score"),
            "matched_rules": matched,
            "action_hint": hint
        })

    summary = {
        "analyzed_at": data.get("analyzed_at", now_iso()),
        "scan_id": data.get("scan_id", "unknown"),
        "total_artifacts": len(results),
        "risk_distribution": risk_count,
        "type_distribution": type_count,
        "details_by_risk": details_by_risk
    }

    # Lưu summary JSON
    with open(SUMMARY_FILE, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)

    return summary

# ====== Biểu đồ ======
def plot_distributions(summary):
    try:
        # Biểu đồ 1: Risk Distribution
        risks, counts = zip(*summary["risk_distribution"].items())
        plt.figure(figsize=(6, 4))
        plt.bar(risks, counts)
        plt.title("Phân bố mức độ rủi ro")
        plt.xlabel("Mức rủi ro")
        plt.ylabel("Số lượng")
        plt.tight_layout()
        plt.savefig(REPORT_DIR / "risk_distribution.png")
        plt.close()

        # Biểu đồ 2: Artifact Type Distribution
        types, tcounts = zip(*summary["type_distribution"].items())
        plt.figure(figsize=(7, 4))
        plt.barh(types, tcounts)
        plt.title("Phân bố loại kỹ thuật Persistence")
        plt.xlabel("Số lượng")
        plt.ylabel("Loại artifact")
        plt.tight_layout()
        plt.savefig(REPORT_DIR / "type_distribution.png")
        plt.close()

    except Exception as e:
        print(f"[!] Plot error: {e}")

# ====== Xuất HTML báo cáo ======
def export_html(summary):
    html_path = REPORT_DIR / f"report_{safe_filename(summary['scan_id'])}.html"
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<title>Báo cáo Phân tích Persistence - {summary['scan_id']}</title>
<style>
body {{ font-family: Segoe UI, Arial; margin: 40px; background: #f9f9f9; color: #222; }}
h1, h2, h3 {{ color: #0078D7; }}
table {{ border-collapse: collapse; width: 100%; margin-top: 15px; }}
th, td {{ border: 1px solid #ccc; padding: 6px 8px; text-align: left; }}
th {{ background: #0078D7; color: white; }}
tr:nth-child(even) {{ background: #f2f2f2; }}
img.chart {{ display: block; margin: 20px auto; width: 70%; border: 1px solid #aaa; border-radius: 6px; }}
</style>
</head>
<body>
<h1>Persistence Detector - Báo cáo Phân tích</h1>
<p><b>Thời gian phân tích:</b> {summary['analyzed_at']}</p>
<p><b>Mã quét:</b> {summary['scan_id']}</p>
<p><b>Tổng số artifact:</b> {summary['total_artifacts']}</p>

<h2>1️⃣ Phân bố mức độ rủi ro</h2>
<img src="risk_distribution.png" class="chart" alt="Risk Distribution">
<ul>
{''.join([f"<li><b>{r}:</b> {c}</li>" for r, c in summary['risk_distribution'].items()])}
</ul>

<h2>2️⃣ Phân bố theo loại kỹ thuật Persistence</h2>
<img src="type_distribution.png" class="chart" alt="Type Distribution">

<h2>3️⃣ Chi tiết theo mức độ rủi ro</h2>
""")

        for risk, items in summary["details_by_risk"].items():
            color = {
                "High": "#ff4c4c",
                "Medium": "#ffb84c",
                "Low": "#b4ff4c",
                "Info": "#ccc"
            }.get(risk, "#ddd")
            f.write(f"<h3 style='color:{color}'>{risk} ({len(items)} mục)</h3>\n<table>")
            f.write("<tr><th>Loại</th><th>Tên / Đường dẫn</th><th>Điểm</th><th>Luật khớp</th><th>Gợi ý xử lý</th></tr>\n")
            for i in items:
                f.write(f"<tr><td>{i['type']}</td><td>{i['name']}</td><td>{i['score']}</td><td>{i['matched_rules']}</td><td>{i['action_hint']}</td></tr>\n")
            f.write("</table>\n")

        f.write("</body></html>")

    print(f"✅ Báo cáo HTML: {html_path}")
    return html_path

# ====== Main ======
def generate_report(analysis_json="analysis_output.json"):
    data = load_analysis_result(analysis_json)
    summary = summarize_analysis(data)
    plot_distributions(summary)
    html_path = export_html(summary)
    print("✅ Hoàn tất tạo báo cáo.")
    return html_path

if __name__ == "__main__":
    generate_report()
