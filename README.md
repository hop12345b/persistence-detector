Persistence Detector - Prototype (Windows)
==========================================

Mô tả
-----
Bộ công cụ nhỏ bằng Python để quét một số vị trí persistence phổ biến trên Windows:
- Registry Run / RunOnce (HKCU & HKLM)
- Windows Services (ImagePath từ registry)
- Startup folders (user & all users), parses .lnk when pywin32 available
- Scheduled Tasks (via schtasks)

Chức năng
---------
- collector.py: thu thập artifacts và lưu JSON
- analyzer.py: rule-based scoring và phân loại risk
- reporter.py: in bảng kết quả và xuất CSV/JSON
- main.py: CLI để chạy scan, xem và xuất báo cáo

Yêu cầu
-------
- Python 3.9+ (khuyến nghị 3.11)
- Trên Windows: chạy với quyền Administrator để truy cập HKLM & services cho đầy đủ
- Cài dependencies: pip install -r requirements.txt

Cách chạy (Windows VM)
----------------------
1. Mở PowerShell (Run as Administrator)
2. Tạo virtualenv (tuỳ chọn):
   python -m venv venv
   .\venv\Scripts\activate
3. Cài dependencies:
   pip install -r requirements.txt
4. Chạy scan mẫu và in kết quả:
   python main.py scan --output results.json
5. Xuất CSV:
   python main.py report --input results.json --csv results.csv

Ghi chú
------
- Nếu không có pywin32, chương trình vẫn chạy nhưng không thể phân tích .lnk nội bộ (sẽ báo 'not available').
- Scheduled Tasks được thu thập bằng lệnh schtasks (cần có trên hệ thống Windows).
- Đây là prototype dùng cho mục đích học tập và demo trong phòng lab, không dùng trên môi trường production.


GUI (Tkinter)
-------------
Chạy giao diện dạng ứng dụng desktop (real-time findings):

    python gui.py

Nút chức năng:
- Scan System: bắt đầu quét và phân tích theo thời gian thực
- Stop Scan: dừng quá trình quét
- Export Report (CSV): xuất kết quả ra CSV
- Clear Results: xoá danh sách kết quả đang hiển thị
