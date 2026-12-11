# Case 03 — Phát hiện truyền tệp ZIP giả lập trong mạng lab

## 1. Mục tiêu và phạm vi

Mô phỏng tài khoản nhân viên chuẩn bị dữ liệu giả lập, nén thành ZIP và gửi tới một máy nhận trong mạng lab. Windows 10 (`192.168.23.144`) là máy nguồn, Kali (`192.168.23.129`) là máy nhận HTTP, Wazuh Server (`192.168.23.136`) thu thập cảnh báo. Đích nhận nằm trong mạng nội bộ, không phải Internet; hoạt động được cho phép và không đại diện cho sự cố insider thực tế.

Ba lần thử được phân biệt: **RUN01** để kiểm tra tệp đã đến máy nhận, **RULETEST** để kiểm tra alert, và **BLOCKTEST** để quan sát lỗi kết nối.

## 2. Chuẩn bị và kiểm tra tệp

Tài khoản được sử dụng là `CLIENT\lab_employee`, ba tệp giả lập trong staging và SHA-256 của ZIP `Personal_Backup_RUN01.zip`.

![Danh sách tệp staging và hash ZIP trên Windows](evidence/01-staging_hash.png)

## 3. RUN01 — tệp đến máy nhận

Kali ghi nhận POST `/upload` của RUN01 lúc 08:59:26 ngày 10/12/2026 và lưu `Personal_Backup_RUN01.zip`. Tệp trên Kali có kích thước 515 byte; SHA-256 tại hai đầu cùng bằng:

```text
1c462bd6d65a1197b1458482de583cf31a3d210f200184872fe747ee00ea90b6
```

Bản ZIP tại máy nhận giống bản được kiểm tra trên Windows.
![Tệp RUN01 và hash trên Kali](evidence/02-RUN01.png)
![EventID 1 trên Sysmon](evidence/03-id1.png)
![EventID 3 trên Sysmon](evidence/04-id3.png)

## 4. RULETEST — kiểm tra phát hiện

`curl.exe` gửi **`Personal_Backup_RULETEST.zip`** tới `192.168.23.129:8000/upload`; rule `100510` phát alert level `8`. Log máy nhận ghi nhận POST RULETEST và trả `204`.

![Dòng lệnh RULETEST trong Wazuh](evidence/07-alert100510.png)
![Rule ID, mức cảnh báo và timestamp trong Wazuh](evidence/08-alert100510.png)
![Log upload của RUN01 và RULETEST trên Kali](evidence/06-kali.png)

## 5. BLOCKTEST — kết nối thất bại

![Rule firewall block upload](evidence/09-firewall.png)
Lệnh gửi `Personal_Backup_BLOCKTEST.zip` tới cổng 8000 trả `curl: (7) Failed to connect`. Có thể kết luận lần thử này **không thiết lập được kết nối TCP**; chưa thể xác định firewall là nguyên nhân khi thiếu bằng chứng listener và rule firewall tại đúng thời điểm thử.

![Lỗi kết nối trong lần BLOCKTEST](evidence/05-blocktest.png)

## 6. Kết luận và ảnh sẽ bổ sung

- RUN01 có tệp ZIP ở hai đầu với SHA-256 trùng nhau; RULETEST có alert `100510` và log POST trên Kali; BLOCKTEST thất bại khi kết nối cổng 8000.

Rule dùng trong lab: [`rules/local_rules.xml`](rules/local_rules.xml). Báo cáo phân tích và quyết định xử lý: [`incident-report.md`](incident-report.md).
