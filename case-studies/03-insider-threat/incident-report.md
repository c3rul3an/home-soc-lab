# Case 03 — Điều tra cảnh báo gửi tệp ZIP trong mạng lab

**Case ID:** SOC-CASE03  
**Môi trường:** Home SOC lab được phép kiểm thử  
**Disposition:** RUN01 có bằng chứng tệp ZIP đến Kali; RULETEST tạo alert Wazuh `100510`; nguyên nhân thất bại của BLOCKTEST chưa xác định.

## 1. Tóm tắt

Tài khoản thử nghiệm `CLIENT\lab_employee` trên Windows 10 chuẩn bị dữ liệu giả lập và gửi `Personal_Backup_RUN01.zip` tới Kali trong mạng lab. SHA-256 của ZIP trên Windows và bản Kali nhận được trùng nhau. Đây là bằng chứng một bản ZIP giống nhau về nội dung đã có ở hai đầu.

Trong lần thử **RULETEST** riêng biệt, Wazuh phát alert `100510` cho dòng lệnh `curl.exe` gửi `Personal_Backup_RULETEST.zip`; Kali cũng ghi nhận POST của RULETEST. Alert đang lưu không thuộc RUN01. Lần **BLOCKTEST** trả lỗi kết nối tới cổng 8000 vì đặt rule cho firewall.

## 2. Phạm vi và nguồn bằng chứng

| Thành phần | Vai trò | Bằng chứng hiện có |
| --- | --- | --- |
| Windows 10 (`192.168.23.144`) | Máy nguồn, `CLIENT\lab_employee` | Ba tệp staging, hash ZIP, dòng lệnh RULETEST trong alert, lỗi BLOCKTEST |
| Kali (`192.168.23.129`) | Máy nhận HTTP trên cổng 8000 | Tệp RUN01, hash, log POST RUN01 và RULETEST |
| Wazuh Server (`192.168.23.136`) | Thu thập và tạo cảnh báo | Ảnh rule `100510`, level `8`, dòng lệnh RULETEST |

Ảnh trong [`evidence/`](evidence/) là ảnh màn hình, không phải bản xuất log đầy đủ. SHA-256 dưới đây là của **ZIP**, không phải của từng tệp nguồn.

## 3. Diễn biến và đánh giá bằng chứng

| Lần thử | Quan sát và thời gian theo nguồn | Kết luận giới hạn |
| --- | --- | --- |
| Chuẩn bị | Ảnh `01-staging_hash.png` cho thấy `VIP_Customers.csv`, `Sales_Report.txt`, `VIP_Contracts.txt` trong staging; PowerShell hiển thị hash của `Personal_Backup_RUN01.zip`. | Chưa có ảnh liệt kê thành viên bên trong ZIP hoặc thao tác nén. |
| RUN01 | Log Kali ghi POST `/upload` từ `.144` lúc **08:59:26, 10/12/2026**, trả `204` và lưu ZIP. Ảnh `02-RUN01.png` hiển thị tệp **515 byte** cùng SHA-256 trùng với Windows. | Có bằng chứng ZIP tới Kali; chưa có alert `100510` của RUN01 trong bộ ảnh. |
| RULETEST | Log Kali ghi POST lúc **09:42:15, 10/12/2026**, trả `204`. Ảnh `03-alert100510.png` chứa lệnh gửi `Personal_Backup_RULETEST.zip`; ảnh `04-alert100510.png` cho thấy rule `100510`, level `8`, timestamp Dashboard **21:42:16.750, 10/12/2026**. | Rule phát alert cho RULETEST. |
| BLOCKTEST | Ảnh `05-blocktest.png` cho thấy `curl: (7) Failed to connect` tới `.129:8000`. | Kết nối TCP không thiết lập do firewall chặn upload. |

SHA-256 của ZIP RUN01 trên Windows và Kali:

```text
1c462bd6d65a1197b1458482de583cf31a3d210f200184872fe747ee00ea90b6
```

## 4. Đánh giá alert 

Rule trong [`rules/local_rules.xml`](rules/local_rules.xml) dựa trên nhóm sự kiện tạo tiến trình Sysmon Event 1: khớp `curl.exe` và đối số dạng `-F files=@...zip`. Nó nhận diện **lệnh chạy**, không kiểm tra HTTP thành công, số byte truyền hoặc tệp có mặt ở máy nhận. Wazuh level `8` là mức của rule.

**Kết luận triage:** RUN01 là một lần truyền ZIP được chứng minh bằng tệp và hash; RULETEST là lần phát alert được chứng minh bằng ảnh Wazuh; BLOCKTEST chứng minh kết nối thất bại. 

