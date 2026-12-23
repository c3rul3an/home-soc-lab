# Case 03 — Simulated Data Transfer

**Focus:** Wazuh SIEM · Sysmon · Log Analysis · Custom Detection Rule

Mô phỏng tình huống một tài khoản nhân viên gửi tệp ZIP chứa dữ liệu giả lập từ Windows sang máy nhận HTTP trên Kali. Mục tiêu là quan sát hoạt động truyền tệp, phát hiện lệnh upload bằng curl trên Wazuh và kiểm tra kết nối khi cấu hình Windows Firewall.

Toàn bộ hoạt động được thực hiện trong home SOC lab. Máy nhận nằm trong mạng nội bộ, không phải máy chủ trên Internet.

## 1. Lab Environment

| Thiết bị | IP | Vai trò |
| --- | --- | --- |
| Windows 10 | `192.168.23.144` | Máy nguồn, tài khoản `CLIENT\lab_employee`, Sysmon và Windows Firewall |
| Kali Linux | `192.168.23.129` | HTTP server nhận tệp tại TCP port 8000 |
| Wazuh Server | `192.168.23.136` | Thu thập sự kiện và hiển thị cảnh báo |

```mermaid
flowchart LR
    W["Windows 10<br/>192.168.23.144"]
    K["Kali Linux<br/>192.168.23.129:8000"]
    S["Wazuh Server<br/>192.168.23.136"]
    W -->|"HTTP POST /upload"| K
    W -->|"Sysmon events"| S
```

## 2. Lab Workflow

### Chuẩn bị dữ liệu

Tạo kịch bản truyền tệp ZIP với dữ liệu giả lập trong thư mục staging:

- `VIP_Customers.csv`
- `Sales_Report.txt`
- `VIP_Contracts.txt`

[Ảnh thư mục staging và hash trên Windows](evidence/01-staging_hash.png).

### Thiết lập phát hiện

Sử dụng Sysmon Event ID 1 (Process Creation) và Event ID 3 (Network Connection) để quan sát sự kiện trên Windows.

Custom rule Wazuh `100510` được viết dựa trên nhóm `sysmon_event1`, với điều kiện:

- Process image kết thúc bằng `curl.exe`.
- Command line khớp mẫu form upload tệp ZIP theo regex trong rule.

[Xem custom rule](rules/local_rules.xml).

Rule phát hiện dòng lệnh upload bằng curl; thông tin về kết quả truyền tệp được đối chiếu bằng log máy nhận và kiểm tra hash.

## 3. Testing Scenarios

| Lần thử | Mục tiêu | Kết quả |
| --- | --- | --- |
| RUN01 | Kiểm tra truyền tệp từ Windows sang Kali | Tệp ZIP tại Kali có kích thước 515 byte và SHA-256 trùng với bản trên Windows |
| RULETEST | Kiểm thử custom rule | Wazuh ghi nhận alert `100510` (level 8); Kali ghi nhận POST với HTTP status 204 |
| BLOCKTEST | Kiểm tra cấu hình outbound firewall và kết nối tới máy nhận | Firewall rule được ghi nhận với action Block; curl báo lỗi kết nối tới port 8000 |

Ba lần kiểm thử là các kịch bản riêng. Hash của RUN01 và alert của RULETEST được lưu theo đúng lần thử tương ứng.

## 4. Project Outcomes

- Đối chiếu Sysmon, Wazuh alerts và HTTP server log trong kịch bản truyền tệp.
- Viết và kiểm thử một custom Wazuh rule dựa trên process image và command line.
- Kiểm tra SHA-256 của tệp ở hai đầu và ghi nhận kết quả kiểm thử firewall.

**Tools:** Wazuh, Sysmon, Windows, Kali Linux, curl, Windows Firewall.

## 5. Documentation

- [Incident Report — Phân tích alert 100510 và đối chiếu bằng chứng](incident-report.md)
- [Custom Detection Rule](rules/local_rules.xml)
- [Evidence — Ảnh minh chứng gốc](evidence/)

Báo cáo điều tra trình bày chi tiết dữ liệu cảnh báo, kết quả xác minh và đánh giá từng nguồn bằng chứng.
