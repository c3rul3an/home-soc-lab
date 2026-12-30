# Home SOC Lab — SIEM, SOAR & Incident Investigation

Portfolio thực hành về giám sát an ninh, detection engineering và điều tra sự cố trong môi trường lab. Repository ghi lại kiến trúc, rule, kết quả kiểm thử cùng giới hạn của từng kịch bản; các kết luận chỉ áp dụng trong phạm vi evidence được lưu.

## 1. Project Overview

Lab chính sử dụng Wazuh SIEM để thu thập log Windows/Linux. Các alert được chọn theo Wazuh integration filter mới được chuyển tiếp đến Shuffle; workflow chuẩn hóa alert và tạo TheHive Alert. Analyst triage, điều tra và tạo/đóng Case thủ công.

```mermaid
flowchart LR
    E["Windows / Linux endpoints"] --> W["Wazuh SIEM"]
    W -->|"Selected alerts only"| S["Shuffle SOAR"]
    S --> A["TheHive Alert"]
    A --> T["Analyst Triage & Investigation"]
    T --> C["Case Closure"]
```

Suricata/pfSense là academic lab riêng, chưa tích hợp vào luồng Wazuh → Shuffle → TheHive.

## 2. Lab Architecture

| Thành phần | Vai trò |
| --- | --- |
| Windows và Linux endpoints | Phát sinh Windows Security Events, Sysmon và Linux authentication logs trong kịch bản lab. |
| Wazuh Server | Thu thập log, áp dụng built-in/custom rules và hiển thị alerts. |
| SOC Automation Server (`soc-automation`) | Chạy Shuffle và TheHive. |
| Shuffle | Nhận alert được chọn, chuẩn hóa field, ánh xạ severity và gửi yêu cầu tạo TheHive Alert. |
| TheHive | Lưu Alert, observables và Case do analyst quản lý. |
| pfSense + Suricata | Mạng thử nghiệm riêng cho traffic HTTP, IDS signatures và Legacy Mode blocking. |

## 3. Case Studies

| Case | Kết quả tiêu biểu | Tài liệu và rules |
| --- | --- | --- |
| **04 — Authentication Failures & SOAR** | Kiểm thử SSH/Windows rules; rule `100602` tương quan 8 lần thất bại trong 240 giây. E2E ghi nhận 9 Event 4625, alert ở sự kiện thứ 8, Shuffle hoàn tất và TheHive Alert được tạo. Analyst hoàn tất 3 investigation tasks và đóng Case với `True Positive`, `Impact: No`. | [README, validation và evidence](case-studies/04-ssh-rdp-bruteforce/README.md) · [Incident report](case-studies/04-ssh-rdp-bruteforce/incident-report.md) · [Wazuh rules](case-studies/04-ssh-rdp-bruteforce/rules/local_rules.xml) |
| **03 — Simulated Data Transfer** | Ba kịch bản riêng: RUN01 xác minh truyền tệp và SHA-256; RULETEST xác minh Wazuh alert `100510` cùng HTTP log; BLOCKTEST ghi nhận firewall rule và lỗi kết nối. | [README](case-studies/03-insider-threat/README.md) · [Incident report](case-studies/03-insider-threat/incident-report.md) · [Wazuh rule](case-studies/03-insider-threat/rules/local_rules.xml) |

## 4. Academic Labs

| Lab | Kết quả tiêu biểu | Tài liệu và rules |
| --- | --- | --- |
| **01 — Suricata IDS/IPS on pfSense** | Quan sát TCP/HTTP bằng tcpdump; xác minh bốn custom SID. Legacy Mode đưa source IP vào Blocked Hosts, nhưng chưa chứng minh chặn hoàn toàn file download. | [README](academic-labs/01-suricata-ids-ips/README.md) · [Custom rules](academic-labs/01-suricata-ids-ips/rules/custom.rules) |

## 5. Technical Skills Practiced

- **SIEM & Log Analysis:** Wazuh, Windows Security Events, Sysmon và Linux authentication logs.
- **Detection Engineering:** xây dựng và kiểm thử custom rules trên Wazuh và Suricata; đọc parent/child relationships, correlation threshold và xác minh alert bằng log nguồn.
- **SOAR Automation:** Shuffle normalization, field mapping và severity mapping.
- **Alert Triage & Classification:** đối chiếu alert với kịch bản, tài khoản, endpoint và event source.
- **Incident Investigation:** correlation theo timestamp, source IP và dữ liệu endpoint; đánh giá phạm vi truy vấn.
- **Case Management:** analyst investigation tasks, MITRE ATT&CK mapping và disposition trong TheHive.
- **Network Security:** pfSense, Suricata, TCP/HTTP và tcpdump.
- **Incident Documentation:** evidence references, timeline, kết quả và giới hạn kết luận.
