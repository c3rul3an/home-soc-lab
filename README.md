# SOC L1 Home Lab — Security Monitoring & Detection

Repository ghi lại các dự án cá nhân và bài thực hành thuộc lĩnh vực Security Operations Center (SOC), tập trung vào phân tích log, phát hiện dấu hiệu tấn công, xây dựng custom detection rules và ghi nhận kết quả kiểm thử.

Toàn bộ hoạt động được thực hiện trong môi trường lab phục vụ mục đích học tập.

## Case Studies — Wazuh SIEM

| Case | Nội dung | Tài liệu |
| --- | --- | --- |
| **03 — Simulated Data Transfer** | Mô phỏng truyền tệp ZIP từ Windows sang Kali. Kiểm tra SHA-256, cảnh báo Wazuh `100510` và kết quả kiểm thử chặn kết nối. | [README](case-studies/03-insider-threat/README.md) · [Incident Report](case-studies/03-insider-threat/incident-report.md) |
| **04 — SSH & Windows Authentication Failures** | Phân tích log xác thực SSH trên Ubuntu và Windows Security Event `4625`. Kiểm thử alert mặc định và custom rules `100600`, `100602`, `100603`. | [README](case-studies/04-ssh-rdp-bruteforce/README.md) · [Incident Report](case-studies/04-ssh-rdp-bruteforce/incident-report.md) · [Detection Validation](case-studies/04-ssh-rdp-bruteforce/detection-validation.md) |

## Academic Labs — Network Security

| Lab | Nội dung | Tài liệu |
| --- | --- | --- |
| **01 — Suricata IDS/IPS on pfSense** | Quan sát lưu lượng TCP/HTTP bằng tcpdump, xây dựng custom rules dựa trên HTTP User-Agent và URI. Kiểm tra alert và cơ chế Legacy Mode blocking trên pfSense. | [README](academic-labs/01-suricata-ids-ips/README.md) · [Detection Validation](academic-labs/01-suricata-ids-ips/detection-validation.md) · [Custom Rules](academic-labs/01-suricata-ids-ips/rules/custom.rules) |

## Technical Skills Practiced

- **SIEM & Log Analysis:** Wazuh, Windows Security Event Logs, Sysmon, Linux authentication logs.
- **Network Security:** pfSense, Suricata IDS/IPS, TCP/IP, HTTP, tcpdump.
- **Detection Engineering:** Viết và kiểm thử custom rules trên Wazuh và Suricata.
- **Security Investigation:** Đối chiếu log, timestamp, địa chỉ IP, tài khoản và rule ID.
- **Incident Documentation:** Ghi nhận kết quả phân tích, minh chứng và giới hạn của từng kịch bản.

## Investigation & Detection Workflow

1. Xác định môi trường lab và kịch bản kiểm thử.
2. Tạo lưu lượng hoặc sự kiện cần giám sát.
3. Thu thập và phân tích log hoặc network traffic.
4. Đối chiếu sự kiện với alert trên Wazuh hoặc Suricata.
5. Xây dựng và kiểm thử custom detection rules.
6. Ghi nhận kết quả, minh chứng và giới hạn kiểm thử.

## Custom Detection Rules

- [Wazuh — Case 03](case-studies/03-insider-threat/rules/local_rules.xml)
- [Wazuh — Case 04](case-studies/04-ssh-rdp-bruteforce/rules/local_rules.xml)
- [Suricata — Lab 01](academic-labs/01-suricata-ids-ips/rules/custom.rules)

Các ảnh minh chứng được lưu trong thư mục `evidence/` của từng case hoặc lab.

## Testing Notes & Limitations

- **Case 03:** RUN01 và RULETEST là hai lần thử khác nhau. Alert `100510` thuộc RULETEST; ảnh đối chiếu hash thuộc RUN01.
- **Case 04:** Bài thử Windows được thực hiện trong bối cảnh sử dụng RDP client, nhưng Event `4625` ghi nhận `LogonType=3`. Rule `100602` phát hiện nhiều lần xác thực Windows thất bại.
- **Suricata Lab:** Ghi nhận alert của bốn custom rules và xác nhận source IP xuất hiện trong Blocked Hosts. Chưa xác minh việc ngăn chặn hoàn toàn quá trình tải file EXE.
- Các case và lab phản ánh kết quả thực hành trong môi trường kiểm thử, không phải kinh nghiệm vận hành SOC production.
