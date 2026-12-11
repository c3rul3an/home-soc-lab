# SOC L1 — Điều tra cảnh báo trong home lab

Đây là nơi mình ghi lại các bài thực hành SOC L1 trên hệ thống lab cá nhân. Mỗi case bắt đầu từ log của máy đích, đối chiếu với alert trên Wazuh, rồi ghi lại cách mình phân tích và xử lý ở vai trò analyst. Toàn bộ hoạt động được thực hiện trên các máy và tài khoản dùng để học tập.

Hiện repository tập trung vào **hai case**:

| Case | Nội dung | Tài liệu |
| --- | --- | --- |
| **03 — Truyền tệp ZIP giả lập** | Windows gửi ZIP tới Kali trong mạng lab. RUN01 có tệp nhận và SHA-256 trùng nhau; RULETEST có alert Wazuh `100510`; BLOCKTEST ghi nhận lỗi kết nối. | [Đọc case 03](case-studies/03-insider-threat/README.md) · [Báo cáo điều tra](case-studies/03-insider-threat/incident-report.md) |
| **04 — Đăng nhập SSH và Windows thất bại** | Ubuntu ghi các lần thử SSH sai; Windows Server ghi Security Event `4625`. Wazuh hiển thị alert mặc định và các rule tự tạo `100600`, `100602`, `100603`. | [Đọc case 04](case-studies/04-ssh-rdp-bruteforce/README.md) · [Báo cáo điều tra](case-studies/04-ssh-rdp-bruteforce/incident-report.md) · [Bảng kiểm thử](case-studies/04-ssh-rdp-bruteforce/detection-validation.md) |

## Mình làm gì trong mỗi case?

1. Xác định máy nguồn, máy đích, tài khoản thử và khoảng thời gian xảy ra sự kiện.
2. Đọc log gốc trước, sau đó đối chiếu timestamp, IP, tài khoản và rule ID trên Wazuh.
3. Kiểm tra kết quả của rule tự tạo trên những lần thử cụ thể.
4. Viết báo cáo ngắn: điều quan sát được, cách xử lý trong lab và ảnh cần bổ sung.

Wazuh là SIEM chính. Case 03 dùng Windows, Sysmon và log máy nhận Kali; case 04 dùng log SSH trên Ubuntu và Windows Security Event. Rule của từng case nằm cạnh báo cáo: [rule case 03](case-studies/03-insider-threat/rules/local_rules.xml) và [rule case 04](case-studies/04-ssh-rdp-bruteforce/rules/local_rules.xml). Ảnh được đặt trong thư mục `evidence/` của chính case đó.

## Ghi chú khi đọc kết quả

- **Case 03:** RUN01 và RULETEST là hai lần thử khác nhau. Alert `100510` đang lưu thuộc RULETEST; ảnh hash hai đầu thuộc RUN01.
- **Case 04:** bài thử Windows được thực hiện trong bối cảnh dùng RDP client, còn các event `4625` được ghi với `LogonType=3`. Rule `100602` được mô tả đúng theo phạm vi: nhiều lần xác thực Windows thất bại.

Các địa chỉ IP và dữ liệu trong bài chỉ thuộc mạng lab. Không đưa mật khẩu, dữ liệu thật hoặc thông tin riêng của người khác vào repository.
