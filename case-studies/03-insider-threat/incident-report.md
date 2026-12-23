# Case 03 — Incident Report: ZIP File Transfer Alert

**Case ID:** SOC-CASE03  
**Ngày kiểm thử:** 10/12/2026  
**Alert:** Wazuh custom rule `100510`  
**Môi trường:** Home SOC lab  
**Disposition:** Hoạt động kiểm thử được xác định; alert khớp điều kiện rule.

## 1. Incident Summary

Wazuh ghi nhận cảnh báo khi tiến trình `curl.exe` trên Windows 10 sử dụng tham số form upload để gửi tệp `Personal_Backup_RULETEST.zip` tới HTTP server trên Kali. Đây là hoạt động mô phỏng trong môi trường lab được phép kiểm thử.

Mình xem dữ liệu cảnh báo, đối chiếu với log HTTP server và các lần kiểm thử liên quan để xác định hành vi mà rule phát hiện và kết quả quan sát được.

## 2. Alert Details

| Trường | Giá trị |
| --- | --- |
| Rule ID | `100510` |
| Rule level | `8` |
| Nguồn sự kiện | Sysmon Process Creation (Event ID 1) |
| Máy nguồn | Windows 10 — `192.168.23.144` |
| Tài khoản | `CLIENT\lab_employee` |
| Process image | `C:\Windows\System32\curl.exe` |
| Tệp trong command line | `Personal_Backup_RULETEST.zip` |
| Đích trong command line | `192.168.23.129:8000/upload` |
| Timestamp trên Wazuh Dashboard | 10/12/2026 21:42:16.750 |
| Lần kiểm thử | RULETEST |

Minh chứng: [Command line và dữ liệu tiến trình](evidence/07-alert100510.png) · [Rule ID, level và timestamp](evidence/08-alert100510.png).

## 3. Investigation and Evidence Analysis

### 3.1. Xác định hành vi kích hoạt cảnh báo

Dữ liệu tiến trình trong alert cho thấy `curl.exe` được thực thi với tham số upload form và tên tệp ZIP. Các trường `win.eventdata.image` và `win.eventdata.commandLine` tương ứng với điều kiện đã cấu hình trong [rule 100510](rules/local_rules.xml).

Alert xác nhận điều kiện phát hiện về tiến trình và dòng lệnh. Để đánh giá request tại máy nhận, mình xem thêm HTTP server log thay vì chỉ dựa vào alert.

### 3.2. Đối chiếu log phía máy nhận

HTTP server trên Kali ghi nhận POST của RULETEST lúc **09:42:15 ngày 10/12/2026** theo server log, với HTTP status `204`.

Đối chiếu tên tệp và thông tin kết nối cho thấy sự kiện Wazuh và request phía máy nhận phù hợp với kịch bản RULETEST.

Timestamp trên dashboard và server log được giữ theo từng nguồn hiển thị. Chênh lệch thời gian giữa hai nguồn không được dùng để tính độ trễ phát hiện.

Minh chứng: [HTTP server log trên Kali](evidence/06-kali.png).

### 3.3. Đối chiếu với lần kiểm thử truyền tệp

RUN01 là một lần gửi tệp riêng, được dùng để kiểm tra kết quả truyền và tính toàn vẹn của bản ZIP.

| Nguồn | Bằng chứng |
| --- | --- |
| Windows | SHA-256 của `Personal_Backup_RUN01.zip` |
| Kali | POST `/upload` lúc 08:59:26 ngày 10/12/2026, HTTP 204; tệp ZIP nhận được có kích thước 515 byte |
| Hai đầu | Cùng giá trị SHA-256 |

```text
1c462bd6d65a1197b1458482de583cf31a3d210f200184872fe747ee00ea90b6
```

Giá trị hash trùng nhau xác nhận bản ZIP được kiểm tra trên Windows và bản ZIP tại Kali có cùng nội dung. Kết quả hash thuộc RUN01; alert `100510` đang được phân tích thuộc RULETEST.

Minh chứng: [Hash trên Windows](evidence/01-staging_hash.png) · [Hash và tệp trên Kali](evidence/02-RUN01.png) · [Sysmon Event 1](evidence/03-id1.png) · [Sysmon Event 3](evidence/04-id3.png).

## 4. Alert Assessment

| Nội dung đánh giá | Kết quả |
| --- | --- |
| Hành vi được phát hiện | Tiến trình curl chạy lệnh form upload tệp ZIP |
| Điều kiện rule | Khớp với alert `100510` |
| Request tại máy nhận | Kali ghi nhận POST của RULETEST, HTTP 204 |
| Bối cảnh | Tài khoản và dữ liệu giả lập; máy nhận thuộc mạng lab |
| Phân loại trong bài thực hành | Cảnh báo khớp điều kiện phát hiện trong hoạt động kiểm thử được phép |

Rule level 8 là mức được cấu hình cho alert Wazuh. Việc đánh giá mức độ nghiêm trọng của một sự cố thực tế cần dựa trên bối cảnh tài khoản, tài sản và dữ liệu liên quan.

## 5. Response Actions and Follow-up Test

Trong lab, mình cấu hình outbound firewall rule trên Windows để kiểm thử kết nối tới HTTP server.

Ảnh PowerShell ghi nhận rule `Lab3 Block Kali Upload 8000` với các thuộc tính `Enabled=True`, `Direction=Outbound`, `Action=Block` và `Profile=Any`.

Trong BLOCKTEST, lệnh gửi `Personal_Backup_BLOCKTEST.zip` tới máy nhận trả về:

```text
curl: (7) Failed to connect
```

Kết quả quan sát là kết nối TCP tới máy nhận không được thiết lập trong lần thử. Ảnh firewall ghi lại cấu hình rule; ảnh terminal ghi lại kết quả kết nối.

Minh chứng: [Cấu hình outbound firewall rule](evidence/09-firewall.png) · [Kết quả BLOCKTEST](evidence/05-blocktest.png).

## 6. Final Disposition

- **RULETEST:** Alert `100510` khớp điều kiện process và command line; HTTP server ghi nhận request tương ứng.
- **RUN01:** Có bằng chứng tệp ZIP tại máy nhận và SHA-256 trùng với máy nguồn.
- **BLOCKTEST:** Ghi nhận cấu hình outbound firewall rule và lỗi kết nối trong lần thử.

Kết luận của case là kết quả kiểm thử rule và đối chiếu log trong môi trường lab, không phải kết luận về một sự cố tuồn dữ liệu thực tế.

[Xem tổng quan và các bước thực hành](README.md)
