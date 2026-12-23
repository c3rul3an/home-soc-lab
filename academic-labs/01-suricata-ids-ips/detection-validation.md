# Detection Validation

Tài liệu ghi lại từng kịch bản kiểm thử và kết quả quan sát được trong bài Suricata IDS/IPS lab. Xem [README](README.md) để biết topology và các bước thiết lập môi trường, hoặc [custom.rules](rules/custom.rules) cho các rule tương ứng.

## 1. Baseline: HTTP connectivity

**Mục đích:** xác nhận Windows Server có thể truy cập HTTP server Kali qua pfSense trước khi kiểm thử detection và blocking.

- Source: Windows Server — `192.168.123.10`.
- Destination: Kali Linux — `192.168.124.10:8080`.
- Công cụ: PowerShell Invoke-WebRequest, tcpdump, Python HTTP server.
- Request quan sát được: HTTP GET tới trang mặc định và `/lab/demo`.

**Kết quả:** HTTP status `200`; tcpdump ghi nhận TCP handshake và HTTP GET `/lab/demo`; HTTP server cũng ghi nhận request `/lab/demo` thành công.

Minh chứng: [tcpdump và HTTP server](evidence/03-tcpdump-and-http-server.png), [PowerShell](evidence/04-http-connectivity.png).

## 2. Test 1 — HTTP User-Agent detection (SID 1000001)

**Điều kiện rule:** HTTP GET từ Windows Server đến Kali TCP/8080, trên TCP flow đã established, hướng tới server, header User-Agent bắt đầu bằng `curl/`.

```suricata
alert http 192.168.123.10 any -> 192.168.124.10 8080 (msg:"Detect WinServer curl to Kali fake web server"; flow:established,to_server; http.method; content:"GET"; http.user_agent; content:"curl/"; startswith; classtype:misc-activity; sid:1000001; rev:1;)
```

**Kịch bản:** tạo HTTP traffic với điều kiện User-Agent của rule. Write-up không ghi lại nguyên văn lệnh curl, nên tài liệu không bổ sung một lệnh giả định.

**Quan sát:** Suricata Alerts có bản ghi:

| Trường | Giá trị |
|---|---|
| Signature | Detect WinServer curl to Kali fake web server |
| SID | 1000001 |
| Source | 192.168.123.10:49597 |
| Destination | 192.168.124.10:8080 |
| Priority | 3 |
| Classification | Misc activity |
| Protocol | TCP |

**Đánh giá:** xác nhận có alert từ rule tương ứng trong lab. User-Agent có thể do client tự đặt, nên alert không tự chứng minh tiến trình thực sự là curl, cũng không chứng minh hành vi độc hại.

Minh chứng: [custom rules](evidence/05-custom-http-rules.png), [HTTP alerts](evidence/07-http-alerts.png).

## 3. Test 2 — HTTP URI detection (SID 1000020)

**Điều kiện rule:** HTTP GET từ nguồn bất kỳ đến HTTP server Kali TCP/8080, với URI bắt đầu bằng `/lab/demo`.

```suricata
alert http any any -> 192.168.124.10 8080 (msg:"LAB HTTP GET /lab/demo to Kali fake web server"; flow:established,to_server; http.method; content:"GET"; http.uri; content:"/lab/demo"; startswith; classtype:misc-activity; sid:1000020; rev:1;)
```

**Kịch bản:** truy cập tài nguyên demo đã tạo trong thư mục `/lab/`.

![Thư mục /lab/ trên HTTP test server](evidence/06-lab-directory.png)

**Quan sát:** Suricata Alerts có bản ghi:

| Trường | Giá trị |
|---|---|
| Signature | LAB HTTP GET /lab/demo to Kali fake web server |
| SID | 1000020 |
| Source | 192.168.123.10:49573 |
| Destination | 192.168.124.10:8080 |
| Priority | 3 |
| Classification | Misc activity |
| Protocol | TCP |

**Đánh giá:** xác nhận có alert theo điều kiện URI. Keyword `startswith` là kiểm tra tiền tố, không phải so khớp URI tuyệt đối. Dữ liệu demo hợp lệ cũng kích hoạt rule, đây là kiểm thử signature chứ không phải kết luận tấn công.

Minh chứng: [packet và server log](evidence/03-tcpdump-and-http-server.png), [custom rules](evidence/05-custom-http-rules.png), [HTTP alerts](evidence/07-http-alerts.png).

## 4. Test 3 — EXE download detection (SID 1000040)

**Điều kiện rule:** HTTP GET tới Kali TCP/8080 có URI kết thúc bằng `.exe`.

```suricata
alert http any any -> 192.168.124.10 8080 (msg:"Detect EXE Download"; flow:established,to_server; http.method; content:"GET"; http.uri; content:".exe"; endswith; classtype:misc-activity; sid:1000040; rev:1;)
```

**Kịch bản:** tạo thêm file `update.exe` trong thư mục `lab` trên Kali, truy cập thư mục `/lab/` trên trình duyệt của Windows Server rồi tải file này. Write-up có ảnh tải file nhưng không có lệnh tạo file hay nội dung file, vì vậy không bổ sung chúng.

![File update.exe hiển thị trong Chrome Downloads](evidence/08-exe-download.png)

![Server nhận GET /lab/update.exe và trả về 200](evidence/09-http-server-download-log.png)

**Quan sát:** Suricata Alerts ghi nhận:

| Trường | Giá trị |
|---|---|
| Signature | Detect EXE Download |
| SID | 1000040 |
| Source | 192.168.123.10:49668 |
| Destination | 192.168.124.10:8080 |
| Priority | 3 |
| Classification | Misc activity |
| Protocol | TCP |

**Đánh giá:** xác nhận alert trong kịch bản tải file qua HTTP. Rule chỉ so khớp phần URI kết thúc bằng `.exe`; không kiểm tra nội dung file, magic bytes, hash hoặc thực thi file. Không có căn cứ xác định file là malware. Action `alert` không phải cơ chế blocking.

Minh chứng: [Chrome Downloads](evidence/08-exe-download.png), [HTTP server log](evidence/09-http-server-download-log.png), [Suricata alert](evidence/10-exe-alert.png).

## 5. Test 4 — Blocking với rule drop (SID 1000050)

### 5.1. Cấu hình Suricata

Trên giao diện pfSense: **Services > Suricata > Interfaces > LAN > LAN Settings**.

| Thiết lập | Giá trị quan sát được |
|---|---|
| Block Offenders | Enabled |
| IPS Mode | Legacy Mode |
| Kill States | Enabled |
| Which IP to Block | SRC (source) |
| Block On DROP Only | Enabled |
| IP Pass List | None |

[Ảnh cấu hình gốc](evidence/11-legacy-block-settings.png).

Custom rule:

```suricata
drop http any any -> 192.168.124.10 8080 (msg:"BLOCK EXE Download"; flow:established,to_server; http.method; content:"GET"; http.uri; content:".exe"; endswith; classtype:misc-activity; sid:1000050; rev:1;)
```

### 5.2. Kịch bản

Giữ kịch bản HTTP download `update.exe` từ Windows Server tới Kali và kiểm tra Suricata Alerts cùng Blocked Hosts.

### 5.3. Quan sát

![Ảnh trình duyệt trong lần kiểm thử blocking](evidence/12-block-test-browser.png)

Hai alert cùng hiển thị thời điểm `01:23:03` trên dashboard, với cùng source/destination:

| SID | Signature | Source | Destination |
|---|---|---|---|
| 1000040 | Detect EXE Download | 192.168.123.10:49932 | 192.168.124.10:8080 |
| 1000050 | BLOCK EXE Download | 192.168.123.10:49932 | 192.168.124.10:8080 |

![Hai alert của kịch bản blocking](evidence/13-drop-rule-alert.png)

Danh sách Blocked Hosts có một bản ghi cho IP `192.168.123.10`, gắn mô tả `BLOCK EXE Download` và SID 1000050.

![Blocked Hosts](evidence/14-blocked-host.png)

### 5.4. Đánh giá kết quả

- **Đã xác nhận:** rule SID 1000050 sinh alert và địa chỉ nguồn xuất hiện trong Blocked Hosts.
- **Chưa xác nhận:** request/file download đang diễn ra có bị chặn hoàn toàn hay không. Ảnh trình duyệt còn hiển thị mục `update (1).exe`; ảnh không chứng minh trạng thái tải thất bại. Không có thử nghiệm kết nối sau khi source bị block hoặc packet capture tương ứng.
- **Cơ chế:** Legacy Mode dùng blocking ở tầng firewall theo địa chỉ IP; không phải bằng chứng Suricata inline drop từng packet. Race/packet leakage có thể xảy ra; không thể suy ra toàn bộ lưu lượng đến file đã bị ngăn chỉ từ Blocked Hosts.

## 6. Tổng kết và các kiểm thử chưa thực hiện

| Kịch bản | Minh chứng xác nhận | Trạng thái |
|---|---|---|
| HTTP connectivity | HTTP 200, TCP/HTTP traffic quan sát được | Đã xác nhận |
| User-Agent detection | Alert SID 1000001 | Đã xác nhận |
| URI detection | Alert SID 1000020 | Đã xác nhận |
| .exe URI detection | Alert SID 1000040 và HTTP server log | Đã xác nhận |
| Blocking trigger | Alert SID 1000050, 1 IP trong Blocked Hosts | Đã xác nhận |
| File download prevention | Thiếu kết quả retest độc lập và packet capture | Chưa xác nhận |

**Các hướng kiểm thử bổ sung (chưa thực hiện trong write-up):**

- Kiểm tra benign traffic và các biến thể User-Agent/URI để đánh giá phạm vi rule và false positives.
- Kiểm tra kết nối mới sau khi source IP bị block, đối chiếu bằng packet capture và HTTP server log.
- Xác minh file tải thành công hay không bằng trạng thái download và kiểm tra file phía client.
- Đo detection/response latency chỉ khi có dữ liệu đồng bộ đồng hồ giữa các máy.

Không có bộ dữ liệu negative test, số liệu false-positive rate, hash file hoặc packet capture dạng PCAP được đính kèm. Giờ hiển thị trên dashboard và server log được giữ nguyên trong ảnh gốc, không dùng để suy ra thời gian phản hồi.

**Ghi chú về custom.rules:** bản text trong write-up có các địa chỉ chép nhầm thuộc dải `192.168.100.51`, `192.168.200.60`, `192.168.200.61`. Tài liệu này chuẩn hóa theo topology, ảnh giao diện rule và alert thực tế: Windows Server `192.168.123.10`, Kali `192.168.124.10`. Message của SID 1000050 dùng `BLOCK EXE Download` theo alert/Blocked Hosts thay vì bản nháp `BLOCK vi thay EXE download`. Không có file cấu hình export để xác nhận chính xác mọi byte của rule cuối cùng; bộ rule tái dựng chưa được chạy lại trong Suricata.

## 7. Evidence index

| File | Nội dung |
|---|---|
| [01-pfsense-interfaces.png](evidence/01-pfsense-interfaces.png) | pfSense console, IP interface |
| [02-topology.png](evidence/02-topology.png) | Mô hình mạng của bài lab |
| [03-tcpdump-and-http-server.png](evidence/03-tcpdump-and-http-server.png) | tcpdump, HTTP server và lưu lượng |
| [04-http-connectivity.png](evidence/04-http-connectivity.png) | Invoke-WebRequest, HTTP 200 |
| [05-custom-http-rules.png](evidence/05-custom-http-rules.png) | Custom HTTP rules |
| [06-lab-directory.png](evidence/06-lab-directory.png) | Thư mục /lab/ và file demo |
| [07-http-alerts.png](evidence/07-http-alerts.png) | Alerts SID 1000001 và 1000020 |
| [08-exe-download.png](evidence/08-exe-download.png) | Chrome Downloads, update.exe |
| [09-http-server-download-log.png](evidence/09-http-server-download-log.png) | GET /lab/update.exe, HTTP 200 |
| [10-exe-alert.png](evidence/10-exe-alert.png) | Alert SID 1000040 |
| [11-legacy-block-settings.png](evidence/11-legacy-block-settings.png) | Cấu hình Legacy Mode |
| [12-block-test-browser.png](evidence/12-block-test-browser.png) | Trình duyệt lúc kiểm thử blocking |
| [13-drop-rule-alert.png](evidence/13-drop-rule-alert.png) | Alerts SID 1000040 và 1000050 |
| [14-blocked-host.png](evidence/14-blocked-host.png) | Blocked Hosts, source IP và SID 1000050 |

