# Suricata IDS/IPS Lab on pfSense

> Academic lab | Network Security Monitoring | HTTP Detection & Blocking

Bài thực hành triển khai Suricata trên pfSense trong môi trường mạng ảo, tạo lưu lượng HTTP giữa Windows Server và Kali Linux, xây dựng custom rules để phát hiện các HTTP request cụ thể và kiểm tra cơ chế chặn địa chỉ IP của pfSense/Suricata.

Đây là bài lab học tập trong môi trường cô lập, không phải kinh nghiệm vận hành SOC thực tế. Các request và file tải xuống là dữ liệu kiểm thử; bài lab không xác minh file chứa mã độc.

## 1. Mục tiêu

- Thiết lập mô hình mạng có pfSense định tuyến giữa hai subnet.
- Kiểm tra HTTP connectivity và quan sát lưu lượng bằng tcpdump.
- Viết custom Suricata rules dựa trên HTTP method, User-Agent và URI.
- Kiểm tra cảnh báo trên giao diện Suricata, đối chiếu source/destination IP, SID và thông tin lưu lượng.
- Kiểm tra chế độ blocking (Legacy Mode), sử dụng rule `drop` và xác nhận source IP xuất hiện trong Blocked Hosts.

## 2. Lab environment

| Thành phần | Interface / địa chỉ | Vai trò |
|---|---|---|
| pfSense 2.7.0-RELEASE | WAN: vtnet0 — 192.168.23.133/24 (DHCP) | Kết nối mạng ngoài của lab |
| pfSense | LAN: vtnet1 — 192.168.123.1/24 | Gateway phía Windows Server; interface giám sát Suricata |
| pfSense | OPT1: vtnet2 — 192.168.124.1/24 | Gateway phía Kali Linux |
| Windows Server | 192.168.123.10 | HTTP client |
| Kali Linux | 192.168.124.10 | HTTP test server, TCP/8080 |

### Network topology

```mermaid
flowchart TB
    Cloud["Cloud0"] ---|"WAN / e0"| FW["pfSense + Suricata"]
    Win["Windows Server<br/>192.168.123.10"] ---|"LAN / e1<br/>192.168.123.1"| FW
    FW ---|"OPT1 / e2<br/>192.168.124.1"| Kali["Kali Linux<br/>192.168.124.10:8080"]
```

![Mô hình mạng gốc trong bài thực hành](evidence/02-topology.png)

[Ảnh cấu hình IP các interface trên pfSense](evidence/01-pfsense-interfaces.png)

## 3. Thiết lập HTTP test server và kiểm tra kết nối

Trên Kali Linux, tạo thư mục chứa dữ liệu demo và mở HTTP server đơn giản bằng Python:

```bash
mkdir -p ~/lab-site && cd ~/lab-site
echo "fake target - lesson demo" > index.html
mkdir -p lab && echo "ok" > lab/demo
sudo python3 -m http.server 8080 --bind 0.0.0.0
```

Lệnh trên được chép từ write-up. Trong ảnh terminal gốc, HTTP server được chạy bằng `python3 -m http.server 8080 --bind 0.0.0.0` không có `sudo`.

Trên Kali, quan sát traffic TCP port 8080 bằng tcpdump với quyền phù hợp (ảnh gốc cho thấy lần đầu chạy thiếu quyền và sau đó chạy lại với quyền root):

```bash
tcpdump -ni any 'tcp port 8080'
```

Trên Windows Server, kiểm tra HTTP bằng PowerShell:

```powershell
Invoke-WebRequest -Uri "http://192.168.124.10:8080" -Verbose
```

**Kết quả quan sát:**

- PowerShell nhận HTTP status code `200` cùng nội dung `fake target - lesson demo`.
- tcpdump hiển thị TCP handshake và HTTP GET tới `/lab/demo` từ Windows Server sang Kali.
- HTTP server log ghi nhận request `GET /lab/demo` với status `200`.

![Quan sát gói tin và server log](evidence/03-tcpdump-and-http-server.png)

[Ảnh kết quả Invoke-WebRequest](evidence/04-http-connectivity.png)

## 4. Custom detection rules

Các rule được thiết lập tại **Services > Suricata > Interfaces > LAN > LAN Rules**, chọn category `custom.rules`. Sau khi tạo lưu lượng, mở **Services > Suricata > Alerts** để kiểm tra alert của LAN instance. Các rule sử dụng giao thức HTTP và flow từ client đến server. Phạm vi kiểm thử là HTTP server tại `192.168.124.10:8080`.

| SID | Action | Điều kiện phát hiện | Kết quả có minh chứng |
|---|---|---|---|
| 1000001 | alert | HTTP GET từ Windows Server, User-Agent bắt đầu bằng `curl/` | Có alert |
| 1000020 | alert | HTTP GET, URI bắt đầu bằng `/lab/demo` | Có alert |
| 1000040 | alert | HTTP GET, URI kết thúc bằng `.exe` | Có alert |
| 1000050 | drop | HTTP GET, URI kết thúc bằng `.exe` | Có alert và source IP trong Blocked Hosts |

- [Custom rules](rules/custom.rules): bản tái dựng từ write-up và ảnh minh chứng, không phải file export từ hệ thống đang chạy. IP được thống nhất theo topology và log thực tế.
- [Ảnh giao diện custom rules cho hai test HTTP đầu tiên](evidence/05-custom-http-rules.png)
- [Chi tiết từng kịch bản và kết quả kiểm thử](detection-validation.md)

### 4.1. HTTP User-Agent và URI

Sau khi tạo lưu lượng HTTP tới server Kali, giao diện Alerts ghi nhận SID 1000001 và SID 1000020 từ `192.168.123.10` đến `192.168.124.10:8080`.

![HTTP User-Agent và URI alerts](evidence/07-http-alerts.png)

### 4.2. Phát hiện HTTP request tải file .exe

Trong write-up, trên Kali tạo thêm file `update.exe` trong thư mục `lab` (không ghi lại lệnh tạo hoặc nội dung file). Windows Server truy cập thư mục `/lab/` trên Kali và tải file này. HTTP server ghi nhận `GET /lab/update.exe` trả về `200`; giao diện Suricata ghi nhận SID 1000040.

![Alert phát hiện URI kết thúc bằng .exe](evidence/10-exe-alert.png)

Rule kiểm tra URI request, không phân tích nội dung file. Kết quả này không đủ để kết luận file là malware hoặc thậm chí là file PE hợp lệ.

### 4.3. Kiểm tra blocking với Legacy Mode

Bật tính năng Block Offenders của Suricata trên LAN, cấu hình **Legacy Mode**, chặn source IP, sử dụng Kill States và Block On DROP Only. Thêm rule action `drop` (SID 1000050) cho HTTP GET có URI kết thúc bằng `.exe`.

![Thiết lập blocking trên pfSense](evidence/11-legacy-block-settings.png)

![Blocked Hosts ghi nhận IP 192.168.123.10](evidence/14-blocked-host.png)

Kết quả: Suricata ghi nhận alert của SID 1000050 và source IP `192.168.123.10` xuất hiện trong danh sách Blocked Hosts. Đây là bằng chứng cơ chế blocking ở mức địa chỉ IP đã được kích hoạt; chưa có đủ bằng chứng rằng lần tải file đang diễn ra đã bị ngăn hoàn toàn. Legacy Mode cũng không đồng nghĩa với inline IPS.

## 5. Kết quả và giới hạn

**Đã thực hành và có minh chứng:**

- Cấu hình môi trường mạng và kiểm tra lưu lượng giữa hai subnet.
- Quan sát TCP/HTTP traffic bằng tcpdump và HTTP server logs.
- Viết custom detection rules theo HTTP method, User-Agent và URI.
- Ghi nhận alert cho bốn SID; xác nhận một địa chỉ nguồn xuất hiện trong Blocked Hosts.
- Đối chiếu alert với địa chỉ IP, port, SID và kịch bản HTTP đã tạo.

**Chưa được chứng minh trong bài lab:**

- Chặn thành công toàn bộ file download, xác minh packet drop bằng packet capture sau khi chặn hoặc kiểm tra lại kết nối.
- Tuning false positives, đo detection accuracy, kiểm tra HTTPS traffic hoặc phân tích malware.
- Vận hành SOC production, phân loại mức độ sự cố theo quy trình thực tế, tự động hóa hoặc tích hợp Suricata vào SIEM.

## 6. Repository contents

```text
01-suricata-ids-ips/
├── README.md
├── detection-validation.md
├── rules/
│   └── custom.rules
└── evidence/
    └── 14 ảnh minh chứng gốc (.png)
```

Các ảnh được trích trực tiếp từ write-up PDF của bài thực hành. Xem [bảng đối chiếu minh chứng](detection-validation.md#7-evidence-index) để theo dõi đầy đủ.

