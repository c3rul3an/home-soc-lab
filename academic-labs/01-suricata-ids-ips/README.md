# Academic Lab — Suricata IDS/IPS on pfSense

Bài lab triển khai Suricata trên pfSense trong mạng ảo, quan sát TCP/HTTP traffic và xác minh bốn custom signatures. Đây là academic lab riêng, không tích hợp vào Wazuh SIEM. Traffic và file tải là dữ liệu kiểm thử; evidence không xác định file là malware.

## 1. Lab Overview

- Xác nhận HTTP connectivity giữa hai subnet qua pfSense.
- Phân tích TCP/HTTP traffic bằng tcpdump và HTTP server logs.
- Xác minh detection theo HTTP User-Agent, URI và request `.exe`.
- Kiểm tra Legacy Mode blocking và trạng thái Blocked Hosts.

## 2. Network Topology & Environment

| Thành phần | Interface / địa chỉ | Vai trò |
| --- | --- | --- |
| pfSense 2.7.0-RELEASE | WAN `vtnet0`, `192.168.23.133/24` (DHCP) | Kết nối WAN trong lab. |
| pfSense | LAN `vtnet1`, `192.168.123.1/24` | Gateway Windows; interface có Suricata. |
| pfSense | OPT1 `vtnet2`, `192.168.124.1/24` | Gateway Kali. |
| Windows Server | `192.168.123.10` | HTTP client. |
| Kali Linux | `192.168.124.10:8080` | HTTP test server. |

```mermaid
flowchart TB
    Cloud["Cloud0"] ---|"WAN / e0"| FW["pfSense + Suricata"]
    Win["Windows Server<br/>192.168.123.10"] ---|"LAN / e1<br/>192.168.123.1"| FW
    FW ---|"OPT1 / e2<br/>192.168.124.1"| Kali["Kali Linux<br/>192.168.124.10:8080"]
```

![Mô hình mạng gốc trong bài thực hành](evidence/02-topology.png) · [IP interfaces trên pfSense](evidence/01-pfsense-interfaces.png)

## 3. Traffic Analysis

HTTP server Python trên Kali lắng nghe TCP/8080; Windows kiểm tra connectivity bằng `Invoke-WebRequest`. tcpdump được dùng để quan sát traffic tới port 8080.

```powershell
Invoke-WebRequest -Uri "http://192.168.124.10:8080" -Verbose
```

Trong terminal evidence, server chạy bằng `python3 -m http.server 8080 --bind 0.0.0.0`; tcpdump filter là `tcp port 8080`. Write-up ghi lệnh server có `sudo`, nhưng ảnh terminal quan sát được không có `sudo`.

Kết quả baseline: HTTP status `200`; tcpdump ghi nhận TCP handshake và HTTP GET `/lab/demo`; HTTP server ghi nhận request thành công. [tcpdump và server log](evidence/03-tcpdump-and-http-server.png) · [PowerShell result](evidence/04-http-connectivity.png)

## 4. Custom Detection Rules

Rules được cấu hình trong Suricata trên LAN. Điều kiện dưới đây mô tả signatures trong [`rules/custom.rules`](rules/custom.rules); file là bản tái dựng từ write-up và screenshots, không phải export từ sensor đang chạy.

| SID | Action | Điều kiện |
| --- | --- | --- |
| `1000001` | `alert` | HTTP GET từ Windows `192.168.123.10` đến Kali `192.168.124.10:8080`, TCP flow established hướng server; User-Agent bắt đầu bằng `curl/`. |
| `1000020` | `alert` | HTTP GET đến Kali TCP/8080, URI bắt đầu bằng `/lab/demo`. |
| `1000040` | `alert` | HTTP GET đến Kali TCP/8080, URI kết thúc bằng `.exe`. |
| `1000050` | `drop` | Cùng điều kiện URI `.exe`, action `drop`, dùng trong Legacy Mode blocking test. |

Trong blocking test, Block Offenders được bật trên LAN, IPS Mode là Legacy Mode, Kill States và Block On DROP Only đều bật, IP cần chặn là source (`SRC`), IP Pass List không có entry.

## 5. Detection & Blocking Validation

Bảng tổng hợp expected và observed results; chi tiết field và evidence được gom theo test để tránh lặp lại cùng một narrative.

| Kịch bản | Expected result | Observed result | Evidence |
| --- | --- | --- | --- |
| Baseline HTTP | Windows truy cập Kali HTTP server qua pfSense. | HTTP `200`; TCP handshake; GET trang mặc định và `/lab/demo` được tcpdump/server log ghi nhận. | [Traffic và server log](evidence/03-tcpdump-and-http-server.png) · [PowerShell](evidence/04-http-connectivity.png) |
| User-Agent — SID `1000001` | Alert cho HTTP GET có User-Agent bắt đầu `curl/`. | Suricata alert `Detect WinServer curl to Kali fake web server`; source `192.168.123.10:49597`, destination `192.168.124.10:8080`, priority 3, `misc-activity`, TCP. User-Agent có thể do client tự đặt; alert không chứng minh process là curl hoặc hành vi độc hại. | [Rules trên UI](evidence/05-custom-http-rules.png) · [Alerts](evidence/07-http-alerts.png) |
| URI prefix — SID `1000020` | Alert cho HTTP GET URI bắt đầu `/lab/demo`. | Alert `LAB HTTP GET /lab/demo to Kali fake web server`; source `192.168.123.10:49573`, destination `192.168.124.10:8080`, priority 3, `misc-activity`, TCP. `startswith` khớp tiền tố, không phải URI tuyệt đối; request demo hợp lệ cũng khớp. | [Demo directory](evidence/06-lab-directory.png) · [Traffic/server log](evidence/03-tcpdump-and-http-server.png) · [Alerts](evidence/07-http-alerts.png) |
| EXE URI — SID `1000040` | Alert cho HTTP GET URI kết thúc bằng `.exe`. | GET `/lab/update.exe` trả HTTP `200`; alert `Detect EXE Download`, source `192.168.123.10:49668`, destination `192.168.124.10:8080`, priority 3, `misc-activity`, TCP. Rule chỉ xét URI, không kiểm tra file content; không chứng minh file là malware. Write-up không cung cấp lệnh tạo file hoặc nội dung file. | [Chrome download](evidence/08-exe-download.png) · [HTTP server log](evidence/09-http-server-download-log.png) · [Alert](evidence/10-exe-alert.png) |
| Legacy Mode — SID `1000050` | Rule `drop` kích hoạt blocking behavior với source IP. | Hai alert SID `1000040` và `1000050` cùng hiển thị lúc `01:23:03`, source `192.168.123.10:49932`, destination `192.168.124.10:8080`. `192.168.123.10` xuất hiện trong Blocked Hosts. Chưa xác minh file download bị chặn hoàn toàn; browser evidence vẫn hiển thị `update (1).exe`. | [Legacy settings](evidence/11-legacy-block-settings.png) · [Browser](evidence/12-block-test-browser.png) · [Alerts](evidence/13-drop-rule-alert.png) · [Blocked Hosts](evidence/14-blocked-host.png) |

Legacy Mode blocking ở mức firewall theo địa chỉ IP không đồng nghĩa Suricata chạy inline IPS hoặc drop từng packet. Blocked Hosts xác nhận IP được đưa vào danh sách; chưa có independent retest, packet capture sau blocking hoặc evidence đủ để kết luận file transfer đã bị ngăn. Timestamp dashboard và HTTP server được giữ theo nguồn; không dùng chúng để suy ra response latency vì không có bằng chứng đồng bộ clock.

## 6. Results & Limitations

- Có evidence cho baseline HTTP và alert của cả bốn SID.
- SID `1000040` chỉ match URI `.exe`, không chứng minh file là malware.
- SID `1000050` tạo alert và đưa source IP vào Blocked Hosts; chặn hoàn toàn file download chưa được xác minh.
- Chưa có negative tests, false-positive measurements, HTTPS inspection, malware analysis hoặc packet capture chứng minh packet drop.
- [`custom.rules`](rules/custom.rules) được tái dựng từ write-up/screenshots, có comment chuẩn hóa IP và message theo topology/UI, chưa được chạy lại trên Suricata.

## 7. Evidence & Rules

| Evidence | Nội dung |
| --- | --- |
| [01-pfsense-interfaces.png](evidence/01-pfsense-interfaces.png) | Địa chỉ các pfSense interfaces. |
| [02-topology.png](evidence/02-topology.png) | Topology mạng của lab. |
| [03-tcpdump-and-http-server.png](evidence/03-tcpdump-and-http-server.png) | tcpdump, HTTP server và request logs. |
| [04-http-connectivity.png](evidence/04-http-connectivity.png) | HTTP connectivity test từ PowerShell. |
| [05-custom-http-rules.png](evidence/05-custom-http-rules.png) | Custom rules trong giao diện. |
| [06-lab-directory.png](evidence/06-lab-directory.png) | Thư mục `/lab/` và file demo. |
| [07-http-alerts.png](evidence/07-http-alerts.png) | Alerts SID `1000001` và `1000020`. |
| [08-exe-download.png](evidence/08-exe-download.png) | Chrome Downloads trong EXE URI test. |
| [09-http-server-download-log.png](evidence/09-http-server-download-log.png) | GET `/lab/update.exe`, HTTP `200`. |
| [10-exe-alert.png](evidence/10-exe-alert.png) | Alert SID `1000040`. |
| [11-legacy-block-settings.png](evidence/11-legacy-block-settings.png) | Legacy Mode settings. |
| [12-block-test-browser.png](evidence/12-block-test-browser.png) | Browser trong blocking test. |
| [13-drop-rule-alert.png](evidence/13-drop-rule-alert.png) | Alerts SID `1000040` và `1000050`. |
| [14-blocked-host.png](evidence/14-blocked-host.png) | Blocked Hosts và source IP. |
