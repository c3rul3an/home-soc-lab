# Case 04 — Điều tra đăng nhập thất bại qua SSH và Windows

Ngày 06/12/2026, mình thực hiện hai bài thử trong home SOC lab: đăng nhập SSH sai nhiều lần trên Ubuntu và đăng nhập Windows sai trên máy chủ domain. Mục tiêu là xem log gốc được ghi thế nào, Wazuh cảnh báo ra sao, rồi kiểm tra các rule tự tạo sau khi thêm vào hệ thống. Các tài khoản và máy dùng trong bài đều thuộc phạm vi lab.

## 1. Môi trường

| Máy | Vai trò |
| --- | --- |
| Kali `192.168.23.129` | Máy phát sinh lần thử SSH |
| `ubuntu-victim` `192.168.23.135` | Máy nhận SSH, gửi log cho Wazuh |
| Máy Windows `192.168.23.1` | Máy thực hiện bài thử đăng nhập Windows |
| `windows-server-01` / DC01 `192.168.23.150` | Máy ghi Security Event `4625` |
| `wazuh-server` | Thu thập log và hiển thị alert |

Thời gian dưới đây ghi theo giờ Việt Nam (UTC+07:00). Ảnh gốc được đặt trong [`evidence/`](evidence/).

## 2. Log gốc và cảnh báo mặc định

Trên Ubuntu, tài khoản thử `soc_case04_invalid` nhận nhiều dòng `Failed password for invalid user` từ IP Kali trong khoảng **14:48:45–14:49:29**. Wazuh có alert mặc định `5712` lúc **14:49:03**, mô tả nhiều lần thử vào tài khoản không tồn tại.

![Các dòng SSH thất bại cho tài khoản không tồn tại](evidence/03-ssh-invalid-user-log.png)

![Alert mặc định 5712 trên Wazuh](evidence/04-ssh-5712-detail.png)

Ở Windows Server, Security Event `4625` ghi nhận lần đăng nhập sai vào `soc-rdp-test` và `Administrator`. Hai bản ghi trong ảnh có `LogonType=3`, IP nguồn `192.168.23.1` và mã phụ `0xC000006A` (mật khẩu sai). Đây là các trường mình dùng để kiểm tra alert sau khi tạo rule.

![Event 4625 của tài khoản thử soc-rdp-test](evidence/11-windows-4625-repeated.png)

![Event 4625 của Administrator](evidence/13-admin-4625.png)

## 3. Kiểm tra các rule tự tạo

Các rule nằm trong [`rules/local_rules.xml`](rules/local_rules.xml). `100600` kế thừa điều kiện SSH của rule `5763`; `100602` dùng rule Windows `60204`; `100603` dùng `60122` và lọc tài khoản `Administrator`.

Trong bài thử SSH với tài khoản có thật `lab`, log Ubuntu ghi các lần `Failed password` từ Kali khoảng **16:25:01–16:25:43**. Wazuh hiển thị các sự kiện `5760` và alert tự tạo `100600` lúc **16:25:32**, level **15**.

![Các dòng SSH thất bại của tài khoản lab](evidence/06-ssh-lab-failures-log.png)

![Các alert 5760 và rule tự tạo 100600](evidence/07-ssh-100600-detail.png)

Với Windows, bài thử mới tạo alert `100602` lúc **22:16:29**, level **10**, mô tả **Multiple Windows Authentication Failures**. Một sự kiện khác cho tài khoản `Administrator` tạo alert `100603` lúc **22:14:07**, level **9**, mô tả **Administrator Authentication Failure**.

![Hai alert Windows sau khi áp dụng rule](evidence/02-windows-alerts.png)

![Trường tài khoản và Logon Type trong alert 100602](evidence/16-final-100602-detail.png)

![Rule ID và level của alert 100602](evidence/16-final-100602-detail-1.png)

![Trường tài khoản Administrator trong alert 100603](evidence/17-admin-100603.png)

![Rule ID và mô tả của alert 100603](evidence/17-admin-100603-1.png)

## 4. Kết quả

Wazuh nhận được log SSH và Windows, đồng thời hiển thị các alert tự tạo đúng với những lần thử được ghi lại. Mình dùng rule `100602` để gọi đúng tên **lỗi xác thực Windows lặp lại**: trường `LogonType=3` trong ảnh là thông tin đăng nhập mạng, không phải nhãn riêng cho RDP. Rule `100603` giúp nhận ra lần thử vào tài khoản Administrator ngay trong danh sách alert.

Xem [báo cáo điều tra](incident-report.md) và [bảng kiểm thử](detection-validation.md) để theo dõi từng lần thử.
