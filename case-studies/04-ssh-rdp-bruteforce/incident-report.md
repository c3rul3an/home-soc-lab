# Case 04 — Báo cáo điều tra đăng nhập thất bại

**Mã case:** SOC-CASE04  
**Ngày thử nghiệm:** 06/12/2026, giờ Việt Nam (UTC+07:00)  
**Nguồn xem xét:** Ubuntu `journalctl`, Windows Security Event, Wazuh Dashboard và [rule tự tạo](rules/local_rules.xml)

## 1. Tóm tắt

Mình kiểm tra hai tình huống: nhiều lần đăng nhập SSH sai trên Ubuntu và các lần đăng nhập Windows sai trên domain controller. Log máy đích cho biết tài khoản, IP nguồn và thời gian; Wazuh hiển thị cảnh báo mặc định và các alert tự tạo `100600`, `100602`, `100603`. Đây là hoạt động kiểm thử trong lab, vì vậy cách xử lý là ghi nhận kết quả rule và lưu bằng chứng cho từng lần thử.

## 2. Trình tự điều tra

| Bước | Điều mình thấy trong log và alert | Ảnh |
| --- | --- | --- |
| Xem log SSH ban đầu | Ubuntu ghi các lần `Failed password` của `soc_case04_invalid` từ `192.168.23.129`, khoảng 14:48:45–14:49:29. Wazuh phát alert mặc định `5712` lúc 14:49:03, level 10. | [Log Ubuntu](evidence/03-ssh-invalid-user-log.png), [alert 5712](evidence/04-ssh-5712-detail.png) |
| Xem log đăng nhập Windows | Security Event `4625` cho `soc-rdp-test` và `Administrator` ghi IP `192.168.23.1`, `LogonType=3` và `SubStatus=0xC000006A`. | [Tài khoản thử](evidence/11-windows-4625-repeated.png), [Administrator](evidence/13-admin-4625.png) |
| Thử rule SSH tự tạo | Với tài khoản `lab`, Ubuntu ghi nhiều lần sai từ 16:25:01 đến 16:25:43. Wazuh có các sự kiện `5760` và alert `100600` lúc 16:25:32, level 15. Alert xuất hiện khi đợt thử vẫn đang diễn ra. | [Log Ubuntu](evidence/06-ssh-lab-failures-log.png), [Wazuh](evidence/07-ssh-100600-detail.png) |
| Thử rule Windows tự tạo | Alert mới `100603` lúc 22:14:07, level 9, hiển thị tài khoản `Administrator`; alert mới `100602` lúc 22:16:29, level 10, đi cùng dữ liệu `soc-rdp-test`. | [Tổng quan](evidence/02-windows-alerts.png), [chi tiết 100603](evidence/17-admin-100603.png), [chi tiết 100602](evidence/16-final-100602-detail.png) |

Trong ảnh SSH của tài khoản không tồn tại có **12 dòng `Failed password`**; ảnh của tài khoản `lab` có **11 dòng `Failed password`** trong cửa sổ đang hiển thị. Mình dùng số dòng nhìn thấy trong ảnh thay cho số lượt nhập mật khẩu hoặc số phiên kết nối. Các dòng SSH và alert Wazuh được đối chiếu theo tài khoản, máy và thời gian.

## 3. Rule và cách đọc kết quả

| Rule | Điều kiện trong file cấu hình | Kết quả lần thử |
| --- | --- | --- |
| `100600` | Kế thừa `5763`, mô tả SSH brute force, level 15 | Có alert lúc 16:25:32; gần đó là các sự kiện `5760` của `lab`. |
| `100602` | Kế thừa `60204`, mô tả nhiều lần xác thực Windows thất bại, level 10 | Có alert mới lúc 22:16:29; ảnh chi tiết chứa `soc-rdp-test`, IP `.1`, `LogonType=3`. |
| `100603` | Kế thừa `60122`, lọc `TargetUserName=Administrator`, level 9 | Có alert mới lúc 22:14:07; ảnh chi tiết hiển thị `Administrator`. |

Bài thử được thực hiện từ RDP client; DC01 ghi nhận các lần xác thực thất bại dưới Event 4625, Logon Type 3. Rule 100602 phát hiện lỗi xác thực Windows lặp lại.

## 4. Xử lý ở vai trò SOC L1

Mình đối chiếu alert với log gốc, tài khoản, IP nguồn và khung giờ thử. Cả hai IP nguồn đều thuộc lab và hoạt động diễn ra theo bài thử, nên kết quả được ghi vào hồ sơ kiểm thử rule. Khi gặp mẫu tương tự trong môi trường vận hành, bước tiếp theo là kiểm tra chủ tài khoản, máy nguồn, số lần sai, thời điểm có lần đăng nhập thành công và những tài sản liên quan trước khi chuyển cấp.

Xem [README](README.md) để theo dõi ảnh theo thứ tự và [bảng kiểm thử](detection-validation.md) để tra nhanh từng kết quả.
