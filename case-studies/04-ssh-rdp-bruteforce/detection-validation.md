# Case 04 — Bảng kiểm thử cảnh báo

Ngày 06/12/2026, giờ Việt Nam (UTC+07:00). Các lượt thử đều được cho phép trong home SOC lab. Bảng dưới đây ghi theo **những dòng log và alert nhìn thấy trong ảnh**, tách nguồn log khỏi kết quả Wazuh.

| Mã thử | Đầu vào và log máy đích | Kết quả Wazuh | Ảnh |
| --- | --- | --- | --- |
| SSH-BASE | Tài khoản không tồn tại `soc_case04_invalid`; Ubuntu hiển thị 12 dòng `Failed password` từ IP `.129`, 14:48:45–14:49:29. | Rule mặc định `5712`, level 10, lúc 14:49:03. | [Log](evidence/03-ssh-invalid-user-log.png), [alert](evidence/04-ssh-5712-detail.png) |
| SSH-CUSTOM | Tài khoản `lab`; Ubuntu hiển thị 11 dòng `Failed password` từ IP `.129`, 16:25:01–16:25:43. | Các sự kiện `5760` và rule tự tạo `100600`, level 15, lúc 16:25:32. | [Log](evidence/06-ssh-lab-failures-log.png), [alert](evidence/07-ssh-100600-detail.png) |
| WIN-SOURCE | Security Event `4625` của `soc-rdp-test` và `Administrator`, IP `.1`, `LogonType=3`, `SubStatus=0xC000006A`. | Các trường nguồn để đối chiếu hai rule Windows. | [soc-rdp-test](evidence/11-windows-4625-repeated.png), [Administrator](evidence/13-admin-4625.png) |
| WIN-CUSTOM-ADMIN | Event cho `Administrator`. | Alert mới `100603`, level 9, lúc 22:14:07. | [Danh sách](evidence/02-windows-alerts.png), [trường dữ liệu](evidence/17-admin-100603.png), [rule ID](evidence/17-admin-100603-1.png) |
| WIN-CUSTOM-REPEAT | Event cho `soc-rdp-test`. | Alert mới `100602`, level 10, lúc 22:16:29. | [Danh sách](evidence/02-windows-alerts.png), [trường dữ liệu](evidence/16-final-100602-detail.png), [rule ID và level](evidence/16-final-100602-detail-1.png) |

File [`rules/local_rules.xml`](rules/local_rules.xml) chứa ba rule được dùng trong các hàng CUSTOM. Rule `100601` cũng nằm trong file cấu hình nhưng không thuộc các lượt thử được trình bày ở bảng này.