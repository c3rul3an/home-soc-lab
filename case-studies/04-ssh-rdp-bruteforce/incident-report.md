# Case 04 — Incident Report: Authentication Failures

| Trường | Giá trị |
| --- | --- |
| Case | SOC-CASE04 |
| Detection validation ban đầu | 06/12/2026 (UTC+07:00) |
| SOAR E2E validation | 31/12/2026 (UTC+07:00) |

**Phạm vi:** SSH authentication logs, Windows Security Events và chuỗi Wazuh → Shuffle → TheHive.

## 1. Incident Summary

Case 04 gồm các kịch bản lab về SSH authentication failures trên Ubuntu và Windows authentication failures. Đợt E2E ngày 31/12/2026 tập trung vào rule `100602` cho `soc-rdp-test`; hoạt động là controlled simulation trong lab. Báo cáo phân biệt các lần thử ngày 06/12 với E2E run ngày 31/12.

## 2. Alert Details

| Trường | Giá trị E2E |
| --- | --- |
| Wazuh Alert ID | `1798652781.729838` |
| Wazuh rule / level | `100602` / 10; parent `60204` |
| Agent | `003` — `windows-server-01` |
| Target username | `soc-rdp-test` |
| Event | Windows Security Event `4625` |
| Source IP | `192.168.23.1` |
| `LogonType` | `3` |
| `SubStatus` | `0xC000006A` |
| MITRE ATT&CK | `T1110` — Brute Force / Credential Access |
| TheHive Alert | `~40988792`, severity 3 (High), `sourceRef=1798652781.729838` |
| TheHive Case | #2, `~40992888` |

Severity 3 (High) là giá trị severity được integration ánh xạ; TheHive Case ghi `Impact: No`. Hai trường này thể hiện hai khía cạnh khác nhau.

## 3. Investigation Timeline

| Timestamp (+07:00), 31/12/2026 | Hoạt động và kết quả | Evidence |
| --- | --- | --- |
| 00:40:49–01:00:00 | Wazuh Dashboard query cho agent `003`, Event `4625` và `soc-rdp-test` trả về 9 bản ghi. | [Wazuh correlation](evidence/soar-evidence/02-wazuh-4625-correlation.png) |
| 00:44:17.671 | Event `4625` đầu tiên trong chuỗi được rà soát. | [Windows Security log](evidence/soar-evidence/04-windows-auth-log-verification.png) |
| 00:46:21.387 | Sự kiện khớp thứ 8 kích hoạt rule `100602`, level 10; khoảng 123.716 giây sau Event đầu tiên. | [Wazuh alert](evidence/soar-evidence/01-wazuh-alert-detail.png) · [Correlation có timestamp mili giây](evidence/soar-evidence/02-wazuh-4625-correlation.png) |
| 00:46:27.527 | Event `4625` thất bại cuối cùng trong chuỗi được rà soát. | [Windows Security log](evidence/soar-evidence/04-windows-auth-log-verification.png) |
| 00:46:23–00:46:32 | Shuffle execution `FINISHED`. Khoảng 9 giây là execution duration, không phải tổng end-to-end latency. | [Shuffle execution](evidence/soar-evidence/05-shuffle-execution.png) |
| 00:46 | TheHive API trả `HTTP 201`; tạo Alert `~40988792`. `sourceRef` khớp Wazuh Alert ID. | [API response](evidence/soar-evidence/06-shuffle-api-response.png) · [Alert details](evidence/soar-evidence/07-thehive-alert-detail.png) |
| 01:35 | Analyst tạo TheHive Case #2 (`~40992888`). | [Case tasks](evidence/soar-evidence/11-thehive-case-closure.png) |
| 02:09 | Case có end date; ba investigation tasks ở trạng thái completed. | [Case closure view](evidence/soar-evidence/11-thehive-case-closure.png) |

## 4. Log Analysis & Correlation

### Validation ban đầu — 06/12/2026

- **SSH-BASE:** Ubuntu ghi 11 dòng `Failed password` cho `soc_case04_invalid` từ `192.168.23.129`, từ 14:48:45 đến 14:49:27; kết nối đóng lúc 14:49:29. Wazuh rule `5712`, level 10, xuất hiện lúc 14:49:03. [SSH log](evidence/03-ssh-invalid-user-log.png) · [Alert](evidence/04-ssh-5712-detail.png)
- **SSH-CUSTOM:** 11 dòng `Failed password` cho `lab` từ Kali trong khoảng 16:25:01–16:25:43; Wazuh ghi sự kiện `5760` và custom rule `100600`, level 15, lúc 16:25:32. [SSH log](evidence/06-ssh-lab-failures-log.png) · [Alert](evidence/07-ssh-100600-detail.png)
- **Windows:** Event `4625` ghi nhận `soc-rdp-test` và `Administrator`, source IP `192.168.23.1`, `LogonType=3` và `SubStatus=0xC000006A` (mật khẩu không chính xác). Rule `100603`, level 9, alert lúc 22:14:07 cho Administrator; rule `100602`, level 10, alert lúc 22:16:29 cho `soc-rdp-test`. [Windows events](evidence/11-windows-4625-repeated.png) · [Alert list](evidence/02-windows-alerts.png)

### E2E correlation — 31/12/2026

Windows Security log xác nhận **9 Event 4625** với username, source IP, `LogonType=3` và `SubStatus=0xC000006A` tương ứng. Wazuh Dashboard query có 9 hits: 8 alert rule `60122` và 1 aggregate alert rule `100602`. Alert tổng hợp xuất hiện tại lần thất bại thứ 8, không phải Event thứ 10.

Truy vấn Event `4624` cho agent `003` và `soc-rdp-test` trong khoảng 00:40:49–01:00:00 không trả về kết quả. Đây chỉ là kết quả trong cửa sổ truy vấn đã xem. [Event 4624 query](evidence/soar-evidence/03-wazuh-4624-query.png)

## 5. MITRE ATT&CK Mapping

Wazuh rule `100602` hiển thị `T1110` — Brute Force, tactic Credential Access. TheHive Alert ghi `TTPs (0)`; T1110 được analyst thêm vào Case #2. Evidence xác nhận mapping thuộc Case, không phải thao tác tự động của Shuffle. [Wazuh mapping](evidence/soar-evidence/01-wazuh-alert-detail.png) · [TheHive Case TTP](evidence/soar-evidence/09-thehive-mitre-mapping.png)

## 6. Investigation Tasks

TheHive Case #2 ghi nhận ba task đã hoàn thành:

1. `Detection & Automation Validation`
2. `Authentication Log Correlation`
3. `Impact Assessment & Disposition`

Case view hiển thị trạng thái `True Positive`, `Impact: No` và end date `31/12/2026 02:09` (giờ local của lab theo evidence). [Evidence task completion và Case status](evidence/soar-evidence/11-thehive-case-closure.png)

## 7. Classification, Impact & Disposition

- **Detection classification:** True Positive — rule phát hiện đúng chuỗi authentication failures được mô phỏng.
- **Operational classification:** Authorized simulation / Benign Positive.
- **Impact:** TheHive Case ghi `Impact: No`. Severity 3 (High) của Alert là mapping từ Wazuh level 10, không phải đánh giá impact.
- **Disposition:** Analyst hoàn tất ba task điều tra và đóng Case; Case end date là 02:09 ngày 31/12/2026. Kết quả được ghi nhận là hoạt động mô phỏng đã xác minh trong phạm vi lab.
- **Scope:** Không có Event `4624` khớp trong query đã nêu. Dữ liệu này không đủ để kết luận về account compromise ngoài phạm vi endpoint, identity và thời gian đã kiểm tra.

`LogonType=3` là network logon và không được xem là bằng chứng riêng cho RDP. Evidence TheHive Alert ghi status `New`; không có kết quả được suy ra về trạng thái Alert sau thời điểm chụp. Workflow tự tạo Alert và IP observable; tạo Case, TTP mapping, investigation và closure là thao tác analyst. Không có evidence về automated containment.
