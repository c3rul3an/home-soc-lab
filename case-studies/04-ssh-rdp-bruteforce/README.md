# Case 04 — Authentication Failures & SOAR

Case 04 kiểm thử phát hiện đăng nhập thất bại trên Ubuntu và Windows, sau đó xác minh luồng tích hợp SIEM → SOAR → Case Management. Detection validation ban đầu diễn ra ngày **06/12/2026**; controlled E2E test `WIN-CUSTOM-REPEAT` diễn ra ngày **31/12/2026**. Tất cả timestamp trong tài liệu theo giờ Việt Nam (UTC+07:00).

## 1. Overview & Key Results

- Wazuh ghi nhận SSH failures và Windows Security Event `4625`; các kịch bản ban đầu xác minh default rules và custom rules.
- Rule `100602` phát cảnh báo khi parent rule `60204` tương quan đủ 8 sự kiện thất bại cùng source IP trong 240 giây.
- E2E test ghi nhận **9 Windows Security Event 4625**; rule `100602` xuất hiện ở sự kiện thứ **8**, khoảng **124 giây** sau sự kiện đầu tiên được quan sát.
- Shuffle execution có trạng thái `FINISHED` trong **9 giây**. TheHive API trả `HTTP 201 Created`, tự tạo Alert và một IP observable.
- Analyst tạo TheHive Case #2 thủ công và hoàn tất ba investigation tasks.

## 2. Lab Environment & Architecture

| Thành phần | Vai trò |
| --- | --- |
| Kali `192.168.23.129` | Nguồn cho SSH authentication tests. |
| `ubuntu-victim` `192.168.23.135` | SSH endpoint, gửi log cho Wazuh. |
| Windows client `192.168.23.1` | Nguồn cho Windows authentication tests. |
| `windows-server-01` / DC01 `192.168.23.150`, agent `003` | Windows Security Event source. |
| Wazuh Server | Thu thập log, áp dụng rules và chuyển alert thuộc integration filter. |
| `soc-automation` | Máy chủ Shuffle và TheHive. |

```mermaid
flowchart LR
    E["Windows / Linux endpoints"] --> W["Wazuh SIEM"]
    W -->|"Alert IDs trong integration filter"| S["Shuffle SOAR"]
    S --> A["TheHive Alert"]
    A --> T["Analyst triage & investigation"]
    T --> C["TheHive Case — analyst-managed"]
```

## 3. Detection Rules

Các custom Wazuh rules được lưu trong [`rules/local_rules.xml`](rules/local_rules.xml).

| Rule | Quan hệ/điều kiện | Validation ban đầu — 06/12/2026 |
| --- | --- | --- |
| `5712` | Default rule cho nhiều lần SSH login thất bại vào user không tồn tại. | SSH-BASE: level 10, alert lúc 14:49:03. |
| `100600` | Kế thừa SSH condition từ `5763`, level 15. | SSH-CUSTOM với user `lab`; alert lúc 16:25:32 cùng các sự kiện `5760`. |
| `100602` | Child của parent `60204`, level 10; nhiều Windows authentication failures. | WIN-CUSTOM-REPEAT; alert lúc 22:16:29. |
| `100603` | Child của `60122`, lọc `TargetUserName=Administrator`, level 9. | WIN-CUSTOM-ADMIN; alert lúc 22:14:07. |
| `100601` | Có trong file cấu hình. | Chưa có validation evidence trong Case 04. |

Parent `60204` dùng `MS_FREQ=8`, `timeframe=240` giây, `if_matched_group=authentication_failed` và tương quan theo `win.eventdata.ipAddress`. Parent có option `no_full_log`; custom child `100602` đặt level 10 và description `[CUSTOM] Multiple Windows Authentication Failures`.

## 4. Detection Validation

Các lượt dưới đây thuộc đợt validation ngày **06/12/2026** (UTC+07:00). Bảng tách kết quả mong đợi khỏi quan sát thực tế; số dòng SSH là số dòng hiển thị trong evidence.

| Kịch bản | Expected result | Observed result | Evidence |
| --- | --- | --- | --- |
| SSH-BASE | Rule mặc định phát hiện nhiều lần đăng nhập vào user không tồn tại. | 11 dòng `Failed password` từ IP `.129`, 14:48:45–14:49:27; kết nối đóng lúc 14:49:29. Rule `5712`, level 10, lúc 14:49:03. | [SSH log](evidence/03-ssh-invalid-user-log.png) · [Wazuh alert](evidence/04-ssh-5712-detail.png) |
| SSH-CUSTOM | Rule custom kế thừa điều kiện từ `5763` phát hiện failures của user tồn tại. | 11 dòng `Failed password`, 16:25:01–16:25:43; Wazuh có sự kiện `5760` và rule `100600`, level 15, lúc 16:25:32. | [SSH log](evidence/06-ssh-lab-failures-log.png) · [Wazuh alert](evidence/07-ssh-100600-detail.png) |
| WIN-SOURCE | Windows Security Event cung cấp field cho rule validation. | Event `4625` cho `soc-rdp-test` và `Administrator`, source IP `192.168.23.1`, `LogonType=3`, `SubStatus=0xC000006A` (mật khẩu không chính xác). | [soc-rdp-test](evidence/11-windows-4625-repeated.png) · [Administrator](evidence/13-admin-4625.png) |
| WIN-CUSTOM-ADMIN | Rule lọc Administrator phát alert level 9. | Rule `100603`, level 9, lúc 22:14:07. | [Alert fields](evidence/17-admin-100603.png) · [Rule ID](evidence/17-admin-100603-1.png) |
| WIN-CUSTOM-REPEAT | Rule `100602` phát alert cho lặp lại authentication failures. | Rule `100602`, level 10, lúc 22:16:29; alert chứa ngữ cảnh `soc-rdp-test`. | [Alert list](evidence/02-windows-alerts.png) · [Event fields](evidence/16-final-100602-detail.png) · [Rule ID/level](evidence/16-final-100602-detail-1.png) |

## 5. SOAR Integration

Wazuh integration filter được cập nhật để chỉ chuyển tiếp các rule ID đã chọn. Thay đổi dùng trong E2E validation ngày **31/12/2026**:

```text
Before: 5716,5760,5712
After:  5716,5760,5712,100602
```

Workflow Shuffle hiện có nhận Wazuh alert, chuẩn hóa dữ liệu rồi gọi TheHive API tạo Alert. Với rule `100602`, source IP lấy từ `data.win.eventdata.ipAddress`; các rule khác giữ mapping `data.srcip`. Windows description giữ `data.win.eventdata.targetUserName`, `eventID`, `logonType` và `subStatus`. Wazuh level 10 được ánh xạ thành TheHive severity 3 (High). `sourceRef` sử dụng Wazuh Alert ID.

## 6. End-to-End Results

| Stage | Expected result | Observed result — 31/12/2026 (UTC+07:00) | Evidence |
| --- | --- | --- | --- |
| Wazuh correlation | Parent `60204` phát child `100602` khi đủ 8 failures cùng source IP trong 240 giây. | Windows Security log xác nhận 9 Event `4625`. Wazuh Dashboard query có 9 hits: 8 alert rule `60122` và 1 aggregate alert `100602`. Alert xuất hiện tại sự kiện thứ 8 lúc 00:46:21.387, chênh 123.716 giây so với Event `4625` đầu tiên lúc 00:44:17.671. Sự kiện thất bại cuối là 00:46:27.527. | [Windows log](evidence/soar-evidence/04-windows-auth-log-verification.png) |
| Alert context | Giữ agent, account, source IP và Windows event fields. | Agent `003` (`windows-server-01`); `soc-rdp-test`; `192.168.23.1`; Event `4625`; `LogonType=3`; `SubStatus=0xC000006A`. | [Wazuh fields](evidence/soar-evidence/01b-wazuh-alert-detail.png) |
| Shuffle | Normalize alert, giữ `sourceRef`, áp dụng severity mapping và gửi request đến TheHive. | Execution `FINISHED`, 00:46:23–00:46:32 (9 giây); output severity `3` và một IP observable. | [Normalized output](evidence/soar-evidence/10-shuffle-normalize-output.png) |
| TheHive Alert | Tạo Alert với Wazuh reference ổn định. | HTTP `201 Created`; Alert `~40988792`; severity 3 (High); `sourceRef=1798652781.729838`; observable `192.168.23.1`. | [API response](evidence/soar-evidence/06-shuffle-api-response.png) · [Alert](evidence/soar-evidence/07-thehive-alert-detail.png) · [Observable](evidence/soar-evidence/08-thehive-observable.png) |
| Analyst case handling | Analyst triage, tạo Case và hoàn tất investigation tasks. | Analyst tạo Case #2 (`~40992888`) thủ công; ba investigation tasks hoàn tất, Case status `True Positive`, `Impact: No`, end date 02:09. | [Case/TTP](evidence/soar-evidence/09-thehive-mitre-mapping.png) |

### Evidence tiêu biểu

![Wazuh correlation: chín Windows Event 4625 và rule 100602 tại sự kiện thứ tám](evidence/soar-evidence/02-wazuh-4625-correlation.png)

![Shuffle execution ở trạng thái FINISHED](evidence/soar-evidence/05-shuffle-execution.png)

![TheHive Case #2 với ba task hoàn tất, True Positive và Impact: No](evidence/soar-evidence/11-thehive-case-closure.png)

```mermaid
flowchart LR
    E["Windows Event 4625"] --> W["Wazuh rule 100602"]
    W --> S["Shuffle: normalize & map"]
    S --> A["TheHive Alert ~40988792"]
    A -->|"Manual triage"| C["Case #2 ~40992888"]
```

## 7. Limitations & Documentation

- Chín Event `4625` là số event của chuỗi; alert tổng hợp `100602` không phải event thứ mười.
- `LogonType=3` là network logon, không tự chứng minh phiên RDP.
- 9 giây là thời lượng Shuffle execution, không phải tổng end-to-end latency.
- Severity 3 (High) là mức severity được mapping từ Wazuh; không đồng nghĩa với impact thực tế.
- Shuffle tự tạo TheHive Alert và IP observable; analyst tạo Case, thêm MITRE ATT&CK T1110 và xử lý Case thủ công. Không có evidence về automated containment.
- Truy vấn Event `4624` cho agent `003` và `soc-rdp-test` không có kết quả trong khoảng 00:40:49–01:00:00 ngày 31/12/2026 (UTC+07:00). Kết quả không bao phủ ngoài phạm vi truy vấn.
- Kết luận account compromise chỉ giới hạn trong dữ liệu đã rà soát; không suy rộng từ truy vấn Event `4624`.
- TheHive Alert screenshot ghi nhận status `New`; không suy diễn trạng thái Alert sau thời điểm chụp.

Xem [incident report](incident-report.md) để biết timeline và đánh giá điều tra. Các ảnh E2E còn lại:

| Evidence | Nội dung |
| --- | --- |
| [01-wazuh-alert-detail.png](evidence/soar-evidence/01-wazuh-alert-detail.png) | Rule `100602`, level 10, timestamp và MITRE `T1110`. |
| [01b-wazuh-alert-detail.png](evidence/soar-evidence/01b-wazuh-alert-detail.png) | Agent và Windows fields đã giải mã. |
| [03-wazuh-4624-query.png](evidence/soar-evidence/03-wazuh-4624-query.png) | Kết quả query Event `4624` trong phạm vi đã nêu. |
| [04-windows-auth-log-verification.png](evidence/soar-evidence/04-windows-auth-log-verification.png) | Windows Security Event `4625` và field values. |
| [06-shuffle-api-response.png](evidence/soar-evidence/06-shuffle-api-response.png) | TheHive API response `201` và Alert ID. |
| [07-thehive-alert-detail.png](evidence/soar-evidence/07-thehive-alert-detail.png) | Alert details, reference, severity và status lúc chụp. |
| [08-thehive-observable.png](evidence/soar-evidence/08-thehive-observable.png) | IP observable `192.168.23.1`. |
| [09-thehive-mitre-mapping.png](evidence/soar-evidence/09-thehive-mitre-mapping.png) | MITRE `T1110` trong Case #2; mapping thao tác analyst. |
| [10-shuffle-normalize-output.png](evidence/soar-evidence/10-shuffle-normalize-output.png) | Normalized description, `sourceRef`, severity và observable. |
