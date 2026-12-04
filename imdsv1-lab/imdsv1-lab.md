# IMDSv1 Lab

## Scenario

On October 15, 2024, a security breach occurred involving a web application named "Visa Checker," which was hosted on an AWS EC2 instance. The attacker exploited a Server-Side Request Forgery (SSRF) vulnerability within the application, enabling them to steal IAM role credentials. With these compromised credentials, the attacker gained unauthorized access to sensitive information stored in Amazon S3 bucket. This S3 bucket contained data on approximately 20 million tourists.

The attacker leveraged the stolen credentials to perform various unauthorized actions within the AWS environment, including data exfiltration. To evade detection, the attacker routed their traffic through multiple Tor exit nodes, using anonymized IP addresses to obscure their true location, making it difficult to trace the source of the attack.

You have been given a PCAP file and CloudWatch Logs from the incident for analysis. The goal is to identify the attacker's actions, determine the compromised resources, and assess the overall scope and impact of the breach.

## Artifacts được cung cấp

- **1 tệp PCAP:** Lưu lượng mạng ghi nhận trên web server (`Visa Checker.pcap`)
- **4 tệp CloudTrail/CloudWatch Logs:** logs ghi lại các lời gọi AWS API 

## Giai đoạn 1: Khai thác lỗ hổng SSRF & Đánh cắp IAM Role Credentials (PCAP Analysis)

### 1.1. Xác định Web Server và cơ chế khai thác IMDSv1

Trước tiên, phân tích tệp PCAP nhằm tìm kiếm dấu hiệu khai thác lỗ hổng SSRF dẫn đến việc IAM Role credentials bị đánh cắp.

![](images/image1.png)

Dựa vào các HTTP request quan sát được trong tệp PCAP, xác định **`172.31.43.36`** là địa chỉ IP private của web server.

**SSRF (Server-Side Request Forgery)** là lỗ hổng cho phép kẻ tấn công thao túng tham số đầu vào để buộc máy chủ backend gửi các request mạng tới những địa chỉ nội bộ hoặc bên ngoài ngoài ý muốn. Trong môi trường AWS EC2 sử dụng **IMDSv1**, dịch vụ Instance Metadata nằm tại địa chỉ link-local nội bộ tức `http://169.254.169.254` và không yêu cầu token xác thực phiên như IMDSv2 — do đó bất kỳ request HTTP GET nào từ backend tới địa chỉ này đều có thể trích xuất trực tiếp metadata và IAM credentials.

Lọc các HTTP request bắt nguồn từ web server (`172.31.43.36`) gửi tới dịch vụ IMDS (`169.254.169.254`):

![](images/image2.png)

Trong khoảng thời gian từ **2024-10-15 10:17:46** đến **2024-10-15 10:18:39**, web server liên tục gửi request tới IMDS để thu thập các thông tin nhạy cảm bao gồm:
- `instance-id`: định danh của EC2 instance
- `placement/availability-zone`: Availability Zone nơi instance đang chạy
- `iam/security-credentials/`: danh sách IAM Role gán cho instance và bộ credentials tạm thời của role **`EC2-S3-Visa`**

Kiểm tra các HTTP request gửi tới web server trong cùng khoảng thời gian để xác định lỗ hổng:

![](images/image3.png)

Ở luồng hoạt động hợp lệ (ví dụ: `GET /visa-status?check_url=http://visa-checker-atlantes.com/check?visaNumber=82878878`), khi người dùng kiểm tra trạng thái visa, frontend gửi HTTP GET request tới endpoint `/visa-status` kèm tham số `check_url` chứa URL đích. Phía backend nhận giá trị `check_url`, thực hiện request tới URL đó và trả về nội dung phản hồi cho người dùng. Do thiếu cơ chế kiểm tra/lọc URL đích (allowlist), kẻ tấn công có thể thay thế giá trị `check_url` bằng bất kỳ địa chỉ nào.

![](images/image4.png)

### 1.2. Diễn biến các lần khai thác SSRF

#### Thử nghiệm thăm dò SSRF (`http://www.google.com`)

![](images/image5.png)

Vào **2024-10-15 10:15:35**, từ địa chỉ IP **`45.84.107.198`**, kẻ tấn công kiểm thử lỗ hổng SSRF bằng cách gán tham số `check_url=http://www.google.com`.

![](images/image6.png)

Nội dung response trả về toàn bộ mã HTML của trang chủ Google, xác nhận ứng dụng web tồn tại lỗ hổng SSRF và phản hồi trực tiếp nội dung từ phía backend (non-blind SSRF).

#### Liệt kê danh mục Metadata (`/latest/meta-data/`)

![](images/image7.png)

Vào **2024-10-15 10:17:31**, từ IP **`192.42.116.183`**, kẻ tấn công gửi payload `check_url=http://169.254.169.254/latest/meta-data/` để liệt kê các danh mục metadata mà IMDS cung cấp:

![](images/image8.png)

#### Thu thập Instance ID (`/latest/meta-data/instance-id`)

![](images/image9.png)

Vào **2024-10-15 10:17:46**, từ IP **`147.45.78.34`**, kẻ tấn công truy vấn tới endpoint `http://169.254.169.254/latest/meta-data/instance-id` và thu được ID của EC2 instance là **`i-035f09798d122e824`**.

#### Liệt kê và đánh cắp IAM Role Credentials (`/latest/meta-data/iam/security-credentials/EC2-S3-Visa`)

![](images/image10.png)

Hai lần khai thác tiếp theo diễn ra vào **2024-10-15 10:17:47**. Trong đó, kẻ tấn công lần lượt truy vấn endpoint `iam/security-credentials/` để phát hiện tên IAM Role **`EC2-S3-Visa`**, sau đó truy vấn endpoint `iam/security-credentials/EC2-S3-Visa` để lấy bộ credentials tạm thời của role này:

```json
{
  "Code" : "Success",
  "LastUpdated" : "2024-10-15T10:08:06Z",
  "Type" : "AWS-HMAC",
  "AccessKeyId" : "ASIARZ5BMWFLX5NZVFRN",
  "SecretAccessKey" : "Mb1Y8oiPuggoQG2LPDjXqMoROyye/6NjUHObHDqO",
  "Token" : "...",
  "Expiration" : "2024-10-15T16:31:20Z"
}
```

#### Thu thập Availability Zone và trích xuất Credentials lần 2

![](images/image11.png)

Vào **2024-10-15 10:18:25**, từ IP **`23.154.177.11`**, kẻ tấn công truy vấn endpoint `http://169.254.169.254/latest/meta-data/placement/availability-zone` và xác định instance đang nằm tại Availability Zone **`eu-central-1b`**.

Sau đó, vào **2024-10-15 10:18:39** và **2024-10-15 10:18:51**, ghi nhận kẻ tấn công tiếp tục gửi 2 request tới `iam/security-credentials/` và `iam/security-credentials/EC2-S3-Visa` qua IP **`109.70.100.5`**. Bộ credentials tạm thời thu được ở lần này có **`AccessKeyId = ASIARZ5BMWFL57P66JHI`**. Sau thời điểm này, không còn ghi nhận thêm request khai thác SSRF nào nữa trong PCAP.

## Giai đoạn 2: Hoạt động hậu khai thác trên AWS (CloudTrail Logs Analysis)

Do kẻ tấn công liên tục thay đổi địa chỉ IP nguồn (qua các Tor exit nodes) ở mỗi lần gửi request, việc truy vết theo IP đơn lẻ gặp nhiều khó khăn. Thay vào đó, cần lọc toàn bộ các sự kiện CloudTrail theo **`userIdentity.accessKeyId`** đã bị đánh cắp (`ASIARZ5BMWFL57P66JHI`).

![](images/image12.png)

Trích xuất toàn bộ sự kiện liên quan đến `ASIARZ5BMWFL57P66JHI` ra tệp `out.json`, sau đó thống kê theo địa chỉ IP nguồn, hành động API và User-Agent:

```bash
jq -s -r '
  sort_by(.sourceIPAddress)
  | group_by(.sourceIPAddress)
  | map({
      ip: .[0].sourceIPAddress,
      count: length,
      first: (map(.eventTime) | min),
      last: (map(.eventTime) | max),
      actions: (map(.eventName) | unique | join(",")),
      useragent: (map(.userAgent) | unique | join(","))
    })
  | sort_by(.first)
  | .[]
  | [.ip, (.count | tostring), .first, .last, .actions, .useragent]
  | @tsv
' out.json
```

![](images/image22.png)

Trong khoảng thời gian từ **2024-10-15 10:20:45** đến **2024-10-15 10:50:05**, ghi nhận tổng cộng **688 AWS API requests** sử dụng bộ credentials tạm thời với access key id = `ASIARZ5BMWFL57P66JHI` của role `EC2-S3-Visa`. Mặc dù các request đến từ **19 địa chỉ IP khác nhau** (Tor exit nodes), tất cả đều chia sẻ chung chuỗi **User-Agent** đặc trưng cho cùng một môi trường thực thi: **AWS CLI 2.18.5**, **Linux kernel 6.8.0-1016-aws**, **Python 3.12.6** trên **Ubuntu 24**. Điều này khẳng định rằng các truy vấn trên đều thuộc cùng một chiến dịch tấn công.

### 2.1. Kiểm tra danh tính và thử leo thang đặc quyền / phá hoại EC2

#### Xác minh credentials (`GetCallerIdentity`)

```bash
jq -r 'select(.sourceIPAddress == "185.220.101.5") | select(.userIdentity.accessKeyId == "ASIARZ5BMWFL57P66JHI") | {eventTime, eventName}' out.json
```

![](images/image24.png)

Vào **2024-10-15T10:20:45Z** (khoảng 2–3 phút sau khi thành công đánh cắp credentials), từ IP **`185.220.101.5`**, kẻ tấn công gọi API **`GetCallerIdentity`** (tương đương lệnh `whoami` trên AWS) để kiểm tra danh tính và xác nhận bộ credentials đánh cắp là hợp lệ.

#### Thử tắt EC2 Instance (`TerminateInstances`) — Thất bại

```bash
jq -r 'select(.sourceIPAddress == "185.220.100.243") | select(.userIdentity.accessKeyId == "ASIARZ5BMWFL57P66JHI") | {eventTime, eventSource, eventName, awsRegion, requestParameters, requestID, eventID, errorCode, errorMessage}' out.json
```

![](images/image23.png)

Vào **2024-10-15T10:21:48Z**, từ IP **`185.220.100.243`**, kẻ tấn công gọi API **`TerminateInstances`** nhằm terminate EC2 instance với id = `i-035f09798d122e824` (instance chạy web server Visa Checker vừa thu được qua SSRF). Tuy nhiên, hành động này **thất bại** với lỗi `Client.UnauthorizedOperation` do role `EC2-S3-Visa` không được cấp quyền `ec2:TerminateInstances`.

#### Liệt kê các IAM Roles (`ListRoles`)

```bash
jq -r 'select(.sourceIPAddress == "23.154.177.26") | select(.userIdentity.accessKeyId == "ASIARZ5BMWFL57P66JHI") | {eventTime, eventSource, eventName, awsRegion, requestID, eventID}' out.json
```

![](images/image13.png)

Ngay sau khi hủy instance thất bại, vào **2024-10-15T10:22:13Z** từ IP **`23.154.177.26`**, kẻ tấn công gọi API **`ListRoles`** nhằm thăm dò danh sách các IAM role và đánh giá phạm vi quyền hạn có thể khai thác.

#### Thử tạo IAM User (`CreateUser`) — Thất bại

```bash
jq -r 'select(.sourceIPAddress == "94.131.3.2") | select(.userIdentity.accessKeyId == "ASIARZ5BMWFL57P66JHI") | {eventTime, eventSource, eventName, awsRegion, requestID, eventID, errorCode, errorMessage}' out.json
```

![](images/image14.png)

Vào **2024-10-15T10:23:57Z**, từ IP **`94.131.3.2`**, kẻ tấn công gọi API **`CreateUser`** để tạo một IAM user backdoor tên **`H3ll`** nhằm duy trì Persistence, nhưng **thất bại** với lỗi `AccessDenied` vì không có quyền `iam:CreateUser`.

### 2.2. Thăm dò và đánh cắp dữ liệu từ Amazon S3

#### Liệt kê các S3 Buckets (`ListBuckets`)

```bash
jq -r 'select(.sourceIPAddress == "84.252.120.163") | select(.userIdentity.accessKeyId == "ASIARZ5BMWFL57P66JHI") | {eventTime, eventSource, eventName, awsRegion, requestParameters, requestID, eventID, userIdentity}' out.json
```

![](images/image15.png)

Vào **2024-10-15T10:24:57Z**, từ IP **`84.252.120.163`**, kẻ tấn công thực thi lệnh `aws s3 ls` (tương ứng API **`ListBuckets`**) để liệt kê toàn bộ S3 bucket mà role `EC2-S3-Visa` có quyền truy cập.

#### Liệt kê các Objects trong bucket `tourists-visa-info` (`ListObjects`)

```bash
jq -r 'select(.sourceIPAddress == "185.220.101.16") | select(.userIdentity.accessKeyId == "ASIARZ5BMWFL57P66JHI") | {eventTime, eventSource, eventName, awsRegion, requestParameters, resources, requestID, eventID}' out.json
```

![](images/image16.png)

Vào **2024-10-15T10:25:14Z**, từ IP **`185.220.101.16`**, kẻ tấn công gọi API **`ListObjects`** để liệt kê toàn bộ object bên trong bucket **`tourists-visa-info`**.

#### Trích xuất dữ liệu (`GetObject` / `aws s3 sync`)

Kiểm tra danh sách các tệp đã bị tải xuống thành công và tổng dung lượng dữ liệu bị trích xuất:

```bash
jq -r 'select(.eventName == "GetObject" and .errorCode == null and .errorMessage == null) | [.requestParameters.bucketName, .requestParameters.key] | @tsv' out.json | sort -u
```

```bash
jq -s 'map(select(.eventName == "GetObject" and .requestParameters.bucketName == "tourists-visa-info" and .errorCode == null and .errorMessage == null)) | unique_by(.eventID) | map(.additionalEventData.bytesTransferredOut | tonumber?) | add' out.json
```

![](images/image17.png)
![](images/image18.png)

Từ **2024-10-15T10:25:26Z** đến **2024-10-15T10:47:50Z**, kẻ tấn công liên tục xoay vòng nhiều địa chỉ IP khác nhau và gọi API **`GetObject`** (thông qua lệnh `aws s3 sync`) để tải toàn bộ các tệp CSV (`trsts_visa_info_atlnts_full_*.csv`) chứa thông tin visa khách du lịch từ bucket `tourists-visa-info`. Tổng lượng dữ liệu bị trích xuất ra ngoài là **`5,449,252,456` bytes** (khoảng **5,08 GiB**).

### 2.3. Phá hủy dữ liệu trên S3 (`DeleteObject` & `DeleteBucket`)

#### Xóa toàn bộ Objects (`DeleteObject`)

```bash
jq -s -r '
  ["Time", "SourceIP", "Action", "Bucket", "Object", "Status"],
  (.[] 
    | select(.sourceIPAddress == "193.189.100.204")
    | [
        .eventTime,
        .sourceIPAddress,
        .eventName,
        (.requestParameters.bucketName // "-"),
        (.requestParameters.key // "-"),
        (.errorCode // "NoError")
      ]
  )
  | @tsv
' out.json | column -t -s $'\t'
```

![](images/image19.png)

Vào **2024-10-15T10:49:45Z – 10:49:46Z**, từ một địa chỉ IP duy nhất là **`193.189.100.204`**, kẻ tấn công gọi API **`DeleteObject`** để xóa toàn bộ các tệp CSV trong bucket `tourists-visa-info` sau khi đã hoàn tất việc đánh cắp, nhằm tối đa hóa tác động lên hệ thống.

#### Xác nhận xóa Objects (`ListObjects`)

```bash
jq -r 'select(.sourceIPAddress == "109.70.100.67") | {eventTime, sourceIPAddress, eventName, arn: .resources[1].ARN}' out.json
```

![](images/image20.png)

Vào **2024-10-15T10:50:04Z**, từ IP **`109.70.100.67`**, kẻ tấn công gọi lại API **`ListObjects`** để xác nhận bucket `tourists-visa-info` đã trống hoàn toàn.

#### Xóa Bucket (`DeleteBucket`)

```bash
jq -r 'select(.sourceIPAddress == "185.220.100.241") | {eventTime, sourceIPAddress, eventName, bucketName: .requestParameters.bucketName, requestID, eventID}' out.json
```

![](images/image21.png)

Ngay sau đó 1 giây, vào **2024-10-15T10:50:05Z**, từ IP **`185.220.100.241`**, kẻ tấn công gọi API **`DeleteBucket`** xóa hoàn toàn bucket **`tourists-visa-info`**.

## Timeline 

| Timestamp (UTC) | Tactic | Technique ID | Technique / Sub-technique | Mô tả |
|---|---|---|---|---|
| 2024-10-15 10:15:35 | Initial Access | T1190 | Exploit Public-Facing Application | Từ IP `45.84.107.198`, Attacker kiểm thử lỗ hổng SSRF qua tham số `check_url` của endpoint `/visa-status`. Quan sát thấy HTTP response trả về nội dung HTML của Google, xác nhận web server tồn tại lỗ hổng SSRF (PCAP). |
| 2024-10-15 10:17:31 – 10:17:46 | Discovery | T1580 | Cloud Infrastructure Discovery | Attacker khai thác SSRF để truy vấn dịch vụ IMDSv1 (`169.254.169.254`), liệt kê các danh mục metadata và thu thập thông tin EC2 Instance ID (`i-035f09798d122e824`) của web server (PCAP). |
| 2024-10-15 10:17:47 | Credential Access | T1552.005 | Unsecured Credentials: Cloud Instance Metadata API | Attacker truy vấn IMDSv1 để xác định IAM Role (`EC2-S3-Visa`) được gán cho EC2 instance, sau đó đánh cắp bộ IAM Role credentials tạm thời thứ nhất (PCAP). |
| 2024-10-15 10:18:25 | Discovery | T1580 | Cloud Infrastructure Discovery | Từ IP `23.154.177.11`, attacker truy vấn IMDSv1 xác định được Availability Zone của EC2 instance là `eu-central-1b` (PCAP). |
| 2024-10-15 10:18:39 – 10:18:51 | Credential Access | T1552.005 | Unsecured Credentials: Cloud Instance Metadata API | Từ IP `109.70.100.5`, attacker tiếp tục khai thác SSRF để đánh cắp bộ credentials thứ hai của IAM Role `EC2-S3-Visa`. Bộ credentials này được sử dụng trong toàn bộ các hoạt động hậu khai thác ghi nhận được về sau (PCAP, CloudTrail). |
| 2024-10-15 10:20:45 | Initial Access | T1078.004 | Valid Accounts: Cloud Accounts | Từ IP `185.220.101.5`, attacker sử dụng IAM Role credentials đã đánh cắp để gọi API `GetCallerIdentity`, xác minh danh tính và tính hợp lệ của credentials trước khi thực hiện các hành động tiếp theo (CloudTrail). |
| 2024-10-15 10:21:48 | Impact / Defense Impairment | T1489 / T1578.003 | Service Stop / Modify Cloud Compute Infrastructure: Delete Cloud Instance | Từ IP `185.220.100.243`, attacker gọi API `TerminateInstances` nhằm terminate EC2 instance đang chạy web server. Hành động **thất bại** do IAM Role không có quyền `ec2:TerminateInstances` lên tài nguyên tương ứng (CloudTrail). |
| 2024-10-15 10:22:13 | Discovery | T1087.004 | Account Discovery: Cloud Account | Từ IP `23.154.177.26`, attacker gọi API `ListRoles` nhằm liệt kê các IAM Role trong AWS account và thăm dò phạm vi quyền hạn có thể khai thác (CloudTrail). |
| 2024-10-15 10:23:57 | Persistence | T1136.003 | Create Account: Cloud Account | Từ IP `94.131.3.2`, attacker gọi API `CreateUser` nhằm tạo IAM user backdoor tên `H3ll` để duy trì quyền truy cập vào môi trường AWS. Hành động **thất bại** với lỗi `AccessDenied` do không có quyền tương ứng (CloudTrail). |
| 2024-10-15 10:24:57 | Discovery | T1580 | Cloud Infrastructure Discovery | Từ IP `84.252.120.163`, attacker gọi API `ListBuckets` nhằm liệt kê các S3 bucket mà role có thể truy cập (CloudTrail). |
| 2024-10-15 10:25:14 | Discovery | T1619 | Cloud Storage Object Discovery | Từ IP `185.220.101.16`, attacker gọi API `ListObjects` để liệt kê các object bên trong S3 bucket `tourists-visa-info`, xác định các tệp dữ liệu chứa thông tin visa của khách du lịch (CloudTrail). |
| 2024-10-15 10:25:26 – 10:47:50 | Collection / Exfiltration | T1530 | Data from Cloud Storage | Attacker liên tục gọi API `GetObject` để tải xuống toàn bộ các tệp CSV chứa thông tin visa của khách du lịch từ bucket `tourists-visa-info`. Tổng dung lượng dữ liệu bị trích xuất thành công là **5.449.252.456 bytes (~5,08 GiB)** (CloudTrail). |
| 2024-10-15 10:49:45 – 10:49:46 | Impact | T1485 | Data Destruction | Sau khi hoàn tất việc đánh cắp dữ liệu, từ IP `193.189.100.204`, attacker gọi API `DeleteObject` để xóa toàn bộ các tệp CSV trong bucket `tourists-visa-info` (CloudTrail). |
| 2024-10-15 10:50:04 | Discovery | T1619 | Cloud Storage Object Discovery | Từ IP `109.70.100.67`, attacker gọi API `ListObjects` nhằm kiểm tra và xác nhận toàn bộ object trong bucket đã bị xóa (CloudTrail). |
| 2024-10-15 10:50:05 | Impact | T1485 | Data Destruction | Từ IP `185.220.100.241`, attacker gọi API `DeleteBucket` để xóa hoàn toàn S3 bucket `tourists-visa-info` (CloudTrail). |
| 2024-10-15 10:20:45 – 10:50:05 | Command and Control | T1090.003 | Proxy: Multi-hop Proxy | Trong suốt quá trình tấn công, attacker sử dụng 19 địa chỉ IP thuộc các Tor exit node nhằm che giấu IP nguồn. |

## IOC (Indicators of Compromise)

### Địa chỉ IP nguồn của attacker (Tor Exit Nodes)

- **Giai đoạn khai thác SSRF (PCAP):** `45.84.107.198`, `192.42.116.183`, `147.45.78.34`, `23.154.177.11`, `109.70.100.5`
- **Giai đoạn gọi AWS API (CloudTrail):** `185.220.101.5`, `185.220.100.243`, `23.154.177.26`, `94.131.3.2`, `84.252.120.163`, `185.220.101.16`, `91.103.253.141`, `192.42.116.200`, `185.220.101.77`, `192.42.116.193`, `109.70.100.6`, `104.244.78.162`, `185.220.101.156`, `107.189.31.187`, `192.42.116.192`, `204.8.96.105`, `193.189.100.204`, `109.70.100.67`, `185.220.100.241`

### User-Agent của attacker

```text
aws-cli/2.18.5 md/awscrt#0.21.2 ua/2.0 os/linux#6.8.0-1016-aws md/arch#x86_64 lang/python#3.12.6 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/distrib#ubuntu.24 md/prompt#off
```
