# DECRYPT FIRMWARE ANALYSIS

> Tran Trong Huy - 05/05/2025

## [1]. Reverse Analysis

Danh sách các hàm đã Rename :

![alt text](image.png)

Hướng phân tích đầu tiên là xác định binary phụ trách việc update firmware - binary `"fwupd"` .

Xác định các string và các hàm được import trong binary thì có các hàm liên quan đến quá trình mã hóa và giải mã => xác định được entry để phân tích:

![alt text](image-1.png)

Xác định thuật toán được sử dụng là AES-CBC và hàm khởi tạo key, iv cùng với chọn mode giải mã 128 hoặc 256 được xử lý ở function `"fn_Decrypt_Init_key_iv_166A0()"` .

Cấu trúc 1 file firmware bị mã hóa :

```perl
┌─────────────────────────── file begins ──────────────────────────┐
│ 1. PJL header (ASCII, < 1 KiB)                                   │
│      "...\x1B%-12345X@PJL"                                       │
│      @PJL COMMENT MODEL=...                                      │
│      @PJL COMMENT VERSION=CLRWTRXXXN002.2445A.00                 │
│      @PJL COMMENT DATECODE=20241107                              │
│      @PJL UPGRADE SIZE=95748408                                  │
│      ...                                                         │
│      @PJL ENTER LANGUAGE=FWUPDATE2                               │
│      ^  HP printer enters a mini-protocol for FW update          │
├──────────────────────────────────────────────────────────────────┤
│ 2. decimal/hex number    <- **kích thước manifest XML**          │
│      ví dụ "741" hoặc "02E6" (kết thúc bằng \\r\\n)              │
├──────────────────────────────────────────────────────────────────┤
│ 3. manifest XML  (clear-text, schema `webfwupdate.xsd`)          │
│      <manifest> ... </manifest>                                  │
│        <version>0.9|2.0</version>            ← chọn AES-128/256  │
│        <signedInfo>                                              │
│           <current_revision>ANY</current_revision>               │
│           <updated_revision>CLRWTRXXXN002.2445A.00</...>         │
│                                                                  │
│           <LBI_blob>                                             │
│               <size_compressed>  7696292 </...>                  │
│               <size_uncompressed>8809152 </...>                  │
│               <blob_digest_uncompressed>  (SHA-256 ÷ Base64)     │
│           </LBI_blob>                                            │
│           <rootfs_blob> ... id/size/digest ...                   │
│        </signedInfo>                                             │
│      </manifest>                                                 │
├──────────────────────────────────────────────────────────────────┤
│ 4. CR/LF                                                         │
│ 5. size line *hex* của **blob#1** (LBI) + CR/LF                  │
│      ví dụ "756F80"  (= 0×756F80 = 7 699 264)                    │
├──────────────────────────────────────────────────────────────────┤
│ 6. BLOB #1 (LBI) → **payload nén LZMA, sau đó mã hóa AES-CBC**   │
│      • nếu <version> = 0.9  → AES-128-CBC, IV = 0×00 ×16         │
│      • nếu <version> = 2.0  → IV = **16 byte** nằm ngay trước    │
│                                phần ciphertext                   │
│      (padding = OFF)                                             │
│      độ dài chính xác = <size_compressed>                        │
├──────────────────────────────────────────────────────────────────┤
│ 7. size line *hex* của **blob#2** (rootfs) + CR/LF               │
├──────────────────────────────────────────────────────────────────┤
│ 8. BLOB #2 (rootfs) – cùng định dạng với blob #1                 │
│      độ dài = size_compressed(rootfs)                            │
└─────────────────────────── file ends ────────────────────────────┘
```

## [2]. AES-CBC Key

```palintext
v39_key = SHA‑256( 14‑byte_s ⧺ str1 ⧺ [str2] ⧺ 32‑byte_a2 )
```

Chuỗi key là mã hóa SHA256 của các chuỗi thành phần rồi ghép lại

Xác định được chuỗi thành phần thứ 1 qua dịch ngược đoạn mã

```python
#!/usr/bin/env python3
import sys

s = [0x14, 0x7F, 0x76, 0x00, 0x3D, 0x3B, 0x1C, 0x0C, 0x09, 0x2D, 0x3A, 0x3E, 0x14, 0x04, 0x00, 0x00, 0xE4]

result = []

key = 84

for i in range (0, 14):
    a = s[i] ^ key
    key += 1
    result.append(chr(a))

print(result)

# s[14] = ['@', '*', ' ', 'W', 'e', 'b', 'F', 'W', 'U', 'p', 'd', 'a', 't', 'e']
```

Chưa xác định được các chuỗi tiếp theo do các chuỗi liên quan đến đối số của hàm này là a3 khi được kiểm tra trong hàm `"fn_compare_string_ANY_1A81C()"` .

Tham khảo tài liệu ở phần References thì key được cấu tạo từ ba thành phần

1. A static XOR-encrypted key
2. The HP internal firmware project name
3. The checksum of the decompressed firmware blob

## [3]. AES-CBC iv

Chưa xác định được nhưng phân tích được follow hàm từ đó sinh giá trị cho iv theo mode được chọn. Hàm `"fn_check_version_1A848()"` kiểm tra xem firmware là phiên bản 0.9 hay 2.0 ; từ đó xác định mode AES-CBC xử lý tương ứng .

- Nếu version là 0.9 => mode AES-CBC 128 => iv = 0 .

- Nếu version là 2.0 => mode AES-CBC 256 => iv được sinh ra liên quan đến con trỏ hàm ảo lấy theo địa chỉ của đối số a1 .

## [4]. References

- https://neodyme.io/en/blog/pwn2own-2022_printer_rce/#tldr

```plaintext
Microsoft Windows [Version 10.0.19045.5854]
(c) Microsoft Corporation. All rights reserved.

C:\Users\Admin>python
Python 3.13.1 (tags/v3.13.1:0671451, Dec  3 2024, 19:06:28) [MSC v.1942 64 bit (AMD64)] on win32
Type "help", "copyright", "credits" or "license" for more information.
>>> 756FB0 + 9C0
  File "<python-input-0>", line 1
    756FB0 + 9C0
      ^
SyntaxError: invalid decimal literal
>>>
>>> 0x756FB0 + 0x9C0
7698800
>>> hex(0x756FB0 + 0x9C0)
'0x757970'
>>> 0x53F89F0
88050160
>>> 0x756FB0
7696304
>>> 7696292 % 16
4
>>> 7696304 % 16
0
>>> 88050157 % 16
13
>>> 0x53F89F0 % 16
0
>>>

kết thúc phần thông tin đầu file : 0x27d

bắt đầu phần manifest : 0x282 ( \x0A741\xA0 )

kết thúc phần manifest :  hex(0x282 + 0x741) = '0x9c3'
```
