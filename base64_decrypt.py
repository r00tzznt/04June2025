#!/usr/bin/env python3
import base64, binascii

# strr = "bbvEaEM4DNhReS97SsKjsVjr75nAVxINS7KgOK/kK4g="

# strr = "bbvEaEM4DNhReS97SsKjsVjr75nAVxINS7KgOK/kK4g="

# strr = "ayJW/fSRooIxWJnKItGEynnq9I6RReorqw++MGPAWeE="

strr = "bbvEaEM4DNhReS97SsKjsVjr75nAVxINS7KgOK/kK4g="

print(len(strr))  # 44

b = base64.b64decode(strr)
print(len(b))  # 32

print(binascii.hexlify(b))
