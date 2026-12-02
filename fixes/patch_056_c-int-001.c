# Integer overflow in size calculation
# CWE-190 | Severity: HIGH
# File: dlls/crypt32/tests/base64.c line 446

**Risk:** Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
