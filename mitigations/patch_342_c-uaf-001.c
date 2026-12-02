# Use-after-free pattern
# CWE-416 | Severity: HIGH
# File: dlls/comdlg32/filedlg31.c line 461

**Risk:** Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
