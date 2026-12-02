# Security audit: wine-mirror/wine

Date: 2026-12-02 | Auditor: [mutsuumii](https://github.com/mutsuumii)

## Summary

Found 356 issue(s): 97 critical, 258 high, 1 medium.

## Findings

### 1. [CRITICAL] Format string vulnerability

**CWE-134** | `libs/ffmpeg/libavutil/timecode.c` line 149

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(buf, AV_TIMECODE_STR_SIZE,
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 2. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/d3d11/decoder.c` line 73

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(decoder);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 3. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/d3d11/decoder.c` line 196

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(object);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 4. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/d3d11/decoder.c` line 203

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(object);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 5. [HIGH] Integer overflow in size calculation

**CWE-190** | `tools/winebuild/parser.c` line 843

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
all_names = xmalloc( (exports->nb_names + nb_exp_names) * sizeof(all_names[0]) );
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 6. [HIGH] Integer overflow in size calculation

**CWE-190** | `tools/winebuild/parser.c` line 867

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
exports->names = xmalloc( exports->nb_names * sizeof(exports->names[0]) );
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 7. [HIGH] Integer overflow in size calculation

**CWE-190** | `tools/winebuild/parser.c` line 901

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
exports->ordinals = xmalloc( count * sizeof(exports->ordinals[0]) );
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 8. [HIGH] Integer overflow in size calculation

**CWE-190** | `tools/winebuild/parser.c` line 938

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
exports->entry_points = xmalloc( spec->entry_points.count * sizeof(*exports->entry_points) );
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 9. [HIGH] Use-after-free pattern

**CWE-416** | `tools/winebuild/parser.c` line 495

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( args );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 10. [HIGH] Use-after-free pattern

**CWE-416** | `tools/winebuild/parser.c` line 863

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( all_names );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 11. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/parser.c` line 351

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
odp->link_name = xstrdup( odp->name );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 12. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/parser.c` line 355

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
odp->link_name = xstrdup( token );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 13. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/parser.c` line 415

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
odp->link_name = xstrdup( odp->name );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 14. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/parser.c` line 417

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
odp->link_name = xstrdup( token );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 15. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/parser.c` line 444

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
odp->link_name = xstrdup( odp->name );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 16. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/parser.c` line 448

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
odp->link_name = xstrdup( token );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 17. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/parser.c` line 469

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *args = xstrdup( token + 5 );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 18. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/parser.c` line 587

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
odp->name = xstrdup( token );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 19. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/parser.c` line 716

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
apiset->strings = xrealloc( apiset->strings, apiset->str_size );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 20. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/parser.c` line 843

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
all_names = xmalloc( (exports->nb_names + nb_exp_names) * sizeof(all_names[0]) );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 21. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/parser.c` line 867

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
exports->names = xmalloc( exports->nb_names * sizeof(exports->names[0]) );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 22. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/parser.c` line 901

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
exports->ordinals = xmalloc( count * sizeof(exports->ordinals[0]) );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 23. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/parser.c` line 938

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
exports->entry_points = xmalloc( spec->entry_points.count * sizeof(*exports->entry_points) );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 24. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/parser.c` line 961

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
spec32->file_name = xstrdup( spec16->file_name );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 25. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/parser.c` line 963

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
spec32->init_func = xstrdup( "DllMain" );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 26. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/parser.c` line 970

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
odp->name = xstrdup( "__wine_spec_dos_header" );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 27. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/parser.c` line 973

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
odp->link_name = xstrdup( ".L__wine_spec_dos_header" );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 28. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/parser.c` line 980

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
odp->name = xstrdup( "__wine_spec_main_module" );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 29. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/parser.c` line 983

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
odp->link_name = xstrdup( ".L__wine_spec_main_module" );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 30. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/parser.c` line 998

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
odp->name = xstrdup( odp16->name );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 31. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/parser.c` line 1001

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
odp->link_name = xstrdup( odp16->link_name );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 32. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/parser.c` line 1069

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
spec->file_name = xstrdup( token );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 33. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/parser.c` line 1160

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
odp->link_name = xstrdup( token );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 34. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/parser.c` line 1166

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
odp->link_name = xstrdup( name );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 35. [HIGH] Use-after-free pattern

**CWE-416** | `libs/lcms2/src/cmserr.c` line 162

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
// free(NULL) is defined a no-op by C99, therefore it is safe to
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 36. [HIGH] Use-after-free pattern

**CWE-416** | `libs/lcms2/src/cmserr.c` line 165

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
if (Ptr) free(Ptr);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 37. [HIGH] Missing NULL check after allocation

**CWE-476** | `libs/lcms2/src/cmserr.c` line 141

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
return (void*) malloc(size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 38. [HIGH] Missing NULL check after allocation

**CWE-476** | `libs/lcms2/src/cmserr.c` line 178

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
return realloc(Ptr, size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 39. [CRITICAL] Format string vulnerability

**CWE-134** | `programs/winecfg/appdefaults.c` line 429

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
swprintf(buffer, ARRAY_SIZE(buffer), L"Microsoft %s", version->szDescription);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 40. [CRITICAL] Format string vulnerability

**CWE-134** | `programs/winecfg/appdefaults.c` line 464

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
swprintf(buffer, ARRAY_SIZE(buffer), L"Microsoft %s", version->szDescription);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 41. [HIGH] Use-after-free pattern

**CWE-416** | `programs/winecfg/appdefaults.c` line 157

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(winver);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 42. [HIGH] Use-after-free pattern

**CWE-416** | `programs/winecfg/appdefaults.c` line 182

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(winver);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 43. [HIGH] Use-after-free pattern

**CWE-416** | `programs/winecfg/appdefaults.c` line 538

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(winver);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 44. [MEDIUM] Large stack allocation (potential stack overflow)

**CWE-770** | `libs/xml2/encoding.c` line 2545

alloca() or large fixed VLA on stack. If size is attacker-controlled or too large, stack overflow corrupts adjacent frames.

```
unsigned char convbuf[32000];
```

**Fix:** Use heap allocation (malloc) for large or variable-sized buffers. Enforce a size cap before alloca().
---

### 45. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/crypt32/tests/base64.c` line 661

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(str, header);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 46. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/crypt32/tests/base64.c` line 664

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat(str, toDecode);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 47. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/crypt32/tests/base64.c` line 666

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat(str, trailer);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 48. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/crypt32/tests/base64.c` line 693

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(str, garbage);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 49. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/crypt32/tests/base64.c` line 695

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat(str, header);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 50. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/crypt32/tests/base64.c` line 696

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat(str, toDecode);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 51. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/crypt32/tests/base64.c` line 698

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat(str, trailer);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 52. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/crypt32/tests/base64.c` line 1323

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(str_a + 1, "00");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 53. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/crypt32/tests/base64.c` line 109

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
ret = malloc(len * sizeof(WCHAR));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 54. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/crypt32/tests/base64.c` line 212

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
strW = malloc(strLen * sizeof(WCHAR));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 55. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/crypt32/tests/base64.c` line 442

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
hex = malloc(strLen * sizeof(WCHAR));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 56. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/crypt32/tests/base64.c` line 446

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
ptr = cmp = malloc(strLen * sizeof(WCHAR));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 57. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/crypt32/tests/base64.c` line 567

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
hex = malloc(strLen * sizeof(WCHAR) + 256);
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 58. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/crypt32/tests/base64.c` line 570

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
ptr = cmp = malloc(strLen * sizeof(WCHAR) + 256);
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 59. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/crypt32/tests/base64.c` line 173

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(str);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 60. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/crypt32/tests/base64.c` line 246

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(strW);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 61. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/crypt32/tests/base64.c` line 247

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(headerW);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 62. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/crypt32/tests/base64.c` line 248

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(trailerW);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 63. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/crypt32/tests/base64.c` line 320

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(str);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 64. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/crypt32/tests/base64.c` line 333

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(strW);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 65. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/crypt32/tests/base64.c` line 354

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(encodedW);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 66. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/crypt32/tests/base64.c` line 374

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(str);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 67. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/crypt32/tests/base64.c` line 399

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(encodedW);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 68. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/crypt32/tests/base64.c` line 545

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(hex);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 69. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/crypt32/tests/base64.c` line 546

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(hex_a);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 70. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/crypt32/tests/base64.c` line 547

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(cmp);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 71. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/crypt32/tests/base64.c` line 548

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(cmp_a);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 72. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/crypt32/tests/base64.c` line 636

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(hex);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 73. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/crypt32/tests/base64.c` line 637

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(cmp);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 74. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/crypt32/tests/base64.c` line 689

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(buf);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 75. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/crypt32/tests/base64.c` line 721

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(buf);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 76. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/crypt32/tests/base64.c` line 724

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(str);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 77. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/crypt32/tests/base64.c` line 109

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ret = malloc(len * sizeof(WCHAR));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 78. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/crypt32/tests/base64.c` line 144

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
str = malloc(strLen);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 79. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/crypt32/tests/base64.c` line 212

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
strW = malloc(strLen * sizeof(WCHAR));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 80. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/crypt32/tests/base64.c` line 315

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
str = malloc(strLen);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 81. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/crypt32/tests/base64.c` line 328

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
strW = malloc(strLen);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 82. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/crypt32/tests/base64.c` line 368

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
str = malloc(strLen);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 83. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/crypt32/tests/base64.c` line 442

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
hex = malloc(strLen * sizeof(WCHAR));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 84. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/crypt32/tests/base64.c` line 443

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
hex_a = malloc(strLen);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 85. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/crypt32/tests/base64.c` line 446

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ptr = cmp = malloc(strLen * sizeof(WCHAR));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 86. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/crypt32/tests/base64.c` line 447

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
cmp_a = malloc(strLen);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 87. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/crypt32/tests/base64.c` line 567

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
hex = malloc(strLen * sizeof(WCHAR) + 256);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 88. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/crypt32/tests/base64.c` line 570

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ptr = cmp = malloc(strLen * sizeof(WCHAR) + 256);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 89. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/crypt32/tests/base64.c` line 653

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
str = malloc(len);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 90. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/crypt32/tests/base64.c` line 670

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
buf = malloc(bufLen);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 91. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/crypt32/tests/base64.c` line 709

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
buf = malloc(bufLen);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 92. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/win32u/scroll.c` line 1137

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if (!(info = calloc( 1, sizeof(*info) ))) return;
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 93. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/concrt140/concrt140.c` line 63

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(mem);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 94. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/concrt140/concrt140.c` line 47

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
retval = malloc(size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 95. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/dmloader/loader.c` line 930

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if (!(obj = calloc(1, sizeof(*obj)))) return E_OUTOFMEMORY;
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 96. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/dmloader/loader.c` line 179

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(obj);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 97. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/dmloader/loader.c` line 183

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(This);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 98. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/dmloader/loader.c` line 759

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(obj);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 99. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/dmloader/loader.c` line 445

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
pObjectEntry = calloc(1, sizeof(*pObjectEntry));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 100. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/dmloader/loader.c` line 578

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
pNewEntry = calloc(1, sizeof(*pNewEntry));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 101. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/dmloader/loader.c` line 613

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
This->search_paths[index] = malloc(MAX_PATH);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 102. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/d3dcompiler_43/bytecodewriter.c` line 48

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if (!(new_elements = realloc(*elements, new_capacity * size)))
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 103. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/d3dcompiler_43/bytecodewriter.c` line 81

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
ret->src = calloc(1, srcs * sizeof(*ret->src));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 104. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/d3dcompiler_43/bytecodewriter.c` line 123

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
newarray = realloc(shader->constF, sizeof(*shader->constF) * (shader->num_cf + 1));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 105. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/d3dcompiler_43/bytecodewriter.c` line 165

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
newarray = realloc(shader->constI, sizeof(*shader->constI) * (shader->num_ci + 1));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 106. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/d3dcompiler_43/bytecodewriter.c` line 207

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
newarray = realloc(shader->constB, sizeof(*shader->constB) * (shader->num_cb + 1));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 107. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/d3dcompiler_43/bytecodewriter.c` line 279

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
newdecl = realloc(*decl, sizeof(**decl) * ((*num) + 1));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 108. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/d3dcompiler_43/bytecodewriter.c` line 327

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
newarray = realloc(shader->samplers, sizeof(*shader->samplers) * (shader->num_samplers + 1));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 109. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/d3dcompiler_43/bytecodewriter.c` line 84

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(ret);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 110. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/d3dcompiler_43/bytecodewriter.c` line 2509

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(writer);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 111. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/d3dcompiler_43/bytecodewriter.c` line 2559

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(buffer);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 112. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/d3dcompiler_43/bytecodewriter.c` line 2561

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(writer);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 113. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/d3dcompiler_43/bytecodewriter.c` line 2597

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(shader);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 114. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/d3dcompiler_43/bytecodewriter.c` line 74

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
struct instruction *ret = calloc(1, sizeof(*ret));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 115. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/d3dcompiler_43/bytecodewriter.c` line 81

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ret->src = calloc(1, srcs * sizeof(*ret->src));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 116. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/d3dcompiler_43/bytecodewriter.c` line 123

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
newarray = realloc(shader->constF, sizeof(*shader->constF) * (shader->num_cf + 1));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 117. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/d3dcompiler_43/bytecodewriter.c` line 133

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
shader->constF = calloc(1, sizeof(*shader->constF));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 118. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/d3dcompiler_43/bytecodewriter.c` line 141

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
newconst = calloc(1, sizeof(*newconst));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 119. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/d3dcompiler_43/bytecodewriter.c` line 165

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
newarray = realloc(shader->constI, sizeof(*shader->constI) * (shader->num_ci + 1));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 120. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/d3dcompiler_43/bytecodewriter.c` line 175

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
shader->constI = calloc(1, sizeof(*shader->constI));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 121. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/d3dcompiler_43/bytecodewriter.c` line 183

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
newconst = calloc(1, sizeof(*newconst));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 122. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/d3dcompiler_43/bytecodewriter.c` line 207

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
newarray = realloc(shader->constB, sizeof(*shader->constB) * (shader->num_cb + 1));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 123. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/d3dcompiler_43/bytecodewriter.c` line 217

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
shader->constB = calloc(1, sizeof(*shader->constB));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 124. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/d3dcompiler_43/bytecodewriter.c` line 225

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
newconst = calloc(1, sizeof(*newconst));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 125. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/d3dcompiler_43/bytecodewriter.c` line 261

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
*decl = calloc(1, sizeof(**decl));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 126. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/d3dcompiler_43/bytecodewriter.c` line 279

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
newdecl = realloc(*decl, sizeof(**decl) * ((*num) + 1));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 127. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/d3dcompiler_43/bytecodewriter.c` line 306

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
shader->samplers = calloc(1, sizeof(*shader->samplers));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 128. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/d3dcompiler_43/bytecodewriter.c` line 327

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
newarray = realloc(shader->samplers, sizeof(*shader->samplers) * (shader->num_samplers + 1));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 129. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/d3dcompiler_43/bytecodewriter.c` line 399

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ret = calloc(1, sizeof(*ret));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 130. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/bluetoothapis/tests/device.c` line 274

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf( msg, ARRAY_SIZE( msg ), "Accept auth request from %s (address %s, method %d, passkey %lu)?",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 131. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/bluetoothapis/tests/device.c` line 464

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
devices = realloc( devices, (devices_len + 1) * sizeof( *devices ) );
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 132. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/bluetoothapis/tests/device.c` line 448

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( devices );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 133. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/bluetoothapis/tests/device.c` line 536

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( devices );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 134. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/bluetoothapis/tests/device.c` line 439

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
devices = calloc( 1, sizeof( *devices ) );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 135. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/bluetoothapis/tests/device.c` line 464

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
devices = realloc( devices, (devices_len + 1) * sizeof( *devices ) );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 136. [HIGH] Integer overflow in size calculation

**CWE-190** | `libs/mpg123/src/compat/compat_str.c` line 32

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
void *INT123_safe_realloc(void *ptr, size_t size)
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 137. [HIGH] Integer overflow in size calculation

**CWE-190** | `libs/mpg123/src/compat/compat_str.c` line 50

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
void *INT123_safer_realloc(void *ptr, size_t size)
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 138. [HIGH] Integer overflow in size calculation

**CWE-190** | `libs/mpg123/src/compat/compat_str.c` line 100

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
buf = calloc(len + 1, sizeof (char)); /* Can we assume sizeof char always = 1? */
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 139. [HIGH] Integer overflow in size calculation

**CWE-190** | `libs/mpg123/src/compat/compat_str.c` line 129

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
buf = calloc(len + 1, sizeof (wchar_t)); /* Allocate memory accordingly */
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 140. [HIGH] Use-after-free pattern

**CWE-416** | `libs/mpg123/src/compat/compat_str.c` line 54

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(ptr);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 141. [HIGH] Missing NULL check after allocation

**CWE-476** | `libs/mpg123/src/compat/compat_str.c` line 34

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
if(ptr == NULL) return malloc(size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 142. [HIGH] Missing NULL check after allocation

**CWE-476** | `libs/mpg123/src/compat/compat_str.c` line 35

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
else return realloc(ptr, size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 143. [HIGH] Missing NULL check after allocation

**CWE-476** | `libs/mpg123/src/compat/compat_str.c` line 44

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
if(ptr == NULL) return malloc(size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 144. [HIGH] Missing NULL check after allocation

**CWE-476** | `libs/mpg123/src/compat/compat_str.c` line 45

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
else return realloc(ptr, size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 145. [HIGH] Missing NULL check after allocation

**CWE-476** | `libs/mpg123/src/compat/compat_str.c` line 100

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
buf = calloc(len + 1, sizeof (char)); /* Can we assume sizeof char always = 1? */
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 146. [HIGH] Missing NULL check after allocation

**CWE-476** | `libs/mpg123/src/compat/compat_str.c` line 129

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
buf = calloc(len + 1, sizeof (wchar_t)); /* Allocate memory accordingly */
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 147. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/msi/insert.c` line 315

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( iv );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 148. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/msi/insert.c` line 376

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
iv = calloc( 1, sizeof *iv );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 149. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/mmsystem.dll16/driver.c` line 260

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(drvName, lpDriverName);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 150. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/windows.media.speech/recognizer.c` line 1115

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if (!(impl = calloc(1, sizeof(*impl)))) return E_OUTOFMEMORY;
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 151. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/windows.media.speech/recognizer.c` line 1116

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if (!(session = calloc(1, sizeof(*session))))
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 152. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/windows.media.speech/recognizer.c` line 85

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(impl);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 153. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/windows.media.speech/recognizer.c` line 282

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(tmp_buf);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 154. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/windows.media.speech/recognizer.c` line 288

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(tmp_buf);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 155. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/windows.media.speech/recognizer.c` line 349

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(impl);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 156. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/windows.media.speech/recognizer.c` line 679

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(impl);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 157. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/windows.media.speech/recognizer.c` line 1118

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(impl);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 158. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/windows.media.speech/recognizer.c` line 1164

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(session);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 159. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/windows.media.speech/recognizer.c` line 1165

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(impl);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 160. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/d3d9/query.c` line 81

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(query);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 161. [HIGH] Integer overflow in size calculation

**CWE-190** | `programs/uninstaller/main.c` line 242

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
command = malloc(sizeof(L"msiexec /x") + wcslen(subKeyName) * sizeof(WCHAR));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 162. [HIGH] Integer overflow in size calculation

**CWE-190** | `programs/uninstaller/main.c` line 257

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
entries = realloc(entries, numentries * sizeof(uninst_entry));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 163. [HIGH] Missing NULL check after allocation

**CWE-476** | `programs/uninstaller/main.c` line 242

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
command = malloc(sizeof(L"msiexec /x") + wcslen(subKeyName) * sizeof(WCHAR));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 164. [HIGH] Missing NULL check after allocation

**CWE-476** | `programs/uninstaller/main.c` line 247

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
command = malloc(uninstlen);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 165. [HIGH] Missing NULL check after allocation

**CWE-476** | `programs/uninstaller/main.c` line 257

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
entries = realloc(entries, numentries * sizeof(uninst_entry));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 166. [HIGH] Missing NULL check after allocation

**CWE-476** | `programs/uninstaller/main.c` line 260

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
entries[numentries-1].descr = malloc(displen);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 167. [HIGH] Missing NULL check after allocation

**CWE-476** | `programs/uninstaller/main.c` line 284

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
entries = malloc(sizeof(uninst_entry));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 168. [HIGH] Use-after-free pattern

**CWE-416** | `libs/strmbase/pin.c` line 115

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(enummt);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 169. [HIGH] Integer overflow in size calculation

**CWE-190** | `libs/icui18n/olsontz.cpp` line 747

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
UDate* times = (UDate*)uprv_malloc(sizeof(UDate)*transCount); /* large enough to store all transition times */
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 170. [HIGH] Use-after-free pattern

**CWE-416** | `libs/icui18n/olsontz.cpp` line 685

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
uprv_free(historicRules);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 171. [HIGH] Use-after-free pattern

**CWE-416** | `libs/icui18n/olsontz.cpp` line 775

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
uprv_free(times);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 172. [HIGH] Use-after-free pattern

**CWE-416** | `libs/icui18n/olsontz.cpp` line 793

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
uprv_free(times);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 173. [HIGH] Missing NULL check after allocation

**CWE-476** | `libs/icui18n/olsontz.cpp` line 747

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
UDate* times = (UDate*)uprv_malloc(sizeof(UDate)*transCount); /* large enough to store all transition times */
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 174. [HIGH] Missing NULL check after allocation

**CWE-476** | `libs/icui18n/olsontz.cpp` line 771

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
historicRules = (TimeArrayTimeZoneRule**)uprv_malloc(sizeof(TimeArrayTimeZoneRule*)*historicRuleCount);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 175. [HIGH] Use-after-free pattern

**CWE-416** | `libs/icui18n/utrans.cpp` line 360

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
uprv_free(uenum);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 176. [HIGH] Missing NULL check after allocation

**CWE-476** | `libs/icui18n/utrans.cpp` line 382

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ute=(UTransEnumeration *)uprv_malloc(sizeof(UTransEnumeration));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 177. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/mshtml/loadopts.c` line 105

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(last);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 178. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/mshtml/loadopts.c` line 108

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(This);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 179. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/mshtml/loadopts.c` line 157

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
iter = malloc(sizeof(load_opt));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 180. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/mshtml/loadopts.c` line 174

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
iter->buffer = malloc(cbBuf);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 181. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/mshtml/loadopts.c` line 195

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ret = malloc(sizeof(HTMLLoadOptions));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 182. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tools/winebuild/main.c` line 102

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy( spec->file_name, name );
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 183. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `tools/winebuild/main.c` line 589

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat( spec->file_name, exec_mode == MODE_EXE ? ".exe" : ".dll" );
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 184. [HIGH] Use-after-free pattern

**CWE-416** | `tools/winebuild/main.c` line 148

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free( str );
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 185. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/main.c` line 101

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
spec->file_name = xmalloc( strlen(name) + 5 );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 186. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/main.c` line 115

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
spec->file_name = xstrdup( output_file_name );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 187. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/main.c` line 121

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
spec->dll_name = xstrdup( spec->file_name );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 188. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/main.c` line 130

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *major, *minor, *str = xstrdup( subsystem );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 189. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/main.c` line 154

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
target_alias = xstrdup( name );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 190. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/main.c` line 358

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
strarray_add( &tools_path, xstrdup( optarg ));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 191. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/main.c` line 364

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
spec_file_name = xstrdup( optarg );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 192. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/main.c` line 368

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
main_spec->file_name = xstrdup( optarg );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 193. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/main.c` line 390

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
else if (!strncmp( optarg, "cpu=", 4 )) cpu_option = xstrdup( optarg + 4 );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 194. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/main.c` line 391

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
else if (!strncmp( optarg, "fpu=", 4 )) fpu_option = xstrdup( optarg + 4 );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 195. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/main.c` line 392

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
else if (!strncmp( optarg, "arch=", 5 )) arch_option = xstrdup( optarg + 5 );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 196. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/main.c` line 396

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
main_spec->main_module = xstrdup( optarg );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 197. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/main.c` line 399

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
main_spec->dll_name = xstrdup( optarg );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 198. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/main.c` line 408

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
main_spec->init_func = xstrdup( optarg );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 199. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/main.c` line 426

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
output_file_name = xstrdup( optarg );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 200. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/main.c` line 429

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
strarray_add( &res_files, xstrdup( optarg ));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 201. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/main.c` line 556

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
spec->src_name = xstrdup( input_file_name );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 202. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/winebuild/main.c` line 615

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
if (!spec->init_func) spec->init_func = xstrdup( get_default_entry_point( spec ));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 203. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 273

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(buf, psbeginfeature, feature, value);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 204. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 362

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat( buf, info->page->Name );
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 205. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 363

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat( buf, "\n");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 206. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 442

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(buf, psheader, escaped_title);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 207. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 481

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(buf, psfooter, ctx->bbox.left, ctx->bbox.top,
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 208. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 550

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(name, "%d", ctx->job.PageNo);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 209. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 574

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(buf, psnewpage, name, ctx->job.PageNo,
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 210. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 592

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(buf, psmoveto, x, y);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 211. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 600

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(buf, pslineto, x, y);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 212. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 617

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(buf, psrectangle, x, y, width, height, -width);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 213. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 636

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(buf, pscurveto, pts[0].x, pts[0].y, pts[1].x, pts[1].y, pts[2].x, pts[2].y );
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 214. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 651

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf( buf, psfindfont, name );
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 215. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 656

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf( buf, pssizematrix, size.xx, size.xy, size.yx, size.yy );
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 216. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 663

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf( buf, psrotatefont, -escapement );
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 217. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 699

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(buf, pssetline, ctx->pen.width, ctx->pen.join, ctx->pen.endcap);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 218. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 705

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
pos += sprintf( buf + pos, " %lu", ctx->pen.dash[i] );
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 219. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 707

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(buf + pos, "] %u setdash\n", 0);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 220. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 710

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(buf, "[] %u setdash\n", 0);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 221. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 789

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(buf, "[/Indexed /DeviceRGB %d\n<\n", size);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 222. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 806

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(ptr, "%02x%02x%02x%c", (int)GetRValue(map[i]),
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 223. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 823

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
ptr += sprintf(ptr, "%02x%02x%02x%c", rgb->rgbRed, rgb->rgbGreen, rgb->rgbBlue,
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 224. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 846

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(buf, start, widthSrc, heightSrc,
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 225. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 849

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(buf, start, widthSrc, heightSrc,
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 226. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 856

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(buf, decode1, 255);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 227. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 860

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(buf, decode1, 15);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 228. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 864

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(buf, decode1, 1);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 229. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 869

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(buf, decode1, 1);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 230. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 871

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(buf, decode3);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 231. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 880

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(buf, endbits, bits);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 232. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 896

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(buf, start, xDst, yDst, widthDst, heightDst);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 233. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 916

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(ptr, "%02x", bytes[i]);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 234. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 919

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(ptr, "\n");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 235. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 947

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(buf, psarrayput, pszArrayName, nIndex, lObject);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 236. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 955

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(buf, psarraydef, pszArrayName, nSize);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 237. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 963

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(buf, psrectclip, x, y, w, h);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 238. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 971

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(buf, psrectclip2, pszArrayName);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 239. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 1006

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(ptr, "%02x", *(bits + x + y *
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 240. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/wineps.drv/ps.c` line 1046

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(buf, do_pattern, w * w_mult, h * h_mult, w * w_mult, h * h_mult, w * w_mult, h * h_mult);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 241. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 273

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(buf, psbeginfeature, feature, value);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 242. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 442

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(buf, psheader, escaped_title);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 243. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 481

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(buf, psfooter, ctx->bbox.left, ctx->bbox.top,
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 244. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 574

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(buf, psnewpage, name, ctx->job.PageNo,
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 245. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 592

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(buf, psmoveto, x, y);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 246. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 600

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(buf, pslineto, x, y);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 247. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 617

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(buf, psrectangle, x, y, width, height, -width);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 248. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 636

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(buf, pscurveto, pts[0].x, pts[0].y, pts[1].x, pts[1].y, pts[2].x, pts[2].y );
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 249. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 651

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf( buf, psfindfont, name );
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 250. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 656

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf( buf, pssizematrix, size.xx, size.xy, size.yx, size.yy );
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 251. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 663

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf( buf, psrotatefont, -escapement );
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 252. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 699

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(buf, pssetline, ctx->pen.width, ctx->pen.join, ctx->pen.endcap);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 253. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 705

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
pos += sprintf( buf + pos, " %lu", ctx->pen.dash[i] );
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 254. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 707

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(buf + pos, "] %u setdash\n", 0);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 255. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 710

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(buf, "[] %u setdash\n", 0);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 256. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 722

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
l = snprintf(buf, sizeof(buf), psglyphshow, g_name);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 257. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 789

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(buf, "[/Indexed /DeviceRGB %d\n<\n", size);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 258. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 846

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(buf, start, widthSrc, heightSrc,
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 259. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 849

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(buf, start, widthSrc, heightSrc,
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 260. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 856

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(buf, decode1, 255);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 261. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 860

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(buf, decode1, 15);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 262. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 864

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(buf, decode1, 1);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 263. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 869

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(buf, decode1, 1);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 264. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 880

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(buf, endbits, bits);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 265. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 896

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(buf, start, xDst, yDst, widthDst, heightDst);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 266. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 947

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(buf, psarrayput, pszArrayName, nIndex, lObject);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 267. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 955

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(buf, psarraydef, pszArrayName, nSize);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 268. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 963

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(buf, psrectclip, x, y, w, h);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 269. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 971

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(buf, psrectclip2, pszArrayName);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 270. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/wineps.drv/ps.c` line 1046

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(buf, do_pattern, w * w_mult, h * h_mult, w * w_mult, h * h_mult, w * w_mult, h * h_mult);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 271. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/odbc32/tests/odbc32.c` line 198

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy( info, "03.00" );
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 272. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/odbc32/tests/odbc32.c` line 241

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy( (char *)out_con, (char *)in_con );
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 273. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/odbc32/tests/odbc32.c` line 352

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy( stmt_data.rows[0].name, "John" );
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 274. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/odbc32/tests/odbc32.c` line 361

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy( stmt_data.rows[1].name, "Mary" );
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 275. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/odbc32/tests/odbc32.c` line 412

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy( (char *)stmt_data.name_buf + pos,
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 276. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/odbc32/tests/odbc32.c` line 555

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy( (char *)name, "Id" );
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 277. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/odbc32/tests/odbc32.c` line 607

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat( path, name );
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 278. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/odbc32/tests/odbc32.c` line 648

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf( buf, "winetest%cdriver=%s%c", 0, driver_path, 0 );
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 279. [CRITICAL] Format string vulnerability

**CWE-134** | `dlls/odbc32/tests/odbc32.c` line 648

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf( buf, "winetest%cdriver=%s%c", 0, driver_path, 0 );
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 280. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/shlwapi/tests/ordinal.c` line 479

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(cmdline, "%s %s %ld %p", argv[0], argv[1], procid, hmem);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 281. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/shlwapi/tests/ordinal.c` line 1816

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat(buff2, " ");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 282. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/shlwapi/tests/ordinal.c` line 1819

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat(buff2, buff3);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 283. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/shlwapi/tests/ordinal.c` line 1828

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat(buff2, " ");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 284. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `dlls/shlwapi/tests/ordinal.c` line 1831

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcat(buff2, buff3);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 285. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/make_xftmpl.c` line 322

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
if (tok && !option_inc_var_name) option_inc_var_name = xstrdup( tok );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 286. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/make_xftmpl.c` line 327

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
if (tok && !option_inc_size_name) option_inc_size_name = xstrdup( tok );
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 287. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/make_xftmpl.c` line 394

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
option_inc_var_name = xstrdup(optarg);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 288. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/make_xftmpl.c` line 397

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
option_outfile_name = xstrdup(optarg);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 289. [HIGH] Missing NULL check after allocation

**CWE-476** | `tools/make_xftmpl.c` line 400

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
option_inc_size_name = xstrdup(optarg);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 290. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/urlmon/bindprot.c` line 944

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
tmp = realloc(This->buf, read + This->buf_size);
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 291. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/urlmon/bindprot.c` line 352

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(This);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 292. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/urlmon/bindprot.c` line 673

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(pProtocolData);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 293. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/urlmon/bindprot.c` line 1227

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(task);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 294. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/urlmon/bindprot.c` line 1253

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(data);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 295. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/urlmon/bindprot.c` line 1280

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(task);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 296. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/urlmon/bindprot.c` line 1320

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(task);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 297. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/urlmon/bindprot.c` line 1367

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(task);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 298. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/urlmon/bindprot.c` line 938

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
This->buf = malloc(BUFFER_SIZE);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 299. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/urlmon/bindprot.c` line 944

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
tmp = realloc(This->buf, read + This->buf_size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 300. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/urlmon/bindprot.c` line 1241

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
data = malloc(sizeof(PROTOCOLDATA));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 301. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/urlmon/bindprot.c` line 1250

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
task = malloc(sizeof(switch_task_t));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 302. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/urlmon/bindprot.c` line 1295

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
task = malloc(sizeof(on_progress_task_t));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 303. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/urlmon/bindprot.c` line 1336

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
task = malloc(sizeof(report_data_task_t));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 304. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/urlmon/bindprot.c` line 1384

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
task = malloc(sizeof(report_result_task_t));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 305. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/urlmon/bindprot.c` line 1455

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
BindProtocol *ret = calloc(1, sizeof(BindProtocol));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 306. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/windowscodecs/palette.c` line 106

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
entries = malloc(16 * sizeof(WICColor));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 307. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/windowscodecs/palette.c` line 123

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
entries = malloc(256 * sizeof(WICColor));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 308. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/windowscodecs/palette.c` line 140

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
entries = malloc(*count * sizeof(WICColor));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 309. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/windowscodecs/palette.c` line 171

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
entries = malloc(*count * sizeof(WICColor));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 310. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/windowscodecs/palette.c` line 196

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
entries = malloc(*count * sizeof(WICColor));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 311. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/windowscodecs/palette.c` line 228

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
entries = malloc(*count * sizeof(WICColor));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 312. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/windowscodecs/palette.c` line 253

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
entries = malloc(*count * sizeof(WICColor));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 313. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/windowscodecs/palette.c` line 285

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
entries = malloc(*count * sizeof(WICColor));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 314. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/windowscodecs/palette.c` line 310

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
entries = malloc(256 * sizeof(WICColor));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 315. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/windowscodecs/palette.c` line 342

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
colors = malloc(count * sizeof(WICColor));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 316. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/windowscodecs/palette.c` line 350

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
colors = malloc(count * sizeof(WICColor));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 317. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/windowscodecs/palette.c` line 742

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
colors = malloc(sizeof(WICColor) * count);
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 318. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/windowscodecs/palette.c` line 94

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(This);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 319. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/windowscodecs/palette.c` line 644

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(h);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 320. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/windowscodecs/palette.c` line 747

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(colors);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 321. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/windowscodecs/palette.c` line 106

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
entries = malloc(16 * sizeof(WICColor));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 322. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/windowscodecs/palette.c` line 123

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
entries = malloc(256 * sizeof(WICColor));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 323. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/windowscodecs/palette.c` line 140

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
entries = malloc(*count * sizeof(WICColor));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 324. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/windowscodecs/palette.c` line 171

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
entries = malloc(*count * sizeof(WICColor));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 325. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/windowscodecs/palette.c` line 196

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
entries = malloc(*count * sizeof(WICColor));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 326. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/windowscodecs/palette.c` line 228

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
entries = malloc(*count * sizeof(WICColor));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 327. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/windowscodecs/palette.c` line 253

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
entries = malloc(*count * sizeof(WICColor));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 328. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/windowscodecs/palette.c` line 285

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
entries = malloc(*count * sizeof(WICColor));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 329. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/windowscodecs/palette.c` line 310

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
entries = malloc(256 * sizeof(WICColor));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 330. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/windowscodecs/palette.c` line 342

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
colors = malloc(count * sizeof(WICColor));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 331. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/windowscodecs/palette.c` line 350

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
colors = malloc(count * sizeof(WICColor));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 332. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/windowscodecs/palette.c` line 433

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
new_colors = malloc(sizeof(WICColor) * colorCount);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 333. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/windowscodecs/palette.c` line 742

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
colors = malloc(sizeof(WICColor) * count);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 334. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/windowscodecs/palette.c` line 901

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
This = malloc(sizeof(PaletteImpl));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 335. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/comdlg32/filedlg31.c` line 728

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
x = malloc(len * sizeof(WCHAR));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 336. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/comdlg32/filedlg31.c` line 743

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
strW = malloc(size * sizeof(WCHAR));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 337. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/comdlg32/filedlg31.c` line 784

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
title_tmp = malloc(len * sizeof(WCHAR));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 338. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/comdlg32/filedlg31.c` line 254

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(str);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 339. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/comdlg32/filedlg31.c` line 283

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(str);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 340. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/comdlg32/filedlg31.c` line 317

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(str);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 341. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/comdlg32/filedlg31.c` line 421

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(pstr);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 342. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/comdlg32/filedlg31.c` line 461

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(pstr);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 343. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/comdlg32/filedlg31.c` line 627

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(pstr);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 344. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/comdlg32/filedlg31.c` line 844

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(lfs);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 345. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/comdlg32/filedlg31.c` line 417

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
pstr = malloc(BUFFILEALLOC);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 346. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/comdlg32/filedlg31.c` line 623

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
pstr = malloc(BUFFILEALLOC);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 347. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/comdlg32/filedlg31.c` line 728

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
x = malloc(len * sizeof(WCHAR));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 348. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/comdlg32/filedlg31.c` line 743

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
strW = malloc(size * sizeof(WCHAR));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 349. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/comdlg32/filedlg31.c` line 784

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
title_tmp = malloc(len * sizeof(WCHAR));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 350. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/comdlg32/filedlg31.c` line 916

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
FD31_DATA *lfs = calloc(1, sizeof(*lfs));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 351. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/comdlg32/filedlg31.c` line 938

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
lfs->ofnW = calloc(1, lfs->ofnA->lStructSize);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 352. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/msvfw32/tests/drawdib.c` line 163

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(hash);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 353. [HIGH] Use-after-free pattern

**CWE-416** | `dlls/msvfw32/tests/drawdib.c` line 169

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(src_bits);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 354. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/msvfw32/tests/drawdib.c` line 66

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
buf = malloc(hash_size * 2 + 1);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 355. [HIGH] Missing NULL check after allocation

**CWE-476** | `dlls/msvfw32/tests/drawdib.c` line 134

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
src_bits = malloc(src_dib_size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 356. [HIGH] Integer overflow in size calculation

**CWE-190** | `dlls/wined3d/resource.c` line 346

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
if (!(mem = calloc(1, resource->size + align)))
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---
