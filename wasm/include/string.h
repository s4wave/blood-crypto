#ifndef BLOOD_CRYPTO_WASM_STRING_H
#define BLOOD_CRYPTO_WASM_STRING_H

#if defined(__wasm__) && !defined(__wasi__)
#include <stddef.h>

void *memcpy(void *dst, const void *src, size_t n);
void *memmove(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);
int memcmp(const void *a, const void *b, size_t n);
static inline size_t strlen(const char *s) {
  size_t n = 0;
  while (s[n] != '\0') n++;
  return n;
}
#else
#include_next <string.h>
#endif

#endif
