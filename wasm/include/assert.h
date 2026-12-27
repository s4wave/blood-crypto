#ifndef BLOOD_CRYPTO_WASM_ASSERT_H
#define BLOOD_CRYPTO_WASM_ASSERT_H

#if defined(__wasm__) && !defined(__wasi__)
#define assert(expr) ((expr) ? (void)0 : __builtin_trap())
#else
#include_next <assert.h>
#endif

#endif
