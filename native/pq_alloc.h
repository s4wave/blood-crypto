/* Freestanding-safe heap workspace allocation for PQ primitives.
 *
 * Keeps stack frames under 2 KiB so ML-DSA-65 and ML-KEM-768 stay safe inside
 * 64 KiB StackTasks stacks and wasm32-unknown-unknown linear stacks.
 */
#ifndef BLOOD_CRYPTO_PQ_ALLOC_H
#define BLOOD_CRYPTO_PQ_ALLOC_H

#include "api.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(__wasm__) && !defined(__wasi__)
extern void *blood_alloc(size_t size, size_t align);
extern void blood_free(void *ptr, size_t size);

static inline void *bc_pq_alloc_uninit(size_t size, size_t align) {
  if (size == 0) return NULL;
  return blood_alloc(size, align);
}

static inline void *bc_pq_alloc(size_t size, size_t align) {
  if (size == 0) return NULL;
  void *p = blood_alloc(size, align);
  if (p != NULL) memset(p, 0, size);
  return p;
}

static inline void bc_pq_free(void *ptr, size_t size) {
  if (ptr == NULL) return;
  bc_volatile_zero((uint8_t *)ptr, size);
  blood_free(ptr, size);
}
#else
#include <stdlib.h>

static inline void *bc_pq_alloc_uninit(size_t size, size_t align) {
  (void)align;
  return size == 0 ? NULL : malloc(size);
}

static inline void *bc_pq_alloc(size_t size, size_t align) {
  (void)align;
  return size == 0 ? NULL : calloc(1, size);
}

static inline void bc_pq_free(void *ptr, size_t size) {
  if (ptr == NULL) return;
  bc_volatile_zero((uint8_t *)ptr, size);
  free(ptr);
}
#endif

#endif
