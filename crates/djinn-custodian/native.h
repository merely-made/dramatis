#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
size_t djinn_custodian_initialize(const uint8_t *, size_t, const uint8_t *, size_t, bool, uint8_t *, size_t);
size_t djinn_custodian_dispatch(const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *, size_t);
size_t djinn_custodian_confirm(const uint8_t *, size_t, bool, uint8_t *, size_t);
size_t djinn_custodian_unlock(const uint8_t *, size_t, uint8_t *, size_t);
