#ifndef MALACHI_H
#define MALACHI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    MALACHI_OK = 0,
    MALACHI_EMPTY = 0,
    MALACHI_BATCH = 1,
    MALACHI_BAD_HANDLE = -1,
    MALACHI_BAD_ARGUMENT = -2,
    MALACHI_BUSY = -3,
    MALACHI_BAD_VERSION = -4,
    MALACHI_IO = -5,
    MALACHI_INTERNAL = -6,
    MALACHI_RESTORE_PENDING = -7,
    MALACHI_BAD_REQUEST_ID = -8,
    MALACHI_TOO_LARGE = -9
};

uint32_t malachi_abi_version(void);

/* Blocking. Zero-length path selects the default data directory. Own the returned fd. */
int32_t malachi_open(const uint8_t *data_dir, size_t len, uint64_t *handle, int32_t *wakeup_fd);

/* Synchronous admission only. Input bytes may be reused as soon as this call returns. */
int32_t malachi_submit(uint64_t handle, const uint8_t *bytes, size_t len);

/* One reader. The fd only signals readiness. Drain batches until MALACHI_EMPTY. */
int32_t malachi_poll(uint64_t handle, const uint8_t **bytes, size_t *len);
void malachi_free(const uint8_t *bytes, size_t len);

/* Blocking. Stop and join the reader and close its fd before calling. Consumes the handle. */
int32_t malachi_close(uint64_t handle);

#ifdef __cplusplus
}
#endif

#endif
