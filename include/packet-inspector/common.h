#ifndef PACKET_INSPECTOR_COMMON_H
#define PACKET_INSPECTOR_COMMON_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    const uint8_t *data;
    size_t length;
} pi_byte_view;

typedef enum {
    PI_OK,
    PI_ERR_INVALID_ARGUMENT,
    PI_ERR_TRUNCATED,
    PI_ERR_MALFORMED,
    PI_ERR_UNSUPPORTED
} pi_status;

#endif // PACKET_INSPECTOR_COMMON_H
