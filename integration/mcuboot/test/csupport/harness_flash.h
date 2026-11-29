/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Alienbeing LLC
 */
#ifndef HARNESS_FLASH_H
#define HARNESS_FLASH_H

#include <stdint.h>

int harness_flash_load(const char *path, uint32_t slot_size);
void harness_flash_reset_counters(void);
void harness_flash_set_region(uint32_t end);
int harness_flash_poke(uint32_t off, uint8_t value);
int harness_flash_peek(uint32_t off, uint8_t *value);

#endif
