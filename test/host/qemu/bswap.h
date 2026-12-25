/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef BSWAP_H
#define BSWAP_H
#include <stdint.h>
static inline uint32_t lduw_be_p(const void *v)
{
	const uint8_t *p = v;

	return (uint32_t)p[0] << 8 | p[1];
}
static inline uint32_t ldl_be_p(const void *v)
{
	return lduw_be_p(v) << 16 | lduw_be_p((const uint8_t *)v + 2);
}
static inline void stw_be_p(void *v, uint16_t x)
{
	uint8_t *p = v;

	p[0] = x >> 8;
	p[1] = x;
}
static inline void stl_be_p(void *v, uint32_t x)
{
	stw_be_p(v, x >> 16);
	stw_be_p((uint8_t *)v + 2, x);
}
#endif
