/* i2d64 native helper: ARM NEON accelerated raster fills.
 *
 * Compiled for every target via build.rs; the NEON paths activate on
 * aarch64 and everything else uses the scalar fallbacks. Kept to
 * obviously-correct memory fills: same bytes out as the Rust loops.
 */
#include <stdint.h>
#include <stddef.h>

#if defined(__aarch64__) && defined(__ARM_NEON)
#include <arm_neon.h>
#define I2D64_NEON 1
#endif

/* Fill `count` consecutive RGBA8 pixels at `dst` with `px` (r|g<<8|...). */
void i2d64_fill_rgba_span(uint8_t *dst, size_t count, uint32_t px)
{
#ifdef I2D64_NEON
    uint32x4_t v = vdupq_n_u32(px);
    size_t i = 0;
    for (; i + 4 <= count; i += 4) {
        vst1q_u32((uint32_t *)(dst + i * 4), v);
    }
    for (; i < count; i++) {
        ((uint32_t *)(dst + i * 4))[0] = px;
    }
#else
    size_t i;
    for (i = 0; i < count; i++) {
        ((uint32_t *)(dst + i * 4))[0] = px;
    }
#endif
}

/* Fill `count` bytes at `dst` with byte value `b`. */
void i2d64_fill_bytes(uint8_t *dst, size_t count, uint8_t b)
{
#ifdef I2D64_NEON
    uint8x16_t v = vdupq_n_u8(b);
    size_t i = 0;
    for (; i + 16 <= count; i += 16) {
        vst1q_u8(dst + i, v);
    }
    for (; i < count; i++) {
        dst[i] = b;
    }
#else
    size_t i;
    for (i = 0; i < count; i++) {
        dst[i] = b;
    }
#endif
}

/* Clamp + scale `n` f32 samples into i16. */
void i2d64_f32_to_i16(int16_t *dst, const float *src, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        float s = src[i];
        if (s > 1.0f) {
            s = 1.0f;
        } else if (s < -1.0f) {
            s = -1.0f;
        }
        dst[i] = (int16_t)(s * 32767.0f);
    }
}
