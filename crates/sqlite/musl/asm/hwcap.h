/*
 * For builds with musl on ARM: the library includes this header of the Linux
 * kernel to ask whether the processor has AES instructions, and musl's
 * compiler wrapper leaves the kernel's headers out. musl defines the same
 * names in <sys/auxv.h>, which the library includes first. Here are the ones
 * it uses, in case they are missing: without them it would silently go on
 * without those instructions. The values are the kernel's and never change.
 */
#if defined(__aarch64__)
#ifndef HWCAP_AES
#define HWCAP_AES (1 << 3)
#endif
#ifndef HWCAP_PMULL
#define HWCAP_PMULL (1 << 4)
#endif
#endif
