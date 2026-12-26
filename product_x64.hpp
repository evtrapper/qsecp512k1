/*****************************************************************************
 *
 *  product_x64.hpp
 *
 *  Fixed-schedule products for x86-64.
 *
 *  Copyright (c) 2026 MORFMOD INC
 *  SPDX-License-Identifier: MIT
 *
 ****************************************************************************/

// Fixed-schedule raw products. No public-verification shortcuts here.
// The caller selects the CPU features and its own reduction policy.
#ifndef Q512_PRODUCT_X64_HPP
#define Q512_PRODUCT_X64_HPP
#include <stdint.h>
#if defined(__x86_64__) && defined(__GNUC__)
namespace curve512::products
{
#define Q512_MUL_ROW(OFF, R0, R1, R2, R3, R4, R5, R6, R7, RFREE) \
    "movq " #OFF "(%[a]), %%rdx\n\t"                             \
    "xorl %%eax, %%eax\n\t"                                      \
    "mulx 0(%[b]),  %%rax, %%" #RFREE "\n\t"                     \
    "adcx %%rax, %%" #R0 "\n\t"                                  \
    "adox %%" #RFREE ", %%" #R1 "\n\t"                           \
    "mulx 8(%[b]),  %%rax, %%" #RFREE "\n\t"                     \
    "adcx %%rax, %%" #R1 "\n\t"                                  \
    "adox %%" #RFREE ", %%" #R2 "\n\t"                           \
    "mulx 16(%[b]), %%rax, %%" #RFREE "\n\t"                     \
    "adcx %%rax, %%" #R2 "\n\t"                                  \
    "adox %%" #RFREE ", %%" #R3 "\n\t"                           \
    "mulx 24(%[b]), %%rax, %%" #RFREE "\n\t"                     \
    "adcx %%rax, %%" #R3 "\n\t"                                  \
    "adox %%" #RFREE ", %%" #R4 "\n\t"                           \
    "mulx 32(%[b]), %%rax, %%" #RFREE "\n\t"                     \
    "adcx %%rax, %%" #R4 "\n\t"                                  \
    "adox %%" #RFREE ", %%" #R5 "\n\t"                           \
    "mulx 40(%[b]), %%rax, %%" #RFREE "\n\t"                     \
    "adcx %%rax, %%" #R5 "\n\t"                                  \
    "adox %%" #RFREE ", %%" #R6 "\n\t"                           \
    "mulx 48(%[b]), %%rax, %%" #RFREE "\n\t"                     \
    "adcx %%rax, %%" #R6 "\n\t"                                  \
    "adox %%" #RFREE ", %%" #R7 "\n\t"                           \
    "mulx 56(%[b]), %%rax, %%" #RFREE "\n\t"                     \
    "adcx %%rax, %%" #R7 "\n\t"                                  \
    "movl $0, %%eax\n\t"                                         \
    "adcx %%rax, %%" #RFREE "\n\t"                               \
    "adox %%rax, %%" #RFREE "\n\t"                               \
    "movq %%" #R0 ", " #OFF "(%[t])\n\t"

inline void mul_8x8_asm(const uint64_t *a, const uint64_t *b, uint64_t *t)
{
    asm volatile(
        "movq 0(%[a]), %%rdx\n\t"
        "mulx 0(%[b]),  %%r8,  %%r9\n\t"
        "mulx 8(%[b]),  %%rax, %%r10\n\t"
        "addq %%rax, %%r9\n\t"
        "mulx 16(%[b]), %%rax, %%r11\n\t"
        "adcq %%rax, %%r10\n\t"
        "mulx 24(%[b]), %%rax, %%r12\n\t"
        "adcq %%rax, %%r11\n\t"
        "mulx 32(%[b]), %%rax, %%r13\n\t"
        "adcq %%rax, %%r12\n\t"
        "mulx 40(%[b]), %%rax, %%r14\n\t"
        "adcq %%rax, %%r13\n\t"
        "mulx 48(%[b]), %%rax, %%r15\n\t"
        "adcq %%rax, %%r14\n\t"
        "mulx 56(%[b]), %%rax, %%rbx\n\t"
        "adcq %%rax, %%r15\n\t"
        "adcq $0, %%rbx\n\t"
        "movq %%r8, 0(%[t])\n\t"

        Q512_MUL_ROW(8, r9, r10, r11, r12, r13, r14, r15, rbx, r8) Q512_MUL_ROW(
            16, r10, r11, r12, r13, r14, r15, rbx, r8,
            r9) Q512_MUL_ROW(24, r11, r12, r13, r14, r15, rbx, r8, r9, r10)
            Q512_MUL_ROW(32, r12, r13, r14, r15, rbx, r8, r9, r10, r11)
                Q512_MUL_ROW(40, r13, r14, r15, rbx, r8, r9, r10, r11, r12)
                    Q512_MUL_ROW(48, r14, r15, rbx, r8, r9, r10, r11, r12, r13)
                        Q512_MUL_ROW(56, r15, rbx, r8, r9, r10, r11, r12, r13,
                                     r14)

                            "movq %%rbx, 64(%[t])\n\t"
                            "movq %%r8,  72(%[t])\n\t"
                            "movq %%r9,  80(%[t])\n\t"
                            "movq %%r10, 88(%[t])\n\t"
                            "movq %%r11, 96(%[t])\n\t"
                            "movq %%r12, 104(%[t])\n\t"
                            "movq %%r13, 112(%[t])\n\t"
                            "movq %%r14, 120(%[t])\n\t"
        :
        : [a] "r"(a), [b] "r"(b), [t] "r"(t)
        : "rax", "rbx", "rdx", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
          "r15", "cc", "memory");
}

#undef Q512_MUL_ROW

inline void sqr_8x8_asm(const uint64_t *a, uint64_t *t)
{
    asm volatile(
        "movq 0(%[a]), %%rdx\n\t"
        "mulx 8(%[a]),  %%r8,  %%r9\n\t"
        "mulx 16(%[a]), %%rax, %%r10\n\t"
        "addq %%rax, %%r9\n\t"
        "mulx 24(%[a]), %%rax, %%r11\n\t"
        "adcq %%rax, %%r10\n\t"
        "mulx 32(%[a]), %%rax, %%r12\n\t"
        "adcq %%rax, %%r11\n\t"
        "mulx 40(%[a]), %%rax, %%r13\n\t"
        "adcq %%rax, %%r12\n\t"
        "mulx 48(%[a]), %%rax, %%r14\n\t"
        "adcq %%rax, %%r13\n\t"
        "mulx 56(%[a]), %%rax, %%r15\n\t"
        "adcq %%rax, %%r14\n\t"
        "adcq $0, %%r15\n\t"
        "movq %%r8, 8(%[t])\n\t"
        "movq %%r9, 16(%[t])\n\t"

        "movq 8(%[a]), %%rdx\n\t"
        "xorl %%eax, %%eax\n\t"
        "mulx 16(%[a]), %%rax, %%r8\n\t"
        "adcx %%rax, %%r10\n\t"
        "adox %%r8,  %%r11\n\t"
        "mulx 24(%[a]), %%rax, %%r8\n\t"
        "adcx %%rax, %%r11\n\t"
        "adox %%r8,  %%r12\n\t"
        "mulx 32(%[a]), %%rax, %%r8\n\t"
        "adcx %%rax, %%r12\n\t"
        "adox %%r8,  %%r13\n\t"
        "mulx 40(%[a]), %%rax, %%r8\n\t"
        "adcx %%rax, %%r13\n\t"
        "adox %%r8,  %%r14\n\t"
        "mulx 48(%[a]), %%rax, %%r8\n\t"
        "adcx %%rax, %%r14\n\t"
        "adox %%r8,  %%r15\n\t"
        "mulx 56(%[a]), %%rax, %%rbx\n\t"
        "adcx %%rax, %%r15\n\t"
        "movl $0, %%eax\n\t"
        "adcx %%rax, %%rbx\n\t"
        "adox %%rax, %%rbx\n\t"
        "movq %%r10, 24(%[t])\n\t"
        "movq %%r11, 32(%[t])\n\t"

        "movq 16(%[a]), %%rdx\n\t"
        "xorl %%eax, %%eax\n\t"
        "mulx 24(%[a]), %%rax, %%r10\n\t"
        "adcx %%rax, %%r12\n\t"
        "adox %%r10, %%r13\n\t"
        "mulx 32(%[a]), %%rax, %%r10\n\t"
        "adcx %%rax, %%r13\n\t"
        "adox %%r10, %%r14\n\t"
        "mulx 40(%[a]), %%rax, %%r10\n\t"
        "adcx %%rax, %%r14\n\t"
        "adox %%r10, %%r15\n\t"
        "mulx 48(%[a]), %%rax, %%r10\n\t"
        "adcx %%rax, %%r15\n\t"
        "adox %%r10, %%rbx\n\t"
        "mulx 56(%[a]), %%rax, %%r8\n\t"
        "adcx %%rax, %%rbx\n\t"
        "movl $0, %%eax\n\t"
        "adcx %%rax, %%r8\n\t"
        "adox %%rax, %%r8\n\t"
        "movq %%r12, 40(%[t])\n\t"
        "movq %%r13, 48(%[t])\n\t"

        "movq 24(%[a]), %%rdx\n\t"
        "xorl %%eax, %%eax\n\t"
        "mulx 32(%[a]), %%rax, %%r10\n\t"
        "adcx %%rax, %%r14\n\t"
        "adox %%r10, %%r15\n\t"
        "mulx 40(%[a]), %%rax, %%r10\n\t"
        "adcx %%rax, %%r15\n\t"
        "adox %%r10, %%rbx\n\t"
        "mulx 48(%[a]), %%rax, %%r10\n\t"
        "adcx %%rax, %%rbx\n\t"
        "adox %%r10, %%r8\n\t"
        "mulx 56(%[a]), %%rax, %%r9\n\t"
        "adcx %%rax, %%r8\n\t"
        "movl $0, %%eax\n\t"
        "adcx %%rax, %%r9\n\t"
        "adox %%rax, %%r9\n\t"
        "movq %%r14, 56(%[t])\n\t"
        "movq %%r15, 64(%[t])\n\t"

        "movq 32(%[a]), %%rdx\n\t"
        "xorl %%eax, %%eax\n\t"
        "mulx 40(%[a]), %%rax, %%r11\n\t"
        "adcx %%rax, %%rbx\n\t"
        "adox %%r11, %%r8\n\t"
        "mulx 48(%[a]), %%rax, %%r11\n\t"
        "adcx %%rax, %%r8\n\t"
        "adox %%r11, %%r9\n\t"
        "mulx 56(%[a]), %%rax, %%r10\n\t"
        "adcx %%rax, %%r9\n\t"
        "movl $0, %%eax\n\t"
        "adcx %%rax, %%r10\n\t"
        "adox %%rax, %%r10\n\t"
        "movq %%rbx, 72(%[t])\n\t"
        "movq %%r8,  80(%[t])\n\t"

        "movq 40(%[a]), %%rdx\n\t"
        "xorl %%eax, %%eax\n\t"
        "mulx 48(%[a]), %%rax, %%r12\n\t"
        "adcx %%rax, %%r9\n\t"
        "adox %%r12, %%r10\n\t"
        "mulx 56(%[a]), %%rax, %%r11\n\t"
        "adcx %%rax, %%r10\n\t"
        "movl $0, %%eax\n\t"
        "adcx %%rax, %%r11\n\t"
        "adox %%rax, %%r11\n\t"
        "movq %%r9,  88(%[t])\n\t"
        "movq %%r10, 96(%[t])\n\t"

        "movq 48(%[a]), %%rdx\n\t"
        "mulx 56(%[a]), %%rax, %%r12\n\t"
        "addq %%rax, %%r11\n\t"
        "adcq $0, %%r12\n\t"
        "movq %%r11, 104(%[t])\n\t"
        "movq %%r12, 112(%[t])\n\t"

        // CF carries the doubled cross terms, OF the diagonal squares.
        // The top cross limb is zero before doubling. MULX preserves flags.
        "xorl %%eax, %%eax\n\t"
        "movq 0(%[a]), %%rdx\n\t"
        "mulx %%rdx, %%rax, %%r8\n\t"
        "movq %%rax, 0(%[t])\n\t"
        "movq 8(%[t]), %%r9\n\t"
        "adcx %%r9, %%r9\n\t"
        "adox %%r8, %%r9\n\t"
        "movq %%r9, 8(%[t])\n\t"
        "movq 8(%[a]), %%rdx\n\t"
        "mulx %%rdx, %%rax, %%r8\n\t"
        "movq 16(%[t]), %%r9\n\t"
        "adcx %%r9, %%r9\n\t"
        "adox %%rax, %%r9\n\t"
        "movq %%r9, 16(%[t])\n\t"
        "movq 24(%[t]), %%r9\n\t"
        "adcx %%r9, %%r9\n\t"
        "adox %%r8, %%r9\n\t"
        "movq %%r9, 24(%[t])\n\t"
        "movq 16(%[a]), %%rdx\n\t"
        "mulx %%rdx, %%rax, %%r8\n\t"
        "movq 32(%[t]), %%r9\n\t"
        "adcx %%r9, %%r9\n\t"
        "adox %%rax, %%r9\n\t"
        "movq %%r9, 32(%[t])\n\t"
        "movq 40(%[t]), %%r9\n\t"
        "adcx %%r9, %%r9\n\t"
        "adox %%r8, %%r9\n\t"
        "movq %%r9, 40(%[t])\n\t"
        "movq 24(%[a]), %%rdx\n\t"
        "mulx %%rdx, %%rax, %%r8\n\t"
        "movq 48(%[t]), %%r9\n\t"
        "adcx %%r9, %%r9\n\t"
        "adox %%rax, %%r9\n\t"
        "movq %%r9, 48(%[t])\n\t"
        "movq 56(%[t]), %%r9\n\t"
        "adcx %%r9, %%r9\n\t"
        "adox %%r8, %%r9\n\t"
        "movq %%r9, 56(%[t])\n\t"
        "movq 32(%[a]), %%rdx\n\t"
        "mulx %%rdx, %%rax, %%r8\n\t"
        "movq 64(%[t]), %%r9\n\t"
        "adcx %%r9, %%r9\n\t"
        "adox %%rax, %%r9\n\t"
        "movq %%r9, 64(%[t])\n\t"
        "movq 72(%[t]), %%r9\n\t"
        "adcx %%r9, %%r9\n\t"
        "adox %%r8, %%r9\n\t"
        "movq %%r9, 72(%[t])\n\t"
        "movq 40(%[a]), %%rdx\n\t"
        "mulx %%rdx, %%rax, %%r8\n\t"
        "movq 80(%[t]), %%r9\n\t"
        "adcx %%r9, %%r9\n\t"
        "adox %%rax, %%r9\n\t"
        "movq %%r9, 80(%[t])\n\t"
        "movq 88(%[t]), %%r9\n\t"
        "adcx %%r9, %%r9\n\t"
        "adox %%r8, %%r9\n\t"
        "movq %%r9, 88(%[t])\n\t"
        "movq 48(%[a]), %%rdx\n\t"
        "mulx %%rdx, %%rax, %%r8\n\t"
        "movq 96(%[t]), %%r9\n\t"
        "adcx %%r9, %%r9\n\t"
        "adox %%rax, %%r9\n\t"
        "movq %%r9, 96(%[t])\n\t"
        "movq 104(%[t]), %%r9\n\t"
        "adcx %%r9, %%r9\n\t"
        "adox %%r8, %%r9\n\t"
        "movq %%r9, 104(%[t])\n\t"
        "movq 56(%[a]), %%rdx\n\t"
        "mulx %%rdx, %%rax, %%r8\n\t"
        "movq 112(%[t]), %%r9\n\t"
        "adcx %%r9, %%r9\n\t"
        "adox %%rax, %%r9\n\t"
        "movq %%r9, 112(%[t])\n\t"
        "movl $0, %%r9d\n\t"
        "adcx %%r9, %%r9\n\t"
        "adox %%r8, %%r9\n\t"
        "movq %%r9, 120(%[t])\n\t"
        :
        : [a] "r"(a), [t] "r"(t)
        : "rax", "rbx", "rdx", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
          "r15", "cc", "memory");
}

}
#endif
#endif
