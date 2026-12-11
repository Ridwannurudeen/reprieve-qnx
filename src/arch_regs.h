/*
 * The registers reprieved reads from a held thread (debug_greg_t), per
 * architecture: the second and third kernel-call arguments of a client blocked
 * in a send (the send buffer or iov array, and -length for a direct buffer or
 * the number of iov parts), and the program counter of a faulting thread.
 */
#ifndef REPRIEVE_ARCH_REGS_H
#define REPRIEVE_ARCH_REGS_H

#if defined(__x86_64__)
#define REG_SEND_MSG(r) ((r).x86_64.rsi)
#define REG_SEND_PARTS(r) ((r).x86_64.rdx)
#define REG_IP(r) ((r).x86_64.rip)
#elif defined(__aarch64__)
#define REG_SEND_MSG(r) ((r).aarch64.gpr[AARCH64_REG_X1])
#define REG_SEND_PARTS(r) ((r).aarch64.gpr[AARCH64_REG_X2])
#define REG_IP(r) ((r).aarch64.elr)
#else
#error "reprieved reads x86_64 and aarch64 registers only"
#endif

#endif
