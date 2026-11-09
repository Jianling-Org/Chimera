// SPDX-License-Identifier: Apache-2.0
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

struct Configuration {
    uint64_t vtype, avl, vstart, vcsr, fcsr;
};

struct Record {
    uint64_t before_gp[32], after_gp[32], before_fp[32], after_fp[32];
    uint64_t before_csr[6], after_csr[6];
    unsigned char vectors[4096];
    volatile sig_atomic_t phase, signal, code, done;
    uint64_t fault_pc, fault_address;
};

_Static_assert(offsetof(struct Record, before_csr) == 1024, "CSR offset");
_Static_assert(offsetof(struct Record, vectors) == 1120, "vector offset");
_Static_assert(offsetof(struct Record, phase) == 5216, "phase offset");
_Static_assert(offsetof(struct Record, done) == 5228, "completion offset");

struct Configuration configuration;
struct Record *current_record;
_Alignas(128) unsigned char input_vectors[4096];
void *probe_code, *probe_resume;
extern void run_probe(void);

static void catch_signal(int signal, siginfo_t *info, void *context) {
    ucontext_t *uc = context;
    uint64_t pc = uc->uc_mcontext.__gregs[REG_PC];
    current_record->signal = signal;
    current_record->code = info->si_code;
    current_record->fault_pc = pc;
    current_record->fault_address = (uintptr_t)info->si_addr;
    if (pc != (uintptr_t)probe_code) _exit(64 + signal);
    /* The executable stub contains one 4-byte test slot and a return slot. */
    uc->uc_mcontext.__gregs[REG_PC] = (uintptr_t)probe_resume;
}

static uint64_t hash_bytes(const void *memory, size_t length) {
    const unsigned char *p = memory;
    uint64_t hash = UINT64_C(1469598103934665603);
    for (size_t i = 0; i < length; i++) hash = (hash ^ p[i]) * UINT64_C(1099511628211);
    return hash;
}

static void put16(unsigned reg, uint16_t value) {
    for (unsigned i = 0; i < 128; i += 2) {
        input_vectors[reg*128+i] = value;
        input_vectors[reg*128+i+1] = value >> 8;
    }
}

static void prepare(unsigned pattern, unsigned vd, unsigned count,
                    unsigned a, unsigned b, unsigned aux, unsigned family) {
    unsigned kind = family & 15;
    uint32_t random = UINT32_C(0x92d68ca2);
    for (unsigned i = 0; i < sizeof(input_vectors); i++) {
        random ^= random << 13;
        random ^= random >> 17;
        random ^= random << 5;
        input_vectors[i] = pattern == 0 ? 0 : pattern == 1 ? (i*37+i/128+17)&255 :
            pattern == 2 ? 1 : pattern == 3 ? 0xff : pattern == 4 ? 0x80 :
            pattern == 6 ? random >> 24 : (i&1 ? 0x7f : 0x80);
    }
    /* FP/hp use format-independent zero for acceptance. Pattern 2 deliberately
       distinguishes FP16/BF16 interpretations, without changing MCPM. */
    if (kind == 4 || kind == 5) {
        memset(input_vectors, 0, sizeof(input_vectors));
        if (pattern == 2) {
            if (kind == 4) {
                memset(input_vectors+a*128, family & 16 ? 0x11 : 1, 128);
                memset(input_vectors+b*128, family & 16 ? 0x11 : 1, 128);
                put16(aux, 0x3c00);
            } else {
                put16(a, 0x3c00);
                if ((family & 32) && a < 31) put16(a+1, 0x3c00);
                put16(b, 0x3c00);
            }
        }
    }
    if (kind == 3) memset(input_vectors+aux*128, pattern >= 16 ? (pattern-16)*0x11 : 0x33, 128);
    /* Leave alias cases untouched: overlapping roles cannot simultaneously
       satisfy the non-overlap semantic seed, but still have measurable legality. */
    unsigned a_count = kind == 3 || (family & 32) ? 2 : 1;
    int overlap = 0;
    for (unsigned d = vd; d < vd+count; d++) {
        if ((d >= a && d < a+a_count) || d == b || (kind == 4 && d == aux)) overlap = 1;
    }
    if ((kind == 4 || kind == 5) && !overlap) {
        memset(input_vectors+vd*128, 0, count*128);
    }
}

int main(int argc, char **argv) {
    if (argc != 4) return 2;
    struct rlimit limit = {0, 0};
    if (setrlimit(RLIMIT_CORE, &limit)) return 3;
    uint64_t vlenb;
    __asm__ volatile("csrr %0,vlenb" : "=r"(vlenb));
    if (sched_getcpu() != 8 || vlenb != 128) return 4;
    FILE *cases = fopen(argv[1], "r"), *states = fopen(argv[3], "wb");
    if (!cases || !states || !freopen(argv[2], "w", stdout)) return 5;
    current_record = mmap(NULL, sizeof(*current_record), PROT_READ|PROT_WRITE,
                          MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    probe_code = mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    void *signal_stack = mmap(NULL, 65536, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (current_record == MAP_FAILED || probe_code == MAP_FAILED || signal_stack == MAP_FAILED) return 6;
    probe_resume = (unsigned char *)probe_code + 4;
    stack_t ss = {.ss_sp = signal_stack, .ss_size = 65536};
    if (sigaltstack(&ss, NULL)) return 7;
    struct sigaction action = {.sa_sigaction = catch_signal, .sa_flags = SA_SIGINFO|SA_ONSTACK};
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGILL, &action, NULL) || sigaction(SIGBUS, &action, NULL) || sigaction(SIGSEGV, &action, NULL)) return 8;
    unsigned index, word, pattern, vd, count, a, b, aux, family, dump;
    unsigned long long vt, avl, start, vc, fc;
    while (fscanf(cases, "%u %x %llx %llu %llu %llu %llu %u %u %u %u %u %u %u %u",
                  &index, &word, &vt, &avl, &start, &vc, &fc, &pattern, &vd, &count, &a, &b, &aux, &family, &dump) == 15) {
        configuration = (struct Configuration){vt, avl, start, vc, fc};
        prepare(pattern, vd, count, a, b, aux, family);
        memset(current_record, 0, sizeof(*current_record));
        if (mprotect(probe_code, 4096, PROT_READ|PROT_WRITE)) return 9;
        ((uint32_t *)probe_code)[0] = word;
        ((uint32_t *)probe_code)[1] = 0x00008067; /* ret, also the exact trap resume slot */
        if (mprotect(probe_code, 4096, PROT_READ|PROT_EXEC)) return 10;
        __builtin___clear_cache(probe_code, (unsigned char *)probe_code+8);
        pid_t child = fork();
        if (child < 0) return 11;
        if (child == 0) {
            alarm(2);
            run_probe();
            _exit(0);
        }
        int status;
        while (waitpid(child, &status, 0) < 0) if (errno != EINTR) return 12;
        const char *result = "harness_failure";
        if (WIFSIGNALED(status) && WTERMSIG(status) == SIGALRM) result = "timeout";
        else if (WIFEXITED(status) && WEXITSTATUS(status) == 0 && current_record->done) {
            result = current_record->signal == 0 ? "retired" :
                current_record->signal == SIGILL ? "SIGILL_at_probe" :
                current_record->signal == SIGBUS ? "SIGBUS_at_probe" : "SIGSEGV_at_probe";
        }
        uint32_t vg = 0, gg = 0, fg = 0;
        for (unsigned reg = 0; reg < 32; reg++) {
            if (memcmp(input_vectors+reg*128, current_record->vectors+reg*128, 128)) vg |= 1u << reg;
            if (current_record->before_gp[reg] != current_record->after_gp[reg]) gg |= 1u << reg;
            if (current_record->before_fp[reg] != current_record->after_fp[reg]) fg |= 1u << reg;
        }
        long long offset = -1;
        if (dump) {
            offset = ftello(states);
            if (fwrite(input_vectors, 1, 4096, states) != 4096 ||
                    fwrite(current_record, 1, sizeof(*current_record), states) != sizeof(*current_record)) return 13;
        }
        printf("{\"index\":%u,\"word\":\"%08x\",\"result\":\"%s\",\"signal\":%d,\"si_code\":%d,\"phase\":%d,\"done\":%d,\"wait_status\":%d,\"fault_pc\":\"%llx\",\"fault_address\":\"%llx\",\"probe_pc\":\"%llx\",\"vector_changes\":\"%08x\",\"gpr_changes\":\"%08x\",\"fpr_changes\":\"%08x\",\"before_csr\":[",
               index, word, result, current_record->signal, current_record->code, current_record->phase,
               current_record->done, status, (unsigned long long)current_record->fault_pc,
               (unsigned long long)current_record->fault_address, (unsigned long long)(uintptr_t)probe_code, vg, gg, fg);
        for (unsigned i = 0; i < 6; i++) printf("%s\"%016llx\"", i ? "," : "", (unsigned long long)current_record->before_csr[i]);
        printf("],\"after_csr\":[");
        for (unsigned i = 0; i < 6; i++) printf("%s\"%016llx\"", i ? "," : "", (unsigned long long)current_record->after_csr[i]);
        printf("],\"vector_hash\":\"%016llx\",\"state_offset\":%lld,\"state_size\":%zu,\"dest_words\":[",
               (unsigned long long)hash_bytes(current_record->vectors,4096), offset, 4096+sizeof(*current_record));
        for (unsigned i = 0; i < 8; i++) {
            uint32_t value;
            memcpy(&value,current_record->vectors+vd*128+i*4,4);
            printf("%s\"%08x\"",i ? "," : "",value);
        }
        puts("]}");
        if (index % 128 == 0) fflush(stdout);
    }
    if (ferror(cases) || fflush(stdout) || fclose(states)) return 14;
    return 0;
}
