/*
 * insncount — a QEMU TCG plugin that counts guest instructions executed
 * between two marker symbols.
 *
 * WHY THIS EXISTS
 *
 * The BlockleOS measurement table needs a cost-per-verification number for
 * Cortex-M0+ and Cortex-M4, and there is no Cortex-M hardware in this
 * environment. The two dishonest ways to fill that gap are to extrapolate from
 * host throughput and to read a cycle counter out of an emulator and call it
 * cycles. Both are refused.
 *
 * What an emulator *can* produce honestly is an exact count of the guest
 * instructions executed. That is a property of the compiled code and the input,
 * not of the emulator: run the same image on real silicon and the same
 * instructions execute in the same order. It is not a cycle count — a Cortex-M0+
 * takes one to several cycles per instruction depending on the instruction and
 * on flash wait states — so it is reported in its own column, labelled as
 * instructions, and never multiplied by a guessed CPI.
 *
 * HOW
 *
 * The firmware exports two empty functions, `bench_marker_start` and
 * `bench_marker_stop`, either side of the verification. The driver reads their
 * addresses out of the ELF symbol table and passes them here. Counting switches
 * on when the start marker's first instruction executes and off at the stop
 * marker's, so the count covers the verification and the two marker calls and
 * nothing else — not the stack painting, not the semihosting output, not reset.
 *
 * Accuracy caveat, stated because it is the kind of thing that quietly turns a
 * measurement into an approximation: the start marker's own instructions after
 * its first (a `nop` and a `bx lr`) are inside the window, so the figure is
 * three to four instructions high. That is reported with the table rather than
 * silently subtracted.
 *
 * BUILD
 *
 * Built by the driver with the installed QEMU's own qemu-plugin.h, so the
 * plugin API version always matches the qemu that loads it. If the header or a
 * compiler is missing, the driver reports the instruction-count rows as
 * "not measured" and says which piece was absent.
 */

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <qemu-plugin.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

static uint64_t g_count;
static uint64_t g_start_pc;
static uint64_t g_stop_pc;
static int g_active;
static int g_windows;
static int g_have_markers;

static void on_count(unsigned int cpu_index, void *udata)
{
    (void)cpu_index;
    (void)udata;
    if (g_active) {
        g_count++;
    }
}

static void on_start(unsigned int cpu_index, void *udata)
{
    (void)cpu_index;
    (void)udata;
    g_active = 1;
    g_windows++;
}

static void on_stop(unsigned int cpu_index, void *udata)
{
    (void)cpu_index;
    (void)udata;
    g_active = 0;
}

static void vcpu_tb_trans(struct qemu_plugin_tb *tb, void *userdata)
{
    (void)userdata;
    size_t n = qemu_plugin_tb_n_insns(tb);
    for (size_t i = 0; i < n; i++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        uint64_t pc = qemu_plugin_insn_vaddr(insn);

        if (g_have_markers && pc == g_start_pc) {
            qemu_plugin_register_vcpu_insn_exec_cb(
                insn, on_start, QEMU_PLUGIN_CB_NO_REGS, NULL);
        } else if (g_have_markers && pc == g_stop_pc) {
            qemu_plugin_register_vcpu_insn_exec_cb(
                insn, on_stop, QEMU_PLUGIN_CB_NO_REGS, NULL);
        } else {
            qemu_plugin_register_vcpu_insn_exec_cb(
                insn, on_count, QEMU_PLUGIN_CB_NO_REGS, NULL);
        }
    }
}

static void plugin_exit(void *p)
{
    (void)p;
    char line[256];

    /*
     * `windows` is emitted so the driver can reject a run where the markers did
     * not behave as expected. Exactly one open/close pair is the only
     * acceptable shape; zero means the symbol addresses were wrong, and more
     * than one would mean the operation ran more than once and the count is an
     * aggregate rather than a per-verification figure.
     */
    snprintf(line, sizeof(line),
             "INSNCOUNT insns=%" PRIu64 " windows=%d active=%d\n",
             g_count, g_windows, g_active);
    qemu_plugin_outs(line);
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id,
                                           const qemu_info_t *info,
                                           int argc, char **argv)
{
    (void)info;

    for (int i = 0; i < argc; i++) {
        if (strncmp(argv[i], "start=", 6) == 0) {
            g_start_pc = strtoull(argv[i] + 6, NULL, 0);
        } else if (strncmp(argv[i], "stop=", 5) == 0) {
            g_stop_pc = strtoull(argv[i] + 5, NULL, 0);
        } else {
            fprintf(stderr, "insncount: unknown argument '%s'\n", argv[i]);
            return -1;
        }
    }

    /*
     * Refuse to load without both markers. A plugin that counted every
     * instruction in the run — reset, stack painting, 200 bytes of
     * character-at-a-time semihosting — and reported it as the cost of a
     * verification would be off by an order of magnitude in the flattering
     * direction.
     */
    if (g_start_pc == 0 || g_stop_pc == 0 || g_start_pc == g_stop_pc) {
        fprintf(stderr,
                "insncount: need distinct non-zero start= and stop= addresses\n");
        return -1;
    }
    g_have_markers = 1;

    qemu_plugin_register_vcpu_tb_trans_cb(id, vcpu_tb_trans, NULL);
    qemu_plugin_register_atexit_cb(id, plugin_exit, NULL);
    return 0;
}
