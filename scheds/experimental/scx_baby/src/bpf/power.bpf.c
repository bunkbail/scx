/* SPDX-License-Identifier: GPL-2.0 */
/*
 * scx_baby: sched_ext port of the Baby Scheduler deadline variant (baby-dl)
 *
 * CPU performance scaling. This module owns the per-CPU performance
 * ledger: the utilization window, the smoothing, the quantization and
 * the request suppression that keeps the platform's iowait boost
 * latched. The ledger is one cache line per CPU in .bss; the callbacks
 * only report the lifecycle points of a CPU.
 */
#include "baby.bpf.h"

/*
 * The CPU frequency performance level, declared in baby.bpf.h and
 * published by userspace: a negative value will not affect the
 * performance level and will be ignored. -1 selects the automatic
 * utilization-driven level; -2 leaves the platform governor entirely
 * alone.
 */
const volatile s64 cpuperf_lvl;

#define CLAMP(x, lo, hi)	MIN(MAX((x), (lo)), (hi))

/*
 * Thresholds for applying hysteresis to the CPU performance scaling:
 *  - below the low threshold, hold the floor
 *  - above the high threshold, raise performance to maximum
 *
 * Values between the two thresholds keep the smoothed level, quantized
 * to the step below.
 */
#define CPUPERF_LOW_THRESH	(SCX_CPUPERF_ONE / 4)
#define CPUPERF_HIGH_THRESH	(SCX_CPUPERF_ONE - SCX_CPUPERF_ONE / 4)

/*
 * Per-CPU performance ledger, one cache line per CPU.
 *
 * run_ns holds the runtime charged since the last fold and last_running
 * stamps that fold, so stopping() and the tick charge into the same
 * accumulator and update_cpuperf() is the only place that reads it. The
 * two are not kept in step deliberately: the window a fold evaluates
 * spans from the last fold, the run plus the sleep after it, and a
 * stopping() that moved last_running would leave the next window
 * covering only the sleep.
 *
 * idle_since stamps the idle entry, so a long sleep ends the window
 * instead of being averaged into it.
 */
struct cpu_perf {
	u64 last_running;
	u64 run_ns;
	u64 idle_since;
	/* The smoothed level, in [0 .. SCX_CPUPERF_ONE]. */
	u16 perf_lvl;
	/* The level perf_lvl was quantized to, before the cap scaling. */
	u16 perf_req_norm;
	/*
	 * The level last requested from the platform, already scaled by
	 * the CPU's cap. Redundant requests are suppressed: on an HWP
	 * platform every cpufreq update is also the hook that expires the
	 * intel_pstate iowait boost (it decays when an update arrives more
	 * than its hold time after the previous one), so a scheduler that
	 * writes the same level over and over keeps tearing down the boost
	 * its workload earned. Requesting a level only when it changed is
	 * what lets the boost latch for the duration of a burst.
	 */
	u16 perf_req;
	/*
	 * The CPU's highest performance level, read once at init. Zero
	 * means the platform has no cpufreq (or the CPU is offline) and
	 * the whole ledger stays inert for it.
	 */
	u16 cap;
	/* Pad to the line so no two CPUs share one. */
	u8 __pad[32];
};

_Static_assert(sizeof(struct cpu_perf) == 64, "one line per CPU");

static struct cpu_perf cpu_perf[BABY_MAX_CPUS] __attribute__((aligned(64)));

/*
 * The record of one CPU. Every caller already masked the CPU id to
 * BABY_MAX_CPUS, and the record is written from the CPU that runs the
 * callback and read from another after a migration, so the mask is what
 * keeps an out-of-range id from faulting the program.
 */
static __always_inline struct cpu_perf *cpuperf_slot(s32 cpu)
{
	return &cpu_perf[(u32)cpu & (BABY_MAX_CPUS - 1)];
}

/*
 * The utilization window, in nanoseconds. It follows the slice: a
 * window much longer than a slice averages a burst of slices with the
 * sleep between them, and a core that runs one slice per tick then
 * reads as idle. The bounds keep a 800us slice on a 3.2ms window and a
 * 1180us slice under 16ms.
 */
static __always_inline u64 cpuperf_window_ns(void)
{
	u64 w = 4ULL * deadline_ns;

	return CLAMP(w, 3200000ULL, 16000000ULL);
}

/*
 * Seed the ledger and the platform request on every CPU.
 *
 * A fixed level (-p 0..1024) pins every CPU to it and leaves the ledger
 * inert: the callbacks return on a zero cap, so no window is ever
 * evaluated. In auto mode (-p -1) each CPU starts at its own cap, the
 * level the platform would pick unaided, and the ledger scales down
 * from there; a machine whose cores differ in range therefore scales
 * each by its own maximum.
 */
__hidden void cpuperf_init(void)
{
	u64 now;
	s32 cpu;

	if (cpuperf_lvl < -1)
		return;

	now = bpf_ktime_get_ns();
	bpf_for(cpu, 0, nr_cpu_ids) {
		struct cpu_perf *cctx = cpuperf_slot(cpu);
		u16 cap;

		if (cpuperf_lvl >= 0) {
			scx_bpf_cpuperf_set(cpu, MIN((u32)cpuperf_lvl,
						     (u32)SCX_CPUPERF_ONE));
			continue;
		}

		/*
		 * A CPU with no cap reports zero, and a cap above the one
		 * the request is scaled to cannot be honoured: both fall
		 * back to the maximum, the level the platform would pick
		 * with no hint at all.
		 */
		cap = (u16)scx_bpf_cpuperf_cap(cpu);
		if (!cap || cap > SCX_CPUPERF_ONE)
			cap = SCX_CPUPERF_ONE;

		cctx->last_running = now;
		cctx->run_ns = 0;
		cctx->idle_since = now;
		cctx->perf_lvl = SCX_CPUPERF_ONE;
		cctx->perf_req_norm = SCX_CPUPERF_ONE;
		cctx->perf_req = cap;
		cctx->cap = cap;
		scx_bpf_cpuperf_set(cpu, cap);
	}
}

/*
 * Fold the window into the smoothed level and request it, quantized.
 *
 * The level is quantized before it becomes a request so that a level
 * hovering under a step boundary does not rewrite the platform on every
 * tick: the smoothed value keeps moving, but the request only changes
 * when the quantized target does. The suppression that keeps the
 * platform's iowait boost latched lives on perf_req, one level down.
 */
static void update_cpuperf(struct cpu_perf *cctx, s32 cpu, u64 now,
			   bool max_floor)
{
	u16 cap = READ_ONCE(cctx->cap);
	u16 norm;
	u64 win;

	if (!cap)
		return;

	win = cpuperf_window_ns();

	if (now > cctx->last_running) {
		u64 delta_t = MIN(now - cctx->last_running, win);
		u64 delta_run = cctx->run_ns;
		u64 util;

		/*
		 * The runtime charged since the last fold, over the time
		 * since it, in [0 .. SCX_CPUPERF_ONE]. A window that
		 * charged more runtime than it covers - a stop on one CPU
		 * and a tick on another - reads as saturated rather than
		 * wrapping.
		 */
		if (delta_run >= delta_t)
			util = SCX_CPUPERF_ONE;
		else if (!delta_run)
			util = 0;
		else
			util = (delta_run << 10) / delta_t;

		cctx->perf_lvl = (u16)calc_avg(cctx->perf_lvl, util);
	}

	/*
	 * The normalized target: maximum above the high bar, the floor
	 * below the low one, and the smoothed level rounded up to its
	 * 64-step otherwise. A request that already sits inside the step
	 * above the smoothed level is kept as it is, so the boundary
	 * between two steps does not oscillate.
	 */
	if (max_floor || cctx->perf_lvl >= CPUPERF_HIGH_THRESH) {
		norm = SCX_CPUPERF_ONE;
	} else if (cctx->perf_lvl <= CPUPERF_LOW_THRESH) {
		norm = CPUPERF_LOW_THRESH;
	} else {
		u16 q = (cctx->perf_lvl + 63) & ~63;

		norm = (cctx->perf_req_norm && q < cctx->perf_req_norm &&
			q + 64 >= cctx->perf_req_norm) ?
			       cctx->perf_req_norm : q;
	}

	/*
	 * Scale the normalized level to this CPU's range and request it
	 * only when it changed; see the comment on perf_req.
	 */
	if (cctx->perf_req_norm != norm) {
		u16 target = (u16)(((u32)norm * cap) >> 10);

		if (target > cap)
			target = cap;

		cctx->perf_req_norm = norm;
		if (cctx->perf_req != target) {
			cctx->perf_req = target;
			scx_bpf_cpuperf_set(cpu, target);
		}
	}

	cctx->last_running = now;
	cctx->run_ns = 0;
}

/*
 * Scale the target CPU frequency before the task starts to run. A
 * proven consumer or a foreground task saturates the core for as long
 * as it runs, so give it the boost clock at once instead of
 * re-climbing the smoothing after every sleep (@max_floor).
 */
__hidden void __cpuperf_on_running(s32 cpu, u64 now, bool max_floor)
{
	struct cpu_perf *cctx = cpuperf_slot(cpu);
	u64 win;

	if (!READ_ONCE(cctx->cap))
		return;

	win = cpuperf_window_ns();
	if (cctx->idle_since && now > cctx->idle_since) {
		u64 idle_ns = now - cctx->idle_since;

		/*
		 * A long idle ends the previous window: its runtime is
		 * stale history, not load to average, and the level
		 * decays with it - halved after a few windows, dropped
		 * outright after four. A short idle keeps both, and the
		 * window cap in update_cpuperf() stops the brief sleep
		 * from diluting the runtime it charges.
		 */
		if (idle_ns > win) {
			cctx->last_running = now;
			cctx->run_ns = 0;
			cctx->perf_lvl = (idle_ns > 4 * win) ?
						 0 : (cctx->perf_lvl >> 1);
		}
	}
	cctx->idle_since = 0;

	update_cpuperf(cctx, cpu, now, max_floor);
}

/*
 * Charge the runtime the task just accumulated to the CPU ledger, so
 * the next window evaluates it. The CPU is the one the task actually
 * ran on: a stop after a migration runs on the new CPU, and charging
 * the old one's ledger from here would leave the run out of the window
 * that ends on it.
 */
__hidden void __cpuperf_on_stopping(s32 cpu, u64 now)
{
	struct cpu_perf *cctx = cpuperf_slot(cpu);

	if (!READ_ONCE(cctx->cap) || !cctx->last_running)
		return;

	if (now > cctx->last_running)
		cctx->run_ns += now - cctx->last_running;
}

/*
 * Advance the CPU runtime ledger from the tick and re-evaluate the
 * performance floor from it. The floor must not depend on
 * ops.running() alone: a never-descheduling task fires it once, the
 * idle drop has set the request to zero, and nothing ever refreshes it
 * - the core then sits at its base clock for as long as the task runs.
 * The tick advances the ledger every tick, so sustained work boosts
 * within a couple of ticks and the ledger stays consistent with
 * ops.stopping(), which charges the time since the last advance.
 */
__hidden void __cpuperf_on_tick(struct task_struct *p, u64 now, bool max_floor)
{
	s32 cpu = scx_bpf_task_cpu(p);
	struct cpu_perf *cctx = cpuperf_slot(cpu);

	if (!READ_ONCE(cctx->cap))
		return;

	if (cctx->last_running && now > cctx->last_running)
		cctx->run_ns += now - cctx->last_running;

	update_cpuperf(cctx, cpu, now, max_floor);
}

/*
 * The CPU is going idle: drop its performance level and stamp the idle
 * entry, which is what the next run measures its sleep against. The
 * write happens once, when the level changes; see the comment on
 * perf_req.
 */
__hidden void __cpuperf_on_idle(s32 cpu, u64 now)
{
	struct cpu_perf *cctx = cpuperf_slot(cpu);

	if (!READ_ONCE(cctx->cap))
		return;

	cctx->idle_since = now;
	if (cctx->perf_req) {
		cctx->perf_req = 0;
		cctx->perf_req_norm = 0;
		scx_bpf_cpuperf_set(cpu, 0);
	}
}
