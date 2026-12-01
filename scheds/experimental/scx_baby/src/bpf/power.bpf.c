/* SPDX-License-Identifier: GPL-2.0 */
/*
 * scx_baby: sched_ext port of the Baby Scheduler deadline variant (baby-dl)
 *
 * CPU performance scaling. This module owns the per-CPU performance
 * ledger: the utilization window, the smoothing, the quantization and
 * the request suppression that keeps the platform's iowait boost
 * latched. The ledger is one cache line per CPU in .bss; the callbacks
 * only report the lifecycle points of a CPU.
 *
 * The ledger only runs where schedutil owns the CPU's update hook: the
 * per-CPU cap is read from a governor that consumes the level this
 * module requests, so a platform driven by HWP or by another governor
 * leaves the whole ledger inert instead of scaling a level nobody
 * reads.
 */
#include "baby.bpf.h"
#include <scx/percpu.bpf.h>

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
	 * The CPU's highest performance level, or zero while the CPU is
	 * not governed by schedutil. Zero keeps the whole ledger inert
	 * for the CPU; the refresh moves it off zero when the governor
	 * changes under a running scheduler.
	 */
	u16 cap;
	/*
	 * The cap perf_req_norm was last scaled by. The refresh writes
	 * cap from the timer, which cannot re-scale a request, so the
	 * next local event compares this against cap and re-scales the
	 * target once; keeping them equal in steady state leaves the
	 * request suppression alone.
	 */
	u16 last_cap;
	/* Pad to the line so no two CPUs share one. */
	u8 __pad[30];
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
 * The governor that matched "schedutil", cached so a CPU under it costs
 * one pointer comparison rather than a string read per refresh. A
 * kernel has exactly one schedutil governor instance.
 */
static struct cpufreq_governor *schedutil_gov;

/*
 * The CPU's performance cap when schedutil governs it, zero otherwise.
 *
 * One cached result decides whether the ledger runs at all for a CPU: a
 * governor that does not read the level this module requests would
 * otherwise sit under a request nobody consumes, and every callback
 * would spend the run scaling a level the hardware never sees.
 */
static u16 read_schedutil_cap(s32 cpu)
{
	struct cpufreq_policy *policy;
	struct cpufreq_governor *gov;
	struct update_util_data *hook;
	struct sugov_cpu *sg_cpu;
	struct sugov_policy *sg_pol;
	char name[sizeof("schedutil")];
	u16 cap;

	/*
	 * The update hook is the primary check: schedutil sets it on
	 * every CPU it governs and no other governor sets it at all. An
	 * HWP part in active mode, the performance governor and
	 * amd-pstate-epp's own paths leave it NULL, which retires the
	 * ledger without reading a single static BTF variable.
	 */
	if (!bpf_ksym_exists(&cpufreq_update_util_data))
		return 0;
	hook = cpu_cpufreq_update_util(cpu);
	if (!hook)
		return 0;

	/*
	 * The hook's owner is read from the policy. A kernel without one
	 * of these fields cannot answer the question, so it keeps the
	 * ledger inert instead of guessing.
	 */
	if (!bpf_ksym_exists(&cpufreq_cpu_data) ||
	    !bpf_core_type_exists(struct sugov_policy))
		return 0;
	if (!bpf_core_field_exists(struct cpufreq_policy, governor) ||
	    !bpf_core_field_exists(struct cpufreq_policy, governor_data) ||
	    !bpf_core_field_exists(struct cpufreq_governor, name) ||
	    !bpf_core_field_exists(struct sugov_cpu, update_util) ||
	    !bpf_core_field_exists(struct sugov_cpu, sg_policy))
		return 0;

	policy = cpu_cpufreq_policy(cpu);
	if (!policy)
		return 0;
	gov = BPF_CORE_READ(policy, governor);
	if (!gov)
		return 0;

	/*
	 * Compare the governor by the name sysfs shows, as scx_lavd
	 * does, and cache the match. A driver that sets the policy
	 * itself has no governor at all.
	 */
	if (gov != READ_ONCE(schedutil_gov)) {
		if (bpf_core_read_str(name, sizeof(name), &gov->name) < 0 ||
		    bpf_strncmp(name, sizeof(name), "schedutil"))
			return 0;
		WRITE_ONCE(schedutil_gov, gov);
	}

	/*
	 * The name rules out every other governor; the identity rules
	 * out a stale policy: the hook must sit in the sugov_cpu whose
	 * sg_policy is this policy's governor_data.
	 */
	sg_cpu = container_of(hook, struct sugov_cpu, update_util);
	sg_pol = BPF_CORE_READ(sg_cpu, sg_policy);
	if (!sg_pol || (void *)sg_pol != BPF_CORE_READ(policy, governor_data))
		return 0;

	/*
	 * A CPU with no cap reports zero, and a cap above the one the
	 * request is scaled to cannot be honoured: both fall back to the
	 * maximum, the level the platform would pick with no hint.
	 */
	cap = (u16)scx_bpf_cpuperf_cap(cpu);
	if (!cap || cap > SCX_CPUPERF_ONE)
		cap = SCX_CPUPERF_ONE;

	return cap;
}

/*
 * Re-read every CPU's cap and reconcile the ledger with it. Runs once
 * from init and at the rescue timer's 1Hz afterwards, because a
 * governor can change under a running scheduler: the caps read at load
 * then describe a platform that no longer exists.
 *
 * The refresh writes the cap word and the seed fields only. The
 * platform request stays with the local events, which hold the rq_lock
 * the request belongs to; re-scaling from a timer callback would race
 * the event that owns it.
 */
__hidden void cpuperf_refresh(u64 now, bool is_init)
{
	s32 cpu;

	bpf_for(cpu, 0, nr_cpu_ids) {
		struct cpu_perf *cctx = cpuperf_slot(cpu);
		u16 old_cap = READ_ONCE(cctx->cap);
		u16 new_cap = read_schedutil_cap(cpu);

		/*
		 * Ungoverned: retire the ledger and leave it retired
		 * until a later refresh finds schedutil on this CPU.
		 */
		if (!new_cap) {
			if (old_cap)
				WRITE_ONCE(cctx->cap, 0);
			continue;
		}

		if (is_init) {
			/*
			 * Seed each CPU at its own cap, the level the
			 * platform would pick unaided, and let the
			 * smoothing take it down from there.
			 */
			cctx->last_running = now;
			cctx->run_ns = 0;
			cctx->idle_since = now;
			cctx->perf_lvl = SCX_CPUPERF_ONE;
			cctx->perf_req_norm = SCX_CPUPERF_ONE;
			cctx->perf_req = new_cap;
			cctx->last_cap = new_cap;
			/*
			 * The cap is the arm every local event tests:
			 * publish it only once the seed is whole, then
			 * request the level here, where the load path
			 * may call the platform.
			 */
			barrier();
			WRITE_ONCE(cctx->cap, new_cap);
			scx_bpf_cpuperf_set(cpu, new_cap);
		} else if (!old_cap) {
			/*
			 * Zero to nonzero at runtime: schedutil took a
			 * CPU the ledger had retired. Seed a fresh window
			 * at the floor and leave last_cap zero, so the
			 * next local event re-scales the request it owns
			 * from the new cap.
			 */
			cctx->last_running = now;
			cctx->run_ns = 0;
			cctx->idle_since = now;
			cctx->perf_lvl = 0;
			cctx->perf_req_norm = 0;
			cctx->perf_req = 0;
			cctx->last_cap = 0;
			barrier();
			WRITE_ONCE(cctx->cap, new_cap);
		} else if (new_cap != old_cap) {
			/*
			 * A cap move under a live ledger. Only the local
			 * events re-scale the request, so they read the
			 * one-sided last_cap test in update_cpuperf();
			 * a steady state writes nothing at all.
			 */
			WRITE_ONCE(cctx->cap, new_cap);
		}
	}
}

/*
 * Seed the ledger and the platform request on every CPU.
 *
 * A fixed level (-p 0..1024) pins every CPU to it and leaves the ledger
 * inert: the callbacks return on a zero cap, so no window is ever
 * evaluated. In auto mode (-p -1) cpuperf_refresh() seeds the ledger of
 * exactly the CPUs schedutil governs.
 */
__hidden void cpuperf_init(void)
{
	s32 cpu;

	if (cpuperf_lvl < -1)
		return;

	if (cpuperf_lvl >= 0) {
		bpf_for(cpu, 0, nr_cpu_ids)
			scx_bpf_cpuperf_set(cpu, MIN((u32)cpuperf_lvl,
						     (u32)SCX_CPUPERF_ONE));
		return;
	}

	cpuperf_refresh(bpf_ktime_get_ns(), true);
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
	 * only when it changed; see the comment on perf_req. A cap the
	 * refresh moved under us re-scales the target too, since the
	 * request that is already out was computed from the old one.
	 */
	if (cctx->perf_req_norm != norm || cctx->last_cap != cap) {
		u16 target = (u16)(((u32)norm * cap) >> 10);

		if (target > cap)
			target = cap;

		cctx->perf_req_norm = norm;
		cctx->last_cap = cap;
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
