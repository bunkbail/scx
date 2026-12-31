/* SPDX-License-Identifier: GPL-2.0 */
/*
 * scx_baby: the game pin: the rodata knobs, the slot layout, the shielded-CPU
 * state and the pin.bpf.c prototypes.
 *
 * Scoped header: baby.bpf.h includes it, and it includes nothing
 * itself, so it reads the core types and macros defined there.
 */
#ifndef __BABY_PIN_H
#define __BABY_PIN_H

#ifndef __BABY_H
#error "pin.bpf.h is included by baby.bpf.h, not on its own"
#endif

/*
 * Game pin: the virtual-time queue with one or two SMT pairs reserved
 * for the busiest threads of one process. --game and --profile gaming
 * run that queue all the time; the default profile runs it only while a
 * slot is held (game_auto, baby.bpf.h). --no-game-pin clears both:
 * userspace clears game_pin when the run does not select it, and every
 * branch below it is pruned by the verifier otherwise. The pin's
 * rodata knobs publish zero when it is off.
 *
 * Two knobs are rodata because argv publishes them: --pin-grace-us and
 * --pin-max. The rest are fixed. No option writes them, so a rodata
 * global only buys a load the verifier cannot fold, in the branches
 * every pinned run takes; as constants they fold into the comparison
 * and leave the guard as the only gate on the code.
 *
 * @BABY_PIN_PROMOTE0: duty, in q10 of a core, that a task must have
 *		       held across its last window to claim a slot.
 * @BABY_PIN_RELEASE0: duty below which the owner gives its slot back.
 * @BABY_PIN_PROMOTE1: duty a window must hold to extend the streak that
 *		       @BABY_PIN_STREAK_NEED counts.
 * @BABY_PIN_STREAK_NEED: consecutive windows at @BABY_PIN_PROMOTE1 that
 *		       either slot needs before it is claimed.
 * @BABY_PIN_BUSY_MAX: machine-wide busy share, in q10, above which the
 *		       second slot stays unclaimed.
 * @BABY_PIN_BUSY_REL: machine-wide busy share, in q10, above which the
 *		       second slot's owner gives it back. It sits above
 *		       @BABY_PIN_BUSY_MAX, so a pair claimed under the
 *		       claim bar is not dropped by the sample that let it
 *		       in; only a machine that got busier afterwards
 *		       releases it.
 * @BABY_PIN_CROWD_MAX: tasks that cleared @BABY_PIN_PROMOTE1 across
 *		       @BABY_PIN_STREAK_NEED windows in one 200ms census
 *		       window, above which the game pin gives up its
 *		       second slot and takes no new claim on it. Two
 *		       cores held for one game are a loss the moment
 *		       several tasks want them, so the pin yields one
 *		       instead of competing.
 * @BABY_PIN_STALE_NS: age at which a slot's owner is presumed gone and
 *		       any task may take the slot over.
 * @BABY_PIN_CHALLENGER: duty margin by which a live slot can still be
 *		       taken over by a busier task.
 */
extern const volatile bool game_pin;
extern const volatile u64 pin_grace_ns;
extern const volatile u32 pin_max;

#define BABY_PIN_PROMOTE0	665	/* ~65% of a core in 0..1024 */
#define BABY_PIN_RELEASE0	500	/* ~49% */
#define BABY_PIN_PROMOTE1	615	/* ~60% */
#define BABY_PIN_STREAK_NEED	2
#define BABY_PIN_BUSY_MAX	563	/* 55% in q10 */
#define BABY_PIN_BUSY_REL	665	/* 65% in q10 */
#define BABY_PIN_CROWD_MAX	4	/* qualifying tasks per 200ms */
#define BABY_PIN_STALE_NS	(600ULL * NSEC_PER_MSEC)
#define BABY_PIN_CHALLENGER	100	/* ~10% */

/*
 * The game pin (--game-pin): a game's render thread and its submission
 * thread each keep one physical core to themselves. Under the plain
 * virtual-time queue every task competes in one shared order, so a
 * helper that woke first can hold the core the render thread needs at
 * the next frame deadline. The pin gives the two busiest threads of a
 * process a private home CPU and keeps every other task off it.
 *
 * Duty is an EWMA over the burst tracker's 200ms window, in q10 of one
 * core, so a thread that holds most of a core across windows qualifies
 * while a bursty helper does not. A slot is claimed by a CAS on its
 * seq lock, refreshed by its owner on every window roll, and
 * released when the owner's duty falls under the release bar. The two
 * slots each hold one SMT pair: slot 0 is open to the busiest thread, slot
 * 1 is held for a second thread of the same process once the first has
 * proven its duty and the machine has headroom, and its home must be a
 * different physical core so the pair lands on two cores rather than
 * two threads of one.
 *
 * A slot's shielding outlives its owner's sleep by the grace window,
 * so the short gaps between two frames do not hand the core away and
 * buy a migration on every wake. A slot whose owner has gone stale, or
 * whose duty a live challenger now beats by the challenger margin, can
 * be taken over, so a process that stops using the pin does not hold
 * the core forever.
 *
 * A slot goes only to a process that has a GPU open, which userspace
 * checks when a busy thread first qualifies. Slot 0 is then the game's
 * for as long as it stays busy.
 *
 * Holding a second core is only worth it on a machine with room for it.
 * The pin therefore carries a crowd census: the tasks that clear
 * @BABY_PIN_PROMOTE1 across @BABY_PIN_STREAK_NEED windows are counted
 * per 200ms window, and a closed window at or above @BABY_PIN_CROWD_MAX
 * makes the second slot's owner give its core back and refuses that slot
 * a new claim. The second slot is additionally released once the
 * machine's sampled busy share passes @BABY_PIN_BUSY_REL, which is above
 * the bar that admitted it.
 *
 * The slot is guarded by a seqlock on seq: even is idle, odd means a
 * writer holds the slot. A writer takes it before its first store and
 * releases it after its last, and a reader copies the fields between
 * two even reads of seq, accepting the copy only when seq did not
 * change. A failed copy is a miss, never a torn read, and a snapshot
 * reader sees one owner's fields, coherently. The hot paths that read
 * pid and home_cpu unlocked can pair two owners at worst, which the
 * bounds and affinity checks turn into one transient misplacement, not
 * a wrong claim. The pid word stays the claim word: 0 is free and a
 * nonzero pid is the owner. A takeover takes the seq lock with a CAS
 * from exactly the seq its snapshot read, so an owner refresh that
 * lands in between makes the takeover fail rather than evict it.
 */
struct pin_slot {
	u32 pid;
	u32 tgid;
	s32 home_cpu;
	s32 sib_cpu;
	u32 duty_q10;
	u32 busy_q10;
	u32 core_id;
	u32 seq;
	u64 last_seen_ns;
	u64 active_until;
	u64 nr_enq;
	u64 pad2_;
};

/*
 * The shielded CPUs as a byte test (the dispatch and wake paths ask
 * per CPU) and their count, rebuilt only when a slot changes. The
 * busy share of the machine, in q10, gates the second slot.
 */
extern u8 pin_shield_cpu[BABY_MAX_CPUS];
extern u32 pin_shield_n;
extern volatile u32 machine_busy_q10;

/*
 * The rebuild serialisation. pin_rebuild_lock makes one caller the
 * builder; the others raise pin_rebuild_dirty and return, so a change
 * raised after the holder's clear stays dirty and the rescue tick's
 * rebuild publishes it. Both live in main.bpf.c next to the record
 * they publish.
 */
extern u32 pin_rebuild_lock;
extern u32 pin_rebuild_dirty;

/*
 * pin.bpf.c: the game pin's accounting, placement and dispatch hooks.
 */

__hidden void pin_mask_rebuild(void);
__hidden void pin_account(struct task_struct *p, struct task_ctx *tctx,
			  u64 now);
__hidden void pin_stopping_stamp(struct task_struct *p, u64 now);
__hidden bool pin_enqueue_pinned(struct task_struct *p, struct task_ctx *tctx,
				 u64 enq_flags, u64 now);
__hidden bool pin_select_pinned(struct task_struct *p, struct task_ctx *tctx,
				u64 now, s32 *out_cpu);
__hidden s32 pin_select_cpu_and(struct task_struct *p, s32 prev_cpu,
				u64 wake_flags);
__hidden s32 pin_next_unshielded(struct task_struct *p, s32 prev_cpu, u64 now);
__hidden bool pin_owns_cpu(s32 cpu, const struct task_struct *p);
__hidden bool is_cpu_shielded(s32 cpu, u64 now);
__hidden bool pin_wholly_shielded(const struct task_struct *p);
__hidden bool pin_stranded_enqueue(struct task_struct *p, struct task_ctx *tctx,
				   u64 enq_flags, u64 now);
__hidden bool pin_release_stale(u64 now);
__hidden bool pin_slot_live(void);

#endif /* __BABY_PIN_H */
