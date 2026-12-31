/* SPDX-License-Identifier: GPL-2.0 */
/*
 * scx_baby: sched_ext port of the Baby Scheduler deadline variant (baby-dl)
 *
 * Game pin: the two claims on a core and its SMT sibling, the mask and
 * the hot-path shield copy that keep non-pinned work off them, and the
 * enqueue, wake and dispatch paths that place the pinned task.
 */
#include "baby.bpf.h"

/*
 * The slot table itself lives in main.bpf.c.  This declaration has to
 * repeat its type exactly: libbpf's linker compares the two BTF map
 * definitions, and a second definition instead of an extern would give
 * this translation unit its own map that no reader ever fills.
 */
extern struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, u32);
	__type(value, struct pin_slot);
} pin_slots SEC(".maps");

/*
 * The two accesses every slot reader repeats: a lookup under a key the
 * caller holds, and the "slot 0, else slot 1" match that the enqueue,
 * select and account paths each open-code. The key goes by pointer
 * because the second helper has to leave the index it matched in the
 * caller's variable, and an inlined copy of it is then the same stack
 * object the open-coded version addressed.
 *
 * pin_slot_find() starts at the caller's key, which every site
 * initializes to zero, and moves it to 1 only when the second slot is
 * the one that matched.
 */
static __always_inline struct pin_slot *pin_slot_get(const u32 *k)
{
	return bpf_map_lookup_elem(&pin_slots, k);
}

static __always_inline struct pin_slot *pin_slot_find(u32 pid, u32 *key)
{
	struct pin_slot *slot = pin_slot_get(key);

	if (slot && READ_ONCE(slot->pid) == pid)
		return slot;

	*key = 1;
	slot = pin_slot_get(key);
	return (slot && READ_ONCE(slot->pid) == pid) ? slot : NULL;
}

/*
 * The snapshot a lock-free reader takes of one slot. It pairs the
 * fields under the seq seqlock, so a caller may trust a pid and a home
 * CPU that came from the same owner even while the slot changes hands.
 * @seq carries the even value the copy was taken under, so a takeover
 * can lock the slot only if nothing has changed since.
 * A failed copy is a miss, not a retry: the caller gives up the round.
 */
struct pin_slot_snap {
	u32 pid;
	u32 seq;
	u32 tgid;
	s32 home_cpu;
	s32 sib_cpu;
	u32 duty_q10;
	u32 core_id;
	u64 last_seen_ns;
};

/*
 * Take the slot for a writer: an even seq is idle, and the CAS moves
 * it to the next odd value. A writer never spins; the claim simply
 * fails and the caller gives up its round.
 */
static __always_inline bool pin_slot_lock(struct pin_slot *slot)
{
	u32 v = READ_ONCE(slot->seq);

	if (v & 1)
		return false;
	return __sync_val_compare_and_swap(&slot->seq, v, v + 1) == v;
}

static __always_inline void pin_slot_unlock(struct pin_slot *slot)
{
	__sync_fetch_and_add(&slot->seq, 1);
}

/*
 * Copy @slot into @out. The first read must be even, and the second
 * must return the same value: any store the writer made in between
 * bumps seq, which rejects the copy.
 *
 * Out of line, because a caller that inlines it carries a full seqlock
 * copy and the verifier charges that copy to every program that reaches
 * the caller. Each caller initialises @out first, so a rejected copy
 * leaves a defined struct rather than an unwritten stack buffer.
 */
static __noinline bool pin_slot_snap(struct pin_slot *slot,
				     struct pin_slot_snap *out)
{
	u32 v1 = __sync_fetch_and_add(&slot->seq, 0);

	if (v1 & 1)
		return false;

	out->pid = READ_ONCE(slot->pid);
	out->tgid = READ_ONCE(slot->tgid);
	out->home_cpu = READ_ONCE(slot->home_cpu);
	out->sib_cpu = READ_ONCE(slot->sib_cpu);
	out->duty_q10 = READ_ONCE(slot->duty_q10);
	out->core_id = READ_ONCE(slot->core_id);
	out->last_seen_ns = READ_ONCE(slot->last_seen_ns);

	if (__sync_fetch_and_add(&slot->seq, 0) != v1)
		return false;

	out->seq = v1;
	return true;
}

/*
 * Restart the grace window of a slot this task owns. ops.stopping() is
 * the instant the task leaves the CPU, so this is where a 20 ms window
 * that must cover an inter-frame gap has to start; the enqueue and wake
 * stamps that follow keep it open while the thread is busy.
 *
 * The refresh is conditional on the slot's home still being legal for
 * this task: a home its affinity no longer allows is a slot the next
 * window gives back, and re-stamping it would keep the shield up for a
 * CPU the owner can never run on.
 */
__hidden __noinline void pin_stopping_stamp(struct task_struct *p, u64 now)
{
	struct pin_slot *slot;
	u32 key = 0, pid = (u32)p->pid;
	s32 home;

	slot = pin_slot_get(&key);
	if (slot && READ_ONCE(slot->pid) == pid) {
		home = READ_ONCE(slot->home_cpu);
		if (home >= 0 && (u32)home < nr_cpu_ids &&
		    bpf_cpumask_test_cpu(home, p->cpus_ptr))
			WRITE_ONCE(slot->active_until, now + pin_grace_ns);
	}

	key = 1;
	slot = pin_slot_get(&key);
	if (slot && READ_ONCE(slot->pid) == pid) {
		home = READ_ONCE(slot->home_cpu);
		if (home >= 0 && (u32)home < nr_cpu_ids &&
		    bpf_cpumask_test_cpu(home, p->cpus_ptr))
			WRITE_ONCE(slot->active_until, now + pin_grace_ns);
	}
}

/*
 * Rebuild the shield state after a slot change: the mask the wake
 * selector is restricted to, the per-CPU byte array the dispatch and
 * enqueue paths test, and the count that gates them. Only a claim, a
 * takeover or a release calls this; the hot paths read what it left.
 *
 * The byte array is filled from the two slots, and the mask is then
 * written once per CPU to its final value: eligible and not shielded.
 * Setting every bit and clearing the shielded ones afterwards would
 * leave a window in which a concurrent wake sees a home as available,
 * and two racing rebuilds could each clear only their own slot's bits
 * and leave the other's home in the mask.
 *
 * The mask is re-derived from non_lp_cpumask rather than from a full
 * set, so the LP exclusion the tier masks encode survives a rebuild
 * that re-admits a released home. Without tiers non_lp_cpumask is
 * empty and every CPU stays eligible, which is what the plain
 * selector would use.
 *
 * The new record is built in a local array and published at the end,
 * so the shield never reads as absent for the length of the rebuild.
 *
 * Two callers must not interleave their stores into that array: the
 * record would name one slot's home and the other slot's stale one.
 * pin_rebuild_lock makes one caller the builder and the others raise
 * pin_rebuild_dirty instead of waiting. The builder clears the flag
 * before its one pass and rebuilds in that pass, so a change made
 * while it was building stays raised and is picked up by the 1 Hz
 * rescue timer's rebuild, which is also what heals a record lost to
 * two racing claims.
 */
__hidden __noinline void pin_mask_rebuild(void)
{
	struct bpf_cpumask *mask;
	const struct cpumask *non_lp;
	struct pin_slot *slot;
	u8 next_shield[BABY_MAX_CPUS];
	u32 key = 0, i, next_n = 0;

	WRITE_ONCE(pin_rebuild_dirty, 1);
	if (__sync_val_compare_and_swap(&pin_rebuild_lock, 0, 1))
		return;
	if (__sync_val_compare_and_swap(&pin_rebuild_dirty, 1, 0) != 1)
		goto out_unlock;

	bpf_rcu_read_lock();
	mask = pin_worker_cpumask;
	non_lp = cast_mask(non_lp_cpumask);
	if (non_lp && bpf_cpumask_empty(non_lp))
		non_lp = NULL;

	__builtin_memset(next_shield, 0, sizeof(next_shield));

	slot = pin_slot_get(&key);
	if (slot && READ_ONCE(slot->pid)) {
		s32 h = READ_ONCE(slot->home_cpu);
		s32 s = READ_ONCE(slot->sib_cpu);

		if (h >= 0 && (u32)h < nr_cpu_ids)
			next_shield[(u32)h & (BABY_MAX_CPUS - 1)] = 1;
		if (s >= 0 && (u32)s < nr_cpu_ids)
			next_shield[(u32)s & (BABY_MAX_CPUS - 1)] = 1;
	}

	key = 1;
	slot = pin_slot_get(&key);
	if (slot && READ_ONCE(slot->pid)) {
		s32 h = READ_ONCE(slot->home_cpu);
		s32 s = READ_ONCE(slot->sib_cpu);

		if (h >= 0 && (u32)h < nr_cpu_ids)
			next_shield[(u32)h & (BABY_MAX_CPUS - 1)] = 1;
		if (s >= 0 && (u32)s < nr_cpu_ids)
			next_shield[(u32)s & (BABY_MAX_CPUS - 1)] = 1;
	}

	if (mask) {
		bpf_for(i, 0, BABY_MAX_CPUS) {
			if ((!non_lp ||
			     (i < nr_cpu_ids &&
			      bpf_cpumask_test_cpu(i, non_lp))) &&
			    !next_shield[i])
				bpf_cpumask_set_cpu(i, mask);
			else
				bpf_cpumask_clear_cpu(i, mask);
		}
	}

	/*
	 * Publish the record only once it is complete, bytes first and
	 * the count last: clearing the count for the length of the
	 * rebuild takes the shield down between two wakeups, which is
	 * exactly the window a worker needs to land on a held core.
	 */
	bpf_for(i, 0, BABY_MAX_CPUS) {
		u8 v = next_shield[i];

		pin_shield_cpu[i] = v;
		next_n += v;
	}
	WRITE_ONCE(pin_shield_n, next_n);
	bpf_rcu_read_unlock();

out_unlock:
	__sync_fetch_and_sub(&pin_rebuild_lock, 1);
}

/*
 * Whether @cpu is a legal home for @p: allowed by its affinity, on the
 * big set while a tier split uses one, on a present CPU, and on a
 * different physical core than @other_home (the first slot's home)
 * when there is one. The topology cores are stored offset by one, so
 * an unfilled entry compares unequal to nothing: two unfilled entries
 * are both zero and fail the distinctness test, which is the
 * conservative answer, and a zero core is what marks an absent CPU.
 *
 * @same_llc additionally confines the search to @other_home's LLC on a
 * package that has more than one, so the pair keeps its traffic inside
 * one last level rather than crossing between LLCs. A CPU with an
 * unfilled LLC entry fails the test.
 */
static __noinline bool pin_cpu_usable(const struct task_struct *p, s32 cpu,
				      s32 other_home, bool same_llc)
{
	struct bpf_cpumask *big = big_cpumask;
	u32 ci, core, other;

	if (cpu < 0 || (u32)cpu >= nr_cpu_ids)
		return false;
	ci = (u32)cpu & (BABY_MAX_CPUS - 1);
	core = topo_core[ci];
	if (!core)
		return false;
	if (!bpf_cpumask_test_cpu(cpu, p->cpus_ptr))
		return false;
	if (nr_big_cpus && big && !bpf_cpumask_empty(cast_mask(big)) &&
	    !bpf_cpumask_test_cpu(cpu, cast_mask(big)))
		return false;
	if (other_home >= 0) {
		other = topo_core[(u32)other_home & (BABY_MAX_CPUS - 1)];
		if (core == other)
			return false;
		if (nr_llc_ids > 1 && same_llc &&
		    (!topo_llc[ci] ||
		     topo_llc[ci] !=
			     topo_llc[(u32)other_home & (BABY_MAX_CPUS - 1)]))
			return false;
	}
	return true;
}

/*
 * The home CPU of a fresh claim: the one the task is running on when
 * it qualifies, otherwise the first that does. -1 when none does, and
 * the claim is then not made.
 *
 * A package with more than one LLC runs the confined pass first, so a
 * second seat takes a free core in the first seat's LLC when one exists.
 * Only when nothing qualifies there does the wider pass run, which is
 * the pre-existing search and the only one a single-LLC machine takes.
 */
static __noinline s32 pin_home_pick(const struct task_struct *p,
				    s32 other_home)
{
	s32 cpu;

	if (nr_llc_ids > 1 && other_home >= 0) {
		cpu = scx_bpf_task_cpu(p);
		if (pin_cpu_usable(p, cpu, other_home, true))
			return cpu;

		bpf_for(cpu, 0, nr_cpu_ids) {
			if (pin_cpu_usable(p, cpu, other_home, true))
				return cpu;
		}
	}

	cpu = scx_bpf_task_cpu(p);
	if (pin_cpu_usable(p, cpu, other_home, false))
		return cpu;

	bpf_for(cpu, 0, nr_cpu_ids) {
		if (pin_cpu_usable(p, cpu, other_home, false))
			return cpu;
	}
	return -1;
}

/*
 * The share of the machine that is not idle, in q10. The stamp gate
 * lets one CPU take the sample per 200ms window and makes every other
 * caller read the value that one stored: the scan walks every CPU and
 * every task that rolls a window at once would otherwise repeat it.
 */
static u64 pin_busy_at;

static __noinline u32 pin_busy_sample(u64 now)
{
	const struct cpumask *idle, *non_lp;
	u64 old = READ_ONCE(pin_busy_at);
	u32 total = 0, nr_idle = 0, q10, prev;
	bool use_non_lp;
	s32 cpu;

	if ((s64)(now - old) < (s64)TIME_PERIOD ||
	    !__sync_bool_compare_and_swap(&pin_busy_at, old, now))
		return READ_ONCE(machine_busy_q10);

	bpf_rcu_read_lock();
	non_lp = cast_mask(non_lp_cpumask);
	use_non_lp = non_lp && !bpf_cpumask_empty(non_lp);
	total = use_non_lp ? bpf_cpumask_weight(non_lp) : 0;
	idle = scx_bpf_get_idle_cpumask();
	/*
	 * Plain bounded loops, not bpf_for: the bound is the rodata CPU
	 * count, so the verifier proves the induction variable directly.
	 * An open-coded iterator also carries the scalars the body
	 * writes, and this scan's idle count changes every iteration, so
	 * its loop state never converges and the verifier walks it to
	 * its state limit. Each arm is branch-free: a member test per
	 * CPU would make every iteration a distinct state too.
	 */
	if (idle && use_non_lp) {
		for (cpu = 0; cpu < (s32)nr_cpu_ids; cpu++)
			nr_idle += (u32)bpf_cpumask_test_cpu(cpu, idle) &
				   (u32)bpf_cpumask_test_cpu(cpu, non_lp);
	} else if (idle) {
		/*
		 * No mask says which CPUs exist here, so the denominator
		 * is counted in the same sweep. topo_core is zero for an
		 * absent CPU, and the count is still branch-free: the
		 * presence test folds into a scalar both terms multiply.
		 */
		for (cpu = 0; cpu < (s32)nr_cpu_ids; cpu++) {
			u32 present = (u32)(topo_core[(u32)cpu &
						     (BABY_MAX_CPUS - 1)] != 0);

			total += present;
			nr_idle += (u32)bpf_cpumask_test_cpu(cpu, idle) &
				   present;
		}
	}
	if (idle)
		scx_bpf_put_cpumask(idle);
	bpf_rcu_read_unlock();

	/*
	 * With no idle mask nothing was counted, so the window cannot
	 * report a share: hand back the last sample instead of a ratio
	 * built from an empty idle count. The stamp above keeps the
	 * next sampler from repeating a scan that cannot succeed.
	 */
	if (!idle || !total)
		return READ_ONCE(machine_busy_q10);

	q10 = ((total - nr_idle) * 1024) / total;
	prev = READ_ONCE(machine_busy_q10);
	machine_busy_q10 = prev ? (3 * prev + q10 + 2) >> 2 : q10;
	return machine_busy_q10;
}

/*
 * Wake both CPUs of a slot with the record already naming them free:
 * an idle CPU does not call dispatch() until something wakes it, so
 * the seat a claim or a release just changed has to be woken once.
 */
static __noinline void pin_kick_if_valid(s32 home, s32 sib)
{
	if (home >= 0 && (u32)home < nr_cpu_ids)
		scx_bpf_kick_cpu(home, SCX_KICK_IDLE);
	if (sib >= 0 && (u32)sib < nr_cpu_ids)
		scx_bpf_kick_cpu(sib, SCX_KICK_IDLE);
}

/*
 * A takeover leaves the previous owner running on a core the record no
 * longer names: wake those CPUs so it is re-placed instead of waiting
 * out a slice on a core it must leave. A CPU the new claim keeps needs
 * no wake of its own.
 */
static __noinline void pin_kick_displaced(s32 old_home, s32 old_sib,
					  s32 home, s32 sib)
{
	if (old_home >= 0 && (u32)old_home < nr_cpu_ids &&
	    old_home != home && old_home != sib)
		scx_bpf_kick_cpu(old_home, SCX_KICK_IDLE);
	if (old_sib >= 0 && (u32)old_sib < nr_cpu_ids &&
	    old_sib != home && old_sib != sib)
		scx_bpf_kick_cpu(old_sib, SCX_KICK_IDLE);
}

/*
 * Claim @slot for @p. A free slot is taken at once; a live one only by
 * a task whose duty beats the owner's by the challenger margin across
 * the whole streak window, and a stale one by anyone. The margin is a
 * single window's figure, so requiring it once would let two tasks of
 * nearly equal weight trade the slot every window while a game ramps,
 * and every trade costs a mask rebuild and a migration. The CAS is what
 * arbitrates between competing claimants: it must still hold the seq
 * this reader's snapshot saw, so any owner write in between loses the
 * claim.
 */
static __noinline bool pin_slot_take(struct pin_slot *slot,
				     struct task_struct *p,
				     struct task_ctx *tctx, u64 now,
				     u32 busy, s32 other_home)
{
	struct pin_slot_snap snap = {};
	u32 pid = (u32)p->pid;
	s32 home, sib, old_home, old_sib;
	bool had_old;

	if (!pin_slot_snap(slot, &snap))
		return false;

	if (snap.pid == pid)
		return false;
	if (snap.pid != 0 &&
	    (s64)(now - snap.last_seen_ns) <= (s64)BABY_PIN_STALE_NS &&
	    (tctx->duty_q10 <= snap.duty_q10 + BABY_PIN_CHALLENGER ||
	     tctx->pin_streak < BABY_PIN_STREAK_NEED))
		return false;

	home = pin_home_pick(p, other_home);
	if (home < 0)
		return false;
	sib = cpu_smt_sibling(home);

	/* Lock only if nothing changed since the snapshot. */
	if (__sync_val_compare_and_swap(&slot->seq, snap.seq,
					snap.seq + 1) != snap.seq)
		return false;

	had_old = snap.pid != 0;
	old_home = READ_ONCE(slot->home_cpu);
	old_sib = READ_ONCE(slot->sib_cpu);

	/*
	 * Clear the pid and publish it last, with the odd seq covering the
	 * whole fill: a reader either sees the old claim intact, or backs
	 * off on the odd seq, or sees every field of this one.
	 */
	WRITE_ONCE(slot->pid, 0);
	WRITE_ONCE(slot->tgid, (u32)p->tgid);
	WRITE_ONCE(slot->home_cpu, home);
	WRITE_ONCE(slot->sib_cpu, sib);
	WRITE_ONCE(slot->duty_q10, tctx->duty_q10);
	WRITE_ONCE(slot->busy_q10, busy);
	WRITE_ONCE(slot->core_id, topo_core[(u32)home & (BABY_MAX_CPUS - 1)]);
	WRITE_ONCE(slot->last_seen_ns, now);
	WRITE_ONCE(slot->active_until, now + pin_grace_ns);
	WRITE_ONCE(slot->nr_enq, 0);
	WRITE_ONCE(slot->pid, pid);
	pin_slot_unlock(slot);

	pin_mask_rebuild();

	/*
	 * A claim can shield the only CPU some waiting task can run on.
	 * Dispatch withholds the node queue on a shielded CPU, and the
	 * arrival path only parks a task whose affinity is already inside
	 * the shield when it is enqueued, so a task that was queued
	 * before this claim would wait there until the watchdog. The
	 * re-enqueue runs every arrival through ops.enqueue() again,
	 * where the park catches it.
	 */
	if (__COMPAT_has_generic_reenq()) {
		s32 node = __COMPAT_scx_bpf_cpu_node(home);

		scx_bpf_dsq_reenq___compat((u64)node, 0);
		if (game_auto) {
			scx_bpf_dsq_reenq___compat(fl_node2dsq(node), 0);
			scx_bpf_dsq_reenq___compat(game_node2dsq(node), 0);
		}
	}

	/*
	 * An idle CPU does not call dispatch() until something wakes it,
	 * so the CPU this claim just shielded has to be woken once: a
	 * task parked in its seat by an earlier claim would otherwise sit
	 * there unwatched.
	 */
	pin_kick_if_valid(home, sib);

	if (had_old)
		pin_kick_displaced(old_home, old_sib, home, sib);
	return true;
}

/*
 * The crowd census. The window stamp has one roller: the CAS elects it,
 * and that roller swaps the closing window's qualifier count into
 * pin_crowd_prev and restarts the count at zero. A task that samples
 * after the roll adds to the new window, so the two counters are never
 * torn across a rollover and no lock is needed; a task that samples
 * before the roll reads the count of the window before last, which is
 * one window of staleness on a 200ms clock.
 *
 * A sample that lands between the CAS and the exchange still increments
 * pin_crowd_cur, and the exchange carries that value into
 * pin_crowd_prev: it counts toward the window that just closed, not the
 * one the roller opened. That keeps the loss to one sample at the
 * boundary instead of a torn pair.
 *
 * The count is per sample, not per task: a task rolls its own window at
 * most once per TIME_PERIOD, so it lands in a census window once, or
 * twice only at a boundary both clocks cross together.
 */
static u64 pin_crowd_win;
static u32 pin_crowd_cur;
static u32 pin_crowd_prev;

/*
 * The pin's questions to userspace: processes with a thread busy enough
 * to claim, and the last one userspace found to have a GPU open. Only
 * that one may claim (pin_account()). A small array keeps parallel
 * background processes from overwriting a game's request between polls.
 */
u32 pin_ask_tgids[BABY_PIN_ASK_NR];
u32 pin_game_tgid;
static u32 pin_ask_rr;

static __noinline void pin_ask_record(u32 tgid)
{
	u32 i, slot;

	bpf_for(i, 0, BABY_PIN_ASK_NR) {
		if (READ_ONCE(pin_ask_tgids[i & (BABY_PIN_ASK_NR - 1)]) == tgid)
			return;
	}
	bpf_for(i, 0, BABY_PIN_ASK_NR) {
		u32 idx = i & (BABY_PIN_ASK_NR - 1);

		if (!READ_ONCE(pin_ask_tgids[idx]) &&
		    __sync_val_compare_and_swap(&pin_ask_tgids[idx], 0,
						tgid) == 0)
			return;
	}
	slot = __sync_fetch_and_add(&pin_ask_rr, 1) & (BABY_PIN_ASK_NR - 1);
	WRITE_ONCE(pin_ask_tgids[slot], tgid);
}

/*
 * Try to give @p a slot. Slot 0 goes to a task over the promotion bar
 * whose duty has held across the required streak: two windows at the
 * promote bar is 400 ms of sustained 60% duty, so a one-window
 * plasmashell spike cannot claim a core. Slot 1 is reserved for a
 * second thread of the process that owns slot 0: a game's render
 * thread and its submission thread are the pair, and letting two
 * unrelated processes hold the slots would pin a helper over the game.
 * The second claim also waits for the first thread's duty to hold
 * across windows and for the machine to have headroom, so a saturated
 * box does not spend two cores on one game.
 */
static __noinline void pin_try_promote(struct task_struct *p,
				       struct task_ctx *tctx, u64 now)
{
	struct pin_slot *slot0, *slot1;
	u32 busy, key = 0;
	s32 other = -1;

	busy = pin_busy_sample(now);

	slot0 = pin_slot_get(&key);
	key = 1;
	slot1 = pin_slot_get(&key);

	/*
	 * A slot 0 claim has to keep off the core slot 1 holds, or the
	 * pair collapses onto one physical core and the second core the
	 * pin paid for goes unused. Slot 1 is only ever claimed against
	 * slot 0's home, so without this the two claims do not see each
	 * other.
	 */
	bool try0 = slot0 && tctx->pin_streak >= BABY_PIN_STREAK_NEED;

	/*
	 * Slot 1's own position has to come from one coherent copy. A
	 * raced snapshot leaves the other core unknown, and a slot 0
	 * claim made without it could land on the core slot 1 holds.
	 */
	if (slot1) {
		struct pin_slot_snap s1 = {};

		if (!pin_slot_snap(slot1, &s1))
			try0 = false;
		else
			other = s1.pid ? s1.home_cpu : -1;
	}

	if (try0 && pin_slot_take(slot0, p, tctx, now, busy, other))
		return;

	if (pin_max < 2 || !slot0 || !slot1 ||
	    READ_ONCE(pin_crowd_prev) >= BABY_PIN_CROWD_MAX)
		return;

	{
		struct pin_slot_snap s0 = {};

		if (!pin_slot_snap(slot0, &s0) || !s0.pid ||
		    s0.tgid != (u32)p->tgid ||
		    tctx->pin_streak < BABY_PIN_STREAK_NEED ||
		    busy > BABY_PIN_BUSY_MAX)
			return;
		other = s0.home_cpu;
	}

	pin_slot_take(slot1, p, tctx, now, busy, other);
}

/*
 * Sample a closed 200ms window into the task's duty. Called from the
 * tick right after the burst tracker rolls the window, so the sample
 * is the runtime the task accumulated in the window that just closed;
 * every tick inside a window returns on the stamp. The duty is the
 * same 3:1 EWMA the wake rate uses, rounded up so a steady 65% reads
 * the promotion bar exactly.
 */
__hidden __noinline void pin_account(struct task_struct *p,
				     struct task_ctx *tctx, u64 now)
{
	struct pin_slot *slot;
	struct pin_slot_snap s0 = {};
	u64 raw, win;
	u32 duty, key = 0;

	if (tctx->pin_window == tctx->start_time)
		return;
	tctx->pin_window = tctx->start_time;

	raw = (tctx->prev_bursts * 1024) / TIME_PERIOD;
	if (raw > 1024)
		raw = 1024;
	duty = tctx->duty_q10 ?
	       (u32)((3 * tctx->duty_q10 + raw + 2) >> 2) : (u32)raw;
	tctx->duty_q10 = duty;
	tctx->pin_streak = duty >= BABY_PIN_PROMOTE1 ?
			   (u8)MIN((u32)tctx->pin_streak + 1, 255) : 0;

	/*
	 * Crowd census, once per window per task. The stamp elects one
	 * roller per census window; every other caller compares against
	 * it and adds to the window the roller opened. A machine whose
	 * tasks hold the promotion bar across the streak is saturated
	 * on its own work, and a pin there costs the tasks it starves
	 * more than it gives the one it holds a core for.
	 */
	win = READ_ONCE(pin_crowd_win);
	if ((s64)(now - win) >= (s64)TIME_PERIOD &&
	    __sync_bool_compare_and_swap(&pin_crowd_win, win, now))
		WRITE_ONCE(pin_crowd_prev,
			   __sync_lock_test_and_set(&pin_crowd_cur, 0));

	if (duty >= BABY_PIN_PROMOTE1 &&
	    tctx->pin_streak >= BABY_PIN_STREAK_NEED)
		__sync_fetch_and_add(&pin_crowd_cur, 1);

	/*
	 * The owner refreshes its slot, or gives it back once its duty
	 * falls under the release bar. A duty of zero releases at once:
	 * a task that has stopped using its window must not keep the
	 * core, and the first sample of a task with no history is the
	 * raw window rather than a blend, so the test binds from the
	 * first window on.
	 */
	slot = pin_slot_get(&key);
	if (!slot || READ_ONCE(slot->pid) != (u32)p->pid) {
		key = 1;
		slot = pin_slot_get(&key);
		if (!slot || READ_ONCE(slot->pid) != (u32)p->pid)
			slot = NULL;
	}
	if (slot) {
		/*
		 * Slot 1 is reserved for a second thread of slot 0's
		 * process. When slot 0 changes hands to another process,
		 * or its home lands on slot 1's core, the pair no longer
		 * describes two cores of one game, so the second slot's
		 * owner gives it back at its next window instead of
		 * holding a core for a pair that no longer exists.
		 */
		bool pair_lost = false;
		bool crowded, slot1_busy;
		s32 cur_home, old_home, old_sib;
		bool bad_aff;

		if (key == 1) {
			u32 zero = 0;
			struct pin_slot *slot0 = pin_slot_get(&zero);

			if (slot0 && pin_slot_snap(slot0, &s0))
				pair_lost = s0.pid &&
					(s0.tgid != (u32)p->tgid ||
					 (s0.home_cpu >= 0 &&
					  (u32)s0.home_cpu < nr_cpu_ids &&
					  topo_core[(u32)s0.home_cpu &
						    (BABY_MAX_CPUS - 1)] ==
					  READ_ONCE(slot->core_id)));
		}

		/*
		 * The two release reasons that come from the machine
		 * rather than from this task: a census window at or above
		 * the crowd bar, and a machine whose busy share passed
		 * the release bar while the slot was held. Both take only
		 * slot 1. Slot 0's owner is the game, and a crowded
		 * machine is where it needs its core the most. Both are
		 * read before the lock: a slot released on either is
		 * released through the same clean path as a duty release,
		 * and the predicates are a sample, so a stale read costs
		 * one window at most.
		 */
		crowded = key == 1 &&
			  READ_ONCE(pin_crowd_prev) >= BABY_PIN_CROWD_MAX;
		slot1_busy = key == 1 &&
			     pin_busy_sample(now) > BABY_PIN_BUSY_REL;

		if (!pin_slot_lock(slot))
			return;
		if (READ_ONCE(slot->pid) != (u32)p->pid) {
			pin_slot_unlock(slot);
			return;
		}

		cur_home = slot->home_cpu;
		bad_aff = cur_home < 0 || (u32)cur_home >= nr_cpu_ids ||
			  !bpf_cpumask_test_cpu(cur_home, p->cpus_ptr);

		if (duty < BABY_PIN_RELEASE0 || pair_lost || bad_aff ||
		    crowded || slot1_busy) {
			old_home = cur_home;
			old_sib = slot->sib_cpu;
			WRITE_ONCE(slot->pid, 0);
			pin_slot_unlock(slot);

			pin_mask_rebuild();
			pin_kick_if_valid(old_home, old_sib);
		} else {
			WRITE_ONCE(slot->duty_q10, duty);
			WRITE_ONCE(slot->last_seen_ns, now);
			WRITE_ONCE(slot->active_until, now + pin_grace_ns);
			pin_slot_unlock(slot);
		}
		return;
	}

	/*
	 * The first sample of a task carries no history: the raw window
	 * is its duty, so a thread that spent the window on the CPU
	 * qualifies at once and one that did not cannot.
	 *
	 * A busy thread is as likely a compiler or an encoder as a game,
	 * and only the game loses frames to a shared core, so the claim
	 * waits for userspace to find that the process has a GPU open. The
	 * default profile, which was not told that there is a game, also
	 * wants the thread to wake like a frame thread.
	 */
	if (duty < BABY_PIN_PROMOTE0 || (!plain && !is_lat_cri(tctx)))
		return;
	if (READ_ONCE(pin_game_tgid) != (u32)p->tgid) {
		if (tctx->pin_streak >= BABY_PIN_STREAK_NEED)
			pin_ask_record((u32)p->tgid);
		return;
	}
	pin_try_promote(p, tctx, now);
}

/*
 * Whether @cpu is the home of @p's active slot.
 */
__hidden __noinline bool pin_owns_cpu(s32 cpu, const struct task_struct *p)
{
	struct pin_slot *slot;
	u32 key = 0;

	if (cpu < 0)
		return false;

	slot = pin_slot_get(&key);
	if (slot && READ_ONCE(slot->pid) == (u32)p->pid &&
	    READ_ONCE(slot->home_cpu) == cpu)
		return true;

	key = 1;
	slot = pin_slot_get(&key);
	if (slot && READ_ONCE(slot->pid) == (u32)p->pid &&
	    READ_ONCE(slot->home_cpu) == cpu)
		return true;
	return false;
}

/*
 * Whether @cpu must be kept for a pinned thread: it is a slot's home or
 * SMT sibling and the slot's owner either stamped it inside the grace
 * window or is running on the home CPU right now.
 */
__hidden __noinline bool is_cpu_shielded(s32 cpu, u64 now)
{
	struct task_struct *curr;
	struct pin_slot *slot;
	s32 home;
	u32 key = 0;

	if (cpu < 0 || (u32)cpu >= nr_cpu_ids)
		return false;
	/*
	 * The byte array names every CPU some live slot owns, so a zero
	 * answers here without touching the map. It is the same fact the
	 * two tests below re-derive, which is what makes the shortcut
	 * sound.
	 */
	if (!pin_shield_cpu[(u32)cpu & (BABY_MAX_CPUS - 1)])
		return false;

	slot = pin_slot_get(&key);
	if (slot && READ_ONCE(slot->pid) &&
	    (READ_ONCE(slot->home_cpu) == cpu ||
	     READ_ONCE(slot->sib_cpu) == cpu)) {
		if ((s64)(now - READ_ONCE(slot->active_until)) <= 0)
			return true;
		/*
		 * The home is bounds-checked before it reaches the helper:
		 * the fields are read one at a time, so a slot that changed
		 * hands between two of them can pair a live pid with a home
		 * the previous owner wrote, and an out-of-range CPU there
		 * would make the kernel abort the scheduler.
		 */
		home = READ_ONCE(slot->home_cpu);
		if ((u32)home < nr_cpu_ids) {
			curr = __COMPAT_scx_bpf_cpu_curr(home);
			if (curr && (u32)curr->pid == READ_ONCE(slot->pid))
				return true;
		}
	}

	key = 1;
	slot = pin_slot_get(&key);
	if (slot && READ_ONCE(slot->pid) &&
	    (READ_ONCE(slot->home_cpu) == cpu ||
	     READ_ONCE(slot->sib_cpu) == cpu)) {
		if ((s64)(now - READ_ONCE(slot->active_until)) <= 0)
			return true;
		home = READ_ONCE(slot->home_cpu);
		if ((u32)home < nr_cpu_ids) {
			curr = __COMPAT_scx_bpf_cpu_curr(home);
			if (curr && (u32)curr->pid == READ_ONCE(slot->pid))
				return true;
		}
	}
	return false;
}

/*
 * Whether @pid owns either slot. The preempt path uses it to leave
 * another pinned thread alone: two pinned threads must not evict each
 * other, or the pair ping-pongs its two cores.
 */
static __noinline bool pin_pid_active(u32 pid)
{
	struct pin_slot *slot;
	u32 key = 0;

	if (!pid)
		return false;

	slot = pin_slot_get(&key);
	if (slot && READ_ONCE(slot->pid) == pid)
		return true;
	key = 1;
	slot = pin_slot_get(&key);
	return slot && READ_ONCE(slot->pid) == pid;
}

/*
 * Park @p in one of @cpu's two seats. The full scheduler orders its
 * seats by deadline and counts what they hold, and a queue takes either
 * ordered or unordered insertions, never both. Plain mode leaves the
 * seats to the pin and fills them in arrival order.
 */
static __always_inline void pin_seat_insert(struct task_struct *p,
					    struct task_ctx *tctx, u32 lane,
					    s32 cpu, u64 slice, u64 enq_flags,
					    u64 now)
{
	u32 idx = (u32)cpu & (BABY_MAX_CPUS - 1);
	u64 dsq = lane ? fl_cpu2dsq(cpu) : cpu2dsq(cpu);

	/*
	 * The seat's rescue clock is seeded before the insert: a zero
	 * clock is unrescuable, and the timer must never pair an old
	 * clock with a fresh arrival.
	 */
	if (!scx_bpf_dsq_nr_queued(dsq))
		WRITE_ONCE(seat_service_at[lane & 1][idx], now);

	if (plain) {
		scx_bpf_dsq_insert(p, dsq, slice, enq_flags);
		return;
	}
	baby_insert_vtime(p, tctx, dsq, slice, tctx->deadline, enq_flags,
			  baby_tag(0, lane & 1, idx));
	WRITE_ONCE(seat_used[lane & 1][idx], 1);
}

/*
 * Place a pinned arrival on its home CPU, ahead of every shared queue:
 * an idle home takes it directly, a home that runs a cuttable task is
 * preempted, and anything else parks in the home's own seat, whose
 * dispatch drains it first. The slot is stamped here so a burst of
 * arrivals keeps the grace window open without the tick.
 */
__hidden __noinline bool pin_enqueue_pinned(struct task_struct *p,
					    struct task_ctx *tctx,
					    u64 enq_flags, u64 now)
{
	struct task_struct *curr;
	struct pin_slot *slot;
	bool is_running = scx_bpf_task_running(p);
	bool cuttable;
	u64 slice = task_slice(tctx);
	u32 key = 0, pid = (u32)p->pid;
	s32 home;

	slot = pin_slot_find(pid, &key);
	if (!slot)
		return false;

	/*
	 * A home the task's affinity no longer allows is not a
	 * placement: fall back to the shared queue and let the next
	 * window drop the slot.
	 */
	home = READ_ONCE(slot->home_cpu);
	if (home < 0 || (u32)home >= nr_cpu_ids ||
	    !bpf_cpumask_test_cpu(home, p->cpus_ptr))
		return false;

	WRITE_ONCE(slot->active_until, now + pin_grace_ns);
	__sync_fetch_and_add(&slot->nr_enq, 1);

	if (!is_running && !__COMPAT_is_enq_cpu_selected(enq_flags) &&
	    scx_bpf_test_and_clear_cpu_idle(home)) {
		scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL_ON | home, slice,
				   enq_flags);
		scx_bpf_kick_cpu(home, SCX_KICK_IDLE);
		return true;
	}

	curr = __COMPAT_scx_bpf_cpu_curr(home);
	cuttable = curr && curr != p && !(curr->flags & PF_IDLE) &&
		   !is_pcpu_task(curr) && !pin_pid_active((u32)curr->pid);
	if (cuttable && !scx_bpf_dsq_nr_queued(SCX_DSQ_LOCAL_ON | home)) {
		scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL_ON | home, slice,
				   enq_flags | SCX_ENQ_PREEMPT);
		return true;
	}

	/*
	 * The home runs a task this arrival must not displace (a pcpu
	 * task, a peer pin, or nothing cuttable), so it parks in the
	 * home's own seat and the kick is idle.
	 */
	pin_seat_insert(p, tctx, 1, home, slice, enq_flags, now);
	scx_bpf_kick_cpu(home, cuttable ? SCX_KICK_PREEMPT : SCX_KICK_IDLE);
	return true;
}

/*
 * Whether every CPU @p may run on is inside the shield. The byte array
 * is the shield's authoritative record, so this predicate and the
 * per-CPU test in is_cpu_shielded() can never disagree. The affinity
 * width is a fast reject: a task allowed on more CPUs than the shield
 * covers always has one outside it.
 */
__hidden __noinline bool pin_wholly_shielded(const struct task_struct *p)
{
	u32 shielded = READ_ONCE(pin_shield_n);
	bool outside = false;
	s32 cpu;

	if (!shielded)
		return false;
	if ((u32)p->nr_cpus_allowed > shielded)
		return false;

	bpf_for(cpu, 0, nr_cpu_ids) {
		if (bpf_cpumask_test_cpu(cpu, p->cpus_ptr) &&
		    !pin_shield_cpu[(u32)cpu & (BABY_MAX_CPUS - 1)]) {
			outside = true;
			break;
		}
	}
	return !outside;
}

/*
 * The stranded-arrival safety valve. Dispatch withholds the node queue
 * on a shielded CPU, so a task whose whole affinity lies inside the
 * shield can never be served from there: every CPU it is allowed on
 * refuses the queue, and no other CPU may run it. A single-CPU task is
 * the common case (a pinned kthread, or an engine thread the launcher
 * bound to one CPU), but a two-CPU affinity covering one pin's home and
 * sibling is just as stuck, and it would wait until the watchdog
 * unloaded the scheduler.
 *
 * Park such a task in the seat of one of its own allowed CPUs instead:
 * every shielded CPU drains its two seats before it looks at the node
 * queue, so that is the one queue which always reaches it.
 */
__hidden __noinline bool pin_stranded_enqueue(struct task_struct *p,
					      struct task_ctx *tctx,
					      u64 enq_flags, u64 now)
{
	s32 only;

	if (!pin_wholly_shielded(p))
		return false;

	only = scx_bpf_task_cpu(p);
	if (!bpf_cpumask_test_cpu(only, p->cpus_ptr))
		only = (s32)bpf_cpumask_first(p->cpus_ptr);
	if ((u32)only >= nr_cpu_ids)
		return false;

	pin_seat_insert(p, tctx, 0, only, task_slice(tctx), enq_flags, now);
	scx_bpf_kick_cpu(only, SCX_KICK_IDLE);
	return true;
}

/*
 * The wake path of a pinned thread: home if it is idle, and the home
 * as the placement either way. A busy home is left untouched here; the
 * enqueue that follows decides between the direct preempt and the
 * home's seat, and the selector never spreads a pinned thread off its
 * core in the meantime.
 */
__hidden __noinline bool pin_select_pinned(struct task_struct *p,
					   struct task_ctx *tctx,
					   u64 now, s32 *out_cpu)
{
	struct pin_slot *slot;
	u32 key = 0, pid = (u32)p->pid;
	s32 home;

	slot = pin_slot_find(pid, &key);
	if (!slot)
		return false;

	home = READ_ONCE(slot->home_cpu);
	if (home < 0 || (u32)home >= nr_cpu_ids ||
	    !bpf_cpumask_test_cpu(home, p->cpus_ptr))
		return false;

	WRITE_ONCE(slot->active_until, now + pin_grace_ns);

	if (scx_bpf_test_and_clear_cpu_idle(home)) {
		scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, task_slice(tctx), 0);
		if (stats_enabled)
			__sync_fetch_and_add(&nr_direct_dispatches, 1);
	}
	*out_cpu = home;
	return true;
}

/*
 * The wake selector while a shield is up: the kernel selector runs on
 * the pin worker mask and a pick is dispatched straight to its idle
 * CPU. Anything else returns -1, so the caller keeps the warm seat or
 * steps forward to the nearest unshielded CPU.
 */
__hidden __noinline s32 pin_select_cpu_and(struct task_struct *p, s32 prev_cpu,
					   u64 wake_flags)
{
	struct bpf_cpumask *mask = pin_worker_cpumask;
	struct task_ctx *tctx;
	s32 cpu = -1;

	/*
	 * Older kernels lack the helper. The branch has to fold to this
	 * return, or the unresolved call fails the whole load: --game
	 * arms the pin by default, so the call site is live.
	 */
	if (!__COMPAT_HAS_scx_bpf_select_cpu_and)
		return -1;

	if (mask && !bpf_cpumask_empty(cast_mask(mask)))
		cpu = scx_bpf_select_cpu_and(p, prev_cpu, wake_flags,
					     cast_mask(mask), 0);
	if (cpu >= 0) {
		tctx = try_lookup_task_ctx(p);
		if (stats_enabled)
			__sync_fetch_and_add(
				&nr_wake_land[cpu_dist(prev_cpu, cpu)], 1);
		scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL,
				   tctx ? task_slice(tctx) : deadline_ns, 0);
		if (stats_enabled)
			__sync_fetch_and_add(&nr_direct_dispatches, 1);
		return cpu;
	}
	return -1;
}

/*
 * The first CPU after @prev_cpu that @p may run on and that no shield
 * holds. Only a wake whose previous CPU the shield owns needs this: the
 * warm seat is gone, so stepping forward finds the nearest usable CPU
 * without the CPU-0 restart that would throw the locality away.
 */
__hidden __noinline s32 pin_next_unshielded(struct task_struct *p,
					    s32 prev_cpu, u64 now)
{
	u32 nr = (u32)nr_cpu_ids;
	u32 i;

	if (!nr)
		return -1;

	bpf_for(i, 0, nr_cpu_ids) {
		s32 cpu = (s32)(((u32)prev_cpu + 1 + i) % nr);

		/*
		 * An absent CPU carries no topology entry and no run
		 * queue: stepping onto one would name a CPU that cannot
		 * run the task this walk is looking for.
		 */
		if (topo_core[(u32)cpu & (BABY_MAX_CPUS - 1)] &&
		    bpf_cpumask_test_cpu(cpu, p->cpus_ptr) &&
		    !is_cpu_shielded(cpu, now))
			return cpu;
	}
	return -1;
}

/*
 * Release one slot whose owner has not refreshed it, and hand the CPUs
 * it held back through @old_home and @old_sib. The pid and the stamp
 * are read once unlocked as a cheap pre-test and again under the claim,
 * so a refresh that landed in between keeps the slot: only the copy
 * taken with seq odd is authoritative.
 */
static __noinline bool pin_release_one_stale(u32 key, u64 now, s32 *old_home,
					     s32 *old_sib)
{
	struct pin_slot *slot;
	bool released = false;
	u32 pid;
	u64 seen;

	slot = pin_slot_get(&key);
	if (!slot)
		return false;

	pid = READ_ONCE(slot->pid);
	seen = READ_ONCE(slot->last_seen_ns);
	if (!pid || (s64)(now - seen) <= (s64)BABY_PIN_STALE_NS)
		return false;

	if (!pin_slot_lock(slot))
		return false;

	pid = READ_ONCE(slot->pid);
	seen = READ_ONCE(slot->last_seen_ns);
	if (pid && (s64)(now - seen) > (s64)BABY_PIN_STALE_NS) {
		*old_home = READ_ONCE(slot->home_cpu);
		*old_sib = READ_ONCE(slot->sib_cpu);
		WRITE_ONCE(slot->pid, 0);
		released = true;
	}

	pin_slot_unlock(slot);
	return released;
}

/*
 * Release a slot whose owner has not refreshed it for the stale window.
 * Nothing else does: a slot is given back by its own owner at a window
 * roll, and taken over only by a task that reaches the promotion bar.
 * When a game exits or a thread blocks for good, neither happens, so the
 * claim would outlive its process and keep the home and sibling out of
 * the wake selector's mask; a reused pid would also inherit the claim,
 * because the pid is the claim word. The rescue timer is the one path
 * that runs while the machine is too quiet to promote anything, which
 * makes it the right place for this.
 */
__hidden __noinline bool pin_release_stale(u64 now)
{
	s32 old_home0 = -1, old_sib0 = -1, old_home1 = -1, old_sib1 = -1;
	bool released = false;

	released |= pin_release_one_stale(0, now, &old_home0, &old_sib0);
	released |= pin_release_one_stale(1, now, &old_home1, &old_sib1);

	if (!released)
		return false;

	/*
	 * Rebuild first, then wake: the CPU has to be woken with the
	 * record already naming it as free, or its dispatch reads the old
	 * shield and declines the seat it just gave up.
	 */
	pin_mask_rebuild();
	pin_kick_if_valid(old_home0, old_sib0);
	pin_kick_if_valid(old_home1, old_sib1);
	return true;
}

/*
 * Whether either slot has an owner. The rescue timer uses it to decide
 * whether a rebuild is worth its cost: the count alone cannot answer
 * this, because a lost rebuild is exactly the case where the record says
 * zero while a slot is live.
 */
__hidden __noinline bool pin_slot_live(void)
{
	struct pin_slot *slot;
	u32 key = 0;

	slot = pin_slot_get(&key);
	if (slot && READ_ONCE(slot->pid))
		return true;

	key = 1;
	slot = pin_slot_get(&key);
	return slot && READ_ONCE(slot->pid);
}
