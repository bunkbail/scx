// SPDX-License-Identifier: GPL-2.0
//
// Core-tier classification. Decides which CPUs are big cores, which are
// little ones and which low-power islands stay out of both tiers. The
// decision is pure over its inputs so the tests can pin every branch;
// init() gathers the inputs from sysfs and applies the result.

/// The classification result for one machine.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CoreClasses {
    pub big: Vec<usize>,
    pub little: Vec<usize>,
    pub lp: Vec<usize>,
}

/// Which input decided the classification, for the init log.
#[derive(Debug, PartialEq, Eq)]
pub enum TierSource {
    /// Exact kernel-provided capacities (cpu_capacity) split the tiers.
    Capacity,
    /// Topology core types, corroborated by a real frequency spread.
    CoreType,
    /// No usable split: one tier came out empty and every hybrid gate
    /// is statically false.
    NoSplit,
}

/// Classify the CPUs of a machine.
///
/// The capacity branch needs the kernel's own per-CPU capacity
/// (cpu_capacity): the tiers split when the weakest CPU falls below 85
/// percent of the strongest, and the big set is the top band at or
/// above that bar. An exact top-capacity match would leave the normal
/// P-cores of an ITMT part (980 against a favored 1024) in the little
/// tier.
///
/// The core-type fallback exists for platforms whose sysfs does not
/// expose capacities. It keeps a split the topology claims only when
/// the clocks corroborate it under a 85 percent bar: the slowest big
/// core against the fastest little one. That pair, rather than the
/// extremes of the whole machine, is what makes one slow big core
/// refute the split instead of letting a fast sibling carry it, while an
/// LP island in the clocks corroborates only when the slowest big core
/// is strictly faster than the fastest little one. The corroboration
/// is the fake-tier guard: amd_pstate preferred-core rankings spread
/// more than 30 percent across architecturally identical Zen cores,
/// which passes scx_utils's 1.3x big/little heuristic and would
/// otherwise engage the hybrid gates with fake tiers - stacking light
/// wakes on lower-ranked same-speed cores and hiding the preferred
/// cores behind the heavy pin. Frequency spread on those parts is
/// under 8 percent, so the guard rejects them; real hybrids separate P
/// from E clocks by 20 percent or more and pass.
///
/// The LP split needs one predicate per input, because a frequency
/// does not scale with capacity and the capacity bounds cannot be
/// reused on clocks. Given capacities, an island is below half of the
/// little tier's top and below a third of the machine's top: the first
/// bound is the old low-power-island test, the second keeps a real
/// three-tier ARM little core (around 37 percent of the Prime clock)
/// out of the LP set while an Intel LP-E island (around 32 percent)
/// stays in it. Given clocks, an island is below 70 percent of the
/// little tier's top clock: an LP-E at 2.5GHz is 57 percent of a
/// 4.4GHz E core (the little tier's top clock) and stays in the LP
/// set, while an E core stays above 70 percent of that same clock and
/// stays in `little`.
///
/// On a machine without a usable split every non-LP CPU is published as
/// a big core, and an LP island stays separate in `lp`; a topology that
/// claims nothing but little cores publishes those as little ones
/// instead. Either way one tier is empty and the hybrid gates are
/// statically false.
pub fn classify(
    ids: &[usize],
    capacity: &impl Fn(usize) -> Option<u32>,
    is_big_core_type: &impl Fn(usize) -> Option<bool>,
    max_freq: &impl Fn(usize) -> Option<u32>,
) -> (CoreClasses, TierSource) {
    let capacities: Vec<Option<u32>> = ids.iter().map(|id| capacity(*id)).collect();
    let caps: Vec<u32> = capacities.iter().flatten().copied().collect();
    if let (Some(lo), Some(hi)) = (caps.iter().min(), caps.iter().max())
        && lo * 100 < hi * 85
    {
        let max_cap = *hi;
        let big: Vec<usize> = ids
            .iter()
            .zip(&capacities)
            .filter(|(_, cap)| {
                matches!(**cap, Some(c) if u64::from(c) * 100 >= u64::from(max_cap) * 85)
            })
            .map(|(id, _)| *id)
            .collect();
        let rest: Vec<usize> = ids.iter().filter(|id| !big.contains(id)).copied().collect();
        let (little, lp) = split_lps(&rest, capacity, |c, top| {
            u64::from(c) * 2 < u64::from(top) && u64::from(c) * 3 < u64::from(max_cap)
        });
        return (CoreClasses { big, little, lp }, TierSource::Capacity);
    }

    let big: Vec<usize> = ids
        .iter()
        .filter(|id| is_big_core_type(**id) == Some(true))
        .copied()
        .collect();
    let rest: Vec<usize> = ids
        .iter()
        .filter(|id| is_big_core_type(**id) != Some(true))
        .copied()
        .collect();

    let max_freq_cap = ids.iter().filter_map(|id| max_freq(*id)).max().unwrap_or(0);
    let (little, lp) = if max_freq_cap > 0 {
        split_lps(&rest, max_freq, |c, top| {
            u64::from(c) * 10 < u64::from(top) * 7
        })
    } else {
        split_lps(&rest, capacity, |_, _| false)
    };

    if big.is_empty() || little.is_empty() {
        return (CoreClasses { big, little, lp }, TierSource::NoSplit);
    }

    // The real spread across the claimed tiers: the slowest big core
    // against the fastest little one. Extreme-of-pair, not
    // extremes-of-machine: one big core no faster than the little tier
    // has to refute the split, and a fast sibling must not mask it.
    let big_freq = big.iter().filter_map(|id| max_freq(*id)).min();
    let little_freq = little.iter().filter_map(|id| max_freq(*id)).max();
    let corroborated = matches!(
        (big_freq, little_freq),
        (Some(b), Some(l))
            if u64::from(l) * 100 < u64::from(b) * 85 || (!lp.is_empty() && b > l)
    );
    if !corroborated {
        // A core-type split the clocks do not show is a ranking
        // artifact, not a hardware tier: refuse it and run homogeneous.
        // An LP island is never folded into the one tier, so the mask
        // the LP arms read keeps it out.
        return (
            CoreClasses {
                big: ids.iter().filter(|id| !lp.contains(id)).copied().collect(),
                little: Vec::new(),
                lp,
            },
            TierSource::NoSplit,
        );
    }

    (CoreClasses { big, little, lp }, TierSource::CoreType)
}

/// Cores far below the little tier - the L3-less low-power islands on
/// hybrid parts - stay out of the little set: that set is the tier the
/// queue work waits in, and a worker pulled onto an LP core runs at a
/// fraction of the little cores' speed with no last-level cache, which
/// stretches every batch of a batch-parallel workload to its slowest
/// worker. They are not lost to scheduling: the kernel's placement and
/// the direct-dispatch scan still run work there when nothing else
/// fits. Only the tier assignment skips them.
///
/// `is_lp` carries the test for the input in hand: the dual capacity
/// bound over capacities, the 70 percent clock bar over frequencies,
/// and nothing at all when neither input exists.
fn split_lps(
    rest: &[usize],
    cap: &impl Fn(usize) -> Option<u32>,
    is_lp: impl Fn(u32, u32) -> bool,
) -> (Vec<usize>, Vec<usize>) {
    let little_cap = rest.iter().filter_map(|id| cap(*id)).max();
    let mut little = Vec::new();
    let mut lp = Vec::new();
    for id in rest {
        match (cap(*id), little_cap) {
            (Some(c), Some(top)) if is_lp(c, top) => lp.push(*id),
            _ => little.push(*id),
        }
    }
    (little, lp)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fixture table read by CPU id.
    type Table<T> = Box<dyn Fn(usize) -> Option<T>>;

    /// Build a CPU id list 0..n and closures reading the fixture
    /// tables by id.
    fn fixture(
        caps: Vec<Option<u32>>,
        bigs: Vec<Option<bool>>,
        freqs: Vec<Option<u32>>,
    ) -> (Vec<usize>, Table<u32>, Table<bool>, Table<u32>) {
        (
            (0..caps.len()).collect(),
            Box::new(move |id| caps[id]),
            Box::new(move |id| bigs[id]),
            Box::new(move |id| freqs[id]),
        )
    }

    #[test]
    fn capacity_split_matches_the_hybrid_shape() {
        // Four big cores at the top capacity, eight little ones at
        // 0.771, and two LP islands below half of the little tier.
        let mut caps = vec![Some(1024u32); 4];
        caps.extend(vec![Some(790); 8]);
        caps.extend(vec![Some(256); 2]);
        let (ids, capacity, is_big, max_freq) = fixture(caps, vec![], vec![]);
        let (classes, source) = classify(&ids, &capacity, &is_big, &max_freq);
        assert_eq!(source, TierSource::Capacity);
        assert_eq!(classes.big, vec![0, 1, 2, 3]);
        assert_eq!(classes.little, (4..12).collect::<Vec<usize>>());
        assert_eq!(classes.lp, vec![12, 13]);
    }

    #[test]
    fn homogeneous_core_types_publish_no_split() {
        // A homogeneous desktop: no capacity files, every core type big.
        let n = 12;
        let (ids, capacity, is_big, max_freq) =
            fixture(vec![None; n], vec![Some(true); n], vec![Some(5700000); n]);
        let (classes, source) = classify(&ids, &capacity, &is_big, &max_freq);
        assert_eq!(source, TierSource::NoSplit);
        assert_eq!(classes.big, (0..n).collect::<Vec<usize>>());
        assert!(classes.little.is_empty() && classes.lp.is_empty());
    }

    #[test]
    fn uncorroborated_core_type_split_is_refused() {
        // A homogeneous desktop whose amd_pstate preferred-core ranking
        // presents a 1.45x spread across identical cores: it trips the
        // ladder's big/little bar, but the clocks differ by 5 percent,
        // so the fake-tier guard must collapse to one tier.
        let n = 16;
        let mut bigs = vec![Some(true); n];
        bigs[12..16].fill(Some(false));
        let (ids, capacity, is_big, max_freq) =
            fixture(vec![None; n], bigs, vec![Some(5700000); n]);
        let (classes, source) = classify(&ids, &capacity, &is_big, &max_freq);
        assert_eq!(source, TierSource::NoSplit);
        assert_eq!(classes.big, (0..n).collect::<Vec<usize>>());
        assert!(classes.little.is_empty() && classes.lp.is_empty());
    }

    #[test]
    fn corroborated_core_type_split_is_kept() {
        // An older-kernel hybrid without cpu_capacity: the core types
        // split and the clocks back them up (P 5.0GHz, E 3.7GHz).
        let n = 10;
        let mut bigs = vec![Some(true); 4];
        bigs.extend(vec![Some(false); 6]);
        let mut freqs = vec![Some(5000000u32); 4];
        freqs.extend(vec![Some(3700000); 6]);
        let (ids, capacity, is_big, max_freq) = fixture(vec![None; n], bigs, freqs);
        let (classes, source) = classify(&ids, &capacity, &is_big, &max_freq);
        assert_eq!(source, TierSource::CoreType);
        assert_eq!(classes.big, (0..4).collect::<Vec<usize>>());
        assert_eq!(classes.little, (4..10).collect::<Vec<usize>>());
    }

    #[test]
    fn frequency_corroboration_uses_the_same_85_percent_bar() {
        // Exactly 0.85 is no split (the comparison is strict); below
        // the bar by one step is one.
        let n = 4;
        let mut bigs = vec![Some(true); 2];
        bigs.extend(vec![Some(false); 2]);
        let at_bar = vec![
            Some(5000000u32),
            Some(5000000u32),
            Some(4250000),
            Some(4250000),
        ];
        let below = vec![
            Some(5000000u32),
            Some(5000000u32),
            Some(4240000),
            Some(4240000),
        ];
        let (ids, capacity, is_big, max_freq) = fixture(vec![None; n], bigs.clone(), at_bar);
        let (classes, source) = classify(&ids, &capacity, &is_big, &max_freq);
        assert_eq!(source, TierSource::NoSplit);
        assert!(classes.little.is_empty());
        let (ids, capacity, is_big, max_freq) = fixture(vec![None; n], bigs.clone(), below);
        let (classes, source) = classify(&ids, &capacity, &is_big, &max_freq);
        assert_eq!(source, TierSource::CoreType);
        assert_eq!(classes.little, vec![2, 3]);
    }

    #[test]
    fn capacity_bar_is_strict_at_85_percent() {
        // 0.85 of the top capacity exactly: no split, the fallback
        // decides. Just under it: the capacity branch splits.
        let uniform = vec![Some(1000u32), Some(1000), Some(850), Some(850)];
        let (ids, capacity, is_big, max_freq) =
            fixture(uniform, vec![Some(true); 4], vec![Some(5000000); 4]);
        let (classes, source) = classify(&ids, &capacity, &is_big, &max_freq);
        assert_eq!(source, TierSource::NoSplit);
        assert_eq!(classes.big, (0..4).collect::<Vec<usize>>());

        let split = vec![Some(1000u32), Some(1000), Some(849), Some(849)];
        let (ids, capacity, is_big, max_freq) =
            fixture(split, vec![Some(true); 4], vec![Some(5000000); 4]);
        let (classes, source) = classify(&ids, &capacity, &is_big, &max_freq);
        assert_eq!(source, TierSource::Capacity);
        assert_eq!(classes.big, vec![0, 1]);
        assert_eq!(classes.little, vec![2, 3]);
    }

    #[test]
    fn intel_itmt_cores_form_one_big_band() {
        // Favored P-core 1024, normal P-cores 980, E-cores 790, an
        // L3-less LP island below all of them. The 85 percent band
        // keeps both P classes big and leaves the E cores in little.
        let caps = vec![Some(1024u32), Some(980), Some(790), Some(324)];
        let (ids, capacity, is_big, max_freq) =
            fixture(caps, vec![Some(true); 4], vec![Some(5000000); 4]);
        let (classes, source) = classify(&ids, &capacity, &is_big, &max_freq);
        assert_eq!(source, TierSource::Capacity);
        assert_eq!(classes.big, vec![0, 1]);
        assert_eq!(classes.little, vec![2]);
        assert_eq!(classes.lp, vec![3]);
    }

    #[test]
    fn arm_three_tier_keeps_its_little_tier() {
        // Prime 1024, performance 820 (80.08 percent, below the 85
        // percent band), little 380. The middle tier stays little; the
        // dual LP bound keeps the real little tier out of LP.
        let caps = vec![Some(1024u32), Some(820), Some(380)];
        let (ids, capacity, is_big, max_freq) =
            fixture(caps, vec![Some(true); 3], vec![Some(5000000); 3]);
        let (classes, source) = classify(&ids, &capacity, &is_big, &max_freq);
        assert_eq!(source, TierSource::Capacity);
        assert_eq!(classes.big, vec![0]);
        assert_eq!(classes.little, vec![1, 2]);
        assert!(classes.lp.is_empty());

        // A lower middle tier stays little beside the little cores,
        // still out of the LP set by the one-third bound.
        let caps = vec![Some(1024u32), Some(780), Some(380)];
        let (ids, capacity, is_big, max_freq) =
            fixture(caps, vec![Some(true); 3], vec![Some(5000000); 3]);
        let (classes, source) = classify(&ids, &capacity, &is_big, &max_freq);
        assert_eq!(source, TierSource::Capacity);
        assert_eq!(classes.big, vec![0]);
        assert_eq!(classes.little, vec![1, 2]);
        assert!(classes.lp.is_empty());
    }

    #[test]
    fn lp_needs_both_bounds() {
        // Below half of the little tier but not below a third of the
        // machine: a real little core. Below both: an LP island.
        let at = vec![Some(1024u32), Some(800), Some(342), Some(342)];
        let (ids, capacity, is_big, max_freq) =
            fixture(at, vec![Some(true); 4], vec![Some(5000000); 4]);
        let (classes, _) = classify(&ids, &capacity, &is_big, &max_freq);
        assert!(classes.lp.is_empty());
        assert_eq!(classes.little, vec![1, 2, 3]);

        let below = vec![Some(1024u32), Some(800), Some(341), Some(341)];
        let (ids, capacity, is_big, max_freq) =
            fixture(below, vec![Some(true); 4], vec![Some(5000000); 4]);
        let (classes, _) = classify(&ids, &capacity, &is_big, &max_freq);
        assert_eq!(classes.lp, vec![2, 3]);
        assert_eq!(classes.little, vec![1]);
    }

    #[test]
    fn unknown_capacity_cpus_fall_to_the_little_set() {
        // Partial capacity files: the split reads the CPUs that
        // reported, CPUs without a value are not big and land in the
        // little set (the pre-classification behavior, pinned).
        let caps = vec![Some(1024u32), Some(500), None, None];
        let (ids, capacity, is_big, max_freq) =
            fixture(caps, vec![Some(true); 4], vec![Some(5000000); 4]);
        let (classes, source) = classify(&ids, &capacity, &is_big, &max_freq);
        assert_eq!(source, TierSource::Capacity);
        assert_eq!(classes.big, vec![0]);
        assert_eq!(classes.little, vec![1, 2, 3]);
    }

    #[test]
    fn only_little_core_types_publish_no_big_tier() {
        // Whatever the topology claims, one empty tier disables the
        // hybrid gates; here the little set carries everything.
        let n = 4;
        let (ids, capacity, is_big, max_freq) =
            fixture(vec![None; n], vec![Some(false); n], vec![Some(5000000); n]);
        let (classes, source) = classify(&ids, &capacity, &is_big, &max_freq);
        assert_eq!(source, TierSource::NoSplit);
        assert!(classes.big.is_empty());
        assert_eq!(classes.little, (0..n).collect::<Vec<usize>>());
    }

    #[test]
    fn real_host_classification_is_consistent() {
        // The live machine, whatever it is: the sets must partition the
        // CPUs, and when the capacity branch decided, the big set sits
        // in the top capacity band and the LP islands sit below half of
        // the little tier.
        let capacity = |id: usize| {
            std::fs::read_to_string(format!("/sys/devices/system/cpu/cpu{id}/cpu_capacity"))
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
        };
        let topo = scx_utils::Topology::new().expect("topology");
        let ids: Vec<usize> = topo.all_cpus.keys().copied().collect();
        let is_big = |id: usize| {
            topo.all_cpus
                .get(&id)
                .map(|cpu| matches!(cpu.core_type, scx_utils::CoreType::Big { .. }))
        };
        let max_freq = |id: usize| {
            std::fs::read_to_string(format!(
                "/sys/devices/system/cpu/cpu{id}/cpufreq/cpuinfo_max_freq"
            ))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
        };
        let (classes, source) = classify(&ids, &capacity, &is_big, &max_freq);

        let mut seen: Vec<usize> = classes.big.clone();
        seen.extend(&classes.little);
        seen.extend(&classes.lp);
        seen.sort_unstable();
        assert_eq!(seen, ids, "the classes must partition the CPUs");

        let caps_of =
            |set: &[usize]| -> Vec<Option<u32>> { set.iter().map(|id| capacity(*id)).collect() };
        // The exact-capacity invariants only hold when the capacity
        // branch decided; a NoSplit machine publishes one tier and the
        // capacities may vary inside it.
        if source == TierSource::Capacity {
            let max_cap = caps_of(&ids)
                .into_iter()
                .flatten()
                .max()
                .expect("capacity split with no capacity");
            for cap in caps_of(&classes.big) {
                assert!(
                    cap.is_some_and(|c| u64::from(c) * 100 >= u64::from(max_cap) * 85),
                    "big cores sit in the top band"
                );
            }
            let little_cap = caps_of(&classes.little)
                .into_iter()
                .flatten()
                .max()
                .expect("capacity split with an empty little set");
            for cap in caps_of(&classes.lp) {
                assert!(cap.is_some_and(|c| c * 2 < little_cap && c * 3 < max_cap));
            }
        }
    }

    #[test]
    fn arl_h_freq_fallback() {
        // An ARL-H machine without cpu_capacity: P 4.9GHz, E 4.4GHz and
        // an LP-E island at 2.5GHz. The clock bar puts the island in lp
        // and keeps the E cores in little, and the island corroborates
        // the split even though 4.4 against 4.9 is 90 percent and misses
        // the capacity-shaped 85 percent bar.
        let n = 14;
        let mut bigs = vec![Some(true); 4];
        bigs.extend(vec![Some(false); 10]);
        let mut freqs = vec![Some(4_900_000u32); 4];
        freqs.extend(vec![Some(4_400_000); 8]);
        freqs.extend(vec![Some(2_500_000); 2]);
        let (ids, capacity, is_big, max_freq) = fixture(vec![None; n], bigs, freqs);
        let (classes, source) = classify(&ids, &capacity, &is_big, &max_freq);
        assert_eq!(source, TierSource::CoreType);
        assert_eq!(classes.big, (0..4).collect::<Vec<usize>>());
        assert_eq!(classes.little, (4..12).collect::<Vec<usize>>());
        assert_eq!(classes.lp, vec![12, 13]);
    }

    #[test]
    fn mtl_freq_fallback() {
        // MTL: P 4.8GHz, E 3.8GHz, LP-E 2.5GHz. The island is 66 percent
        // of the E clock, under the 70 percent bar, and the E cores stay
        // in little.
        let n = 14;
        let mut bigs = vec![Some(true); 4];
        bigs.extend(vec![Some(false); 10]);
        let mut freqs = vec![Some(4_800_000u32); 4];
        freqs.extend(vec![Some(3_800_000); 8]);
        freqs.extend(vec![Some(2_500_000); 2]);
        let (ids, capacity, is_big, max_freq) = fixture(vec![None; n], bigs, freqs);
        let (classes, source) = classify(&ids, &capacity, &is_big, &max_freq);
        assert_eq!(source, TierSource::CoreType);
        assert_eq!(classes.little, (4..12).collect::<Vec<usize>>());
        assert_eq!(classes.lp, vec![12, 13]);
    }

    #[test]
    fn slow_big_member_is_uncorroborated() {
        // One big core no faster than the little tier: 4.2GHz against
        // 4.0GHz is 95 percent, so the pair refutes the split even
        // though the machine's 5.0GHz sibling spans 20 percent. The old
        // min-over-everything rule accepted this machine.
        let n = 4;
        let mut bigs = vec![Some(true); 2];
        bigs.extend(vec![Some(false); 2]);
        let freqs = vec![
            Some(5_000_000u32),
            Some(4_200_000),
            Some(4_000_000),
            Some(4_000_000),
        ];
        let (ids, capacity, is_big, max_freq) = fixture(vec![None; n], bigs, freqs);
        let (classes, source) = classify(&ids, &capacity, &is_big, &max_freq);
        assert_eq!(source, TierSource::NoSplit);
        assert_eq!(classes.big, (0..n).collect::<Vec<usize>>());
        assert!(classes.little.is_empty() && classes.lp.is_empty());
    }

    #[test]
    fn equal_clocks_with_an_lp_island_collapse_to_one_tier() {
        // Two big and two little cores all at 4.4GHz, plus a 2.5GHz LP
        // island. The pair does not clear the 85 percent bar (it is 100
        // percent), and the LP set can no longer carry the split on its
        // own because the big side is no faster than the little side.
        // The uncorroborated branch must fold big + little into one
        // tier and keep the island out of it.
        let n = 5;
        let mut bigs = vec![Some(true); 2];
        bigs.extend(vec![Some(false); 3]);
        let freqs = vec![
            Some(4_400_000u32),
            Some(4_400_000),
            Some(4_400_000),
            Some(4_400_000),
            Some(2_500_000),
        ];
        let (ids, capacity, is_big, max_freq) = fixture(vec![None; n], bigs, freqs);
        let (classes, source) = classify(&ids, &capacity, &is_big, &max_freq);
        assert_eq!(source, TierSource::NoSplit);
        assert_eq!(classes.big, vec![0, 1, 2, 3]);
        assert!(classes.little.is_empty());
        assert_eq!(classes.lp, vec![4]);
    }

    #[test]
    fn hybrid_smt_keeps_a_pair_in_one_tier() {
        // A 12900K shape: eight P cores with SMT (sixteen threads at the
        // top capacity) and eight E cores below them. Threads of one
        // core share its capacity, so no split may separate a pair.
        let mut caps = vec![Some(1024u32); 16];
        caps.extend(vec![Some(790); 8]);
        let (ids, capacity, is_big, max_freq) = fixture(caps, vec![], vec![]);
        let (classes, source) = classify(&ids, &capacity, &is_big, &max_freq);
        assert_eq!(source, TierSource::Capacity);
        assert_eq!(classes.big, (0..16).collect::<Vec<usize>>());
        assert_eq!(classes.little, (16..24).collect::<Vec<usize>>());
        assert!(classes.lp.is_empty());
    }

    #[test]
    fn sparse_offline_ids_keep_their_own_ids() {
        // A nosmt or hotplugged machine presents a sparse id list. The
        // sets must carry the real ids, never a dense 0..n rewrite, or
        // the core-class test_run below writes the wrong masks.
        let ids = vec![0usize, 2, 4, 6, 8, 10];
        let caps = [
            Some(1024u32),
            Some(1024),
            Some(790),
            Some(790),
            Some(256),
            Some(256),
        ];
        let capacity = |id: usize| caps[id / 2];
        let is_big = |_: usize| -> Option<bool> { None };
        let max_freq = |_: usize| -> Option<u32> { None };
        let (classes, source) = classify(&ids, &capacity, &is_big, &max_freq);
        assert_eq!(source, TierSource::Capacity);
        assert_eq!(classes.big, vec![0, 2]);
        assert_eq!(classes.little, vec![4, 6]);
        assert_eq!(classes.lp, vec![8, 10]);
    }

    #[test]
    fn x3d_cache_clock_spread_is_not_a_tier_split() {
        // A 7950X3D presents two CCDs of identical cores: the 3D-cache
        // CCD caps at 5.25GHz beside a 5.70GHz sibling, 92 percent,
        // above the 85 percent bar. Even when the topology claims a
        // split, the clocks refute it and the machine runs one tier.
        let n = 16;
        let mut bigs = vec![Some(true); 8];
        bigs.extend(vec![Some(false); 8]);
        let mut freqs = vec![Some(5_250_000u32); 8];
        freqs.extend(vec![Some(5_700_000); 8]);
        let (ids, capacity, is_big, max_freq) = fixture(vec![None; n], bigs, freqs);
        let (classes, source) = classify(&ids, &capacity, &is_big, &max_freq);
        assert_eq!(source, TierSource::NoSplit);
        assert_eq!(classes.big, (0..n).collect::<Vec<usize>>());
        assert!(classes.little.is_empty() && classes.lp.is_empty());
    }
}
