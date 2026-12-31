// SPDX-License-Identifier: GPL-2.0
//
// This software may be used and distributed according to the terms of the
// GNU General Public License version 2.

//! Test-only mirrors of the class model in src/bpf/class.bpf.c.
//!
//! The BPF side cannot be unit tested from userspace, so these pin the
//! arithmetic the class bars depend on. The window, the bars and the
//! demotion point are read from bpf_intf, so the mirror cannot agree with
//! itself while disagreeing with the constants the BPF object was built
//! with.

use crate::Mode;
use crate::Opts;
use crate::consts_FOREGROUND_WAKE_FREQ;
use crate::consts_LAT_CRI_WAKE_FREQ;
use crate::consts_TIME_PERIOD;
use crate::consts_WAKE_SANE_MIN;
use crate::consts_WAKELESS_DEMOTE_NS;
use clap::Parser;

/// One millisecond of runtime, the step the demotion test walks in.
const RUN_NS: u64 = 1_000_000;

/// One millisecond in nanoseconds, for the sleep-duration model.
const NS_PER_MS: u64 = 1_000_000;

/// Consecutive slow wakes after which the peak halves. Mirrors
/// SLOW_WAKE_CAP in baby.bpf.h.
const SLOW_WAKE_CAP: u32 = 4;

/// The sleep above which a wake is slow, mirroring SLEEP_SLOW_NS in
/// baby.bpf.h: 50ms, the 20Hz boundary. A 24/30/40/60Hz media or game
/// thread sleeps under it and keeps the class it earned, while a waker
/// down at 10Hz or below has genuinely stopped meeting the cadence. It is
/// also where the rounded-up 3:1 blend turns over: the fixed point of
/// `(3a + raw + 3) >> 2` is 5 for raw 2 and 4 for raw 1, so a sample of 2
/// (a 50ms interval) holds the bar and a sample of 1 (100ms) falls below
/// it.
const SLEEP_SLOW_NS: u64 = 50 * NS_PER_MS;

/// One wake sample: the rate its interval implies, the time the task
/// actually slept, and the interval itself. The rate and the sleep
/// disagree under overcommit, when the wake is queued before the task
/// runs: a 5ms thread delayed 100ms reports a 10Hz interval while it
/// slept 5ms, and the model must age it as the prompt waker it still is.
/// The interval is what decides the pause branch, exactly as `delta`
/// does in class_on_runnable().
#[derive(Clone, Copy)]
struct Sample {
    raw: u64,
    slept_ns: u64,
    delta_ns: u64,
}

impl Sample {
    /// A wake at a steady cadence: the sleep and the interval follow from
    /// the rate. A zero rate is an interval past 100ms, which the sample
    /// cap already floors at zero.
    fn cadence(raw: u64) -> Self {
        let slept_ns = 100 * NS_PER_MS / raw.max(1);

        Self {
            raw,
            slept_ns,
            delta_ns: slept_ns,
        }
    }

    /// A wake whose interval and sleep disagree because the wake was
    /// queued before the task ran.
    fn queued(raw: u64, slept_ns: u64) -> Self {
        let interval = (100 * NS_PER_MS).checked_div(raw).unwrap_or(slept_ns);

        Self {
            raw,
            slept_ns,
            delta_ns: interval,
        }
    }

    /// A pause long enough to restart the average, with the sleep the
    /// stamp reports.
    fn pause(slept_ns: u64) -> Self {
        Self {
            raw: 0,
            slept_ns,
            delta_ns: slept_ns.max(1_000 * NS_PER_MS),
        }
    }

    /// A pause at a wake that ran for most of the interval: the interval
    /// is over a second but the sleep was short, which is the case the
    /// pause branch must not count as slow.
    fn ran_through_pause(slept_ns: u64) -> Self {
        Self {
            raw: 0,
            slept_ns,
            delta_ns: 1_000 * NS_PER_MS,
        }
    }
}

/// Test-only mirror of the wake-rate blend in class_on_runnable(): the
/// 50/50 warmup over the first WAKE_SANE_MIN samples, then the documented
/// 3:1, both rounded up so a rate at the bar does not settle just below
/// it.
fn wake_rate_blend(avg: u64, raw: u64, samples: u32) -> u64 {
    if samples < consts_WAKE_SANE_MIN {
        (avg + raw + 1) >> 1
    } else {
        (3 * avg + raw + 3) >> 2
    }
}

/// Mirror of the peak gate's decay and arm sequence. The pause branch keys
/// on the interval (a second or more) exactly as `delta >= NSEC_PER_SEC`
/// does, and counts the pause as slow unless the stamp says the task slept
/// a short time: a task that ran for most of that second did not sleep,
/// so a pause must not accumulate towards the halving on its own. On the
/// cadence path a sleep longer than SLEEP_SLOW_NS is a slow wake and a
/// short one resets the count, so a prompt waker whose wake was merely
/// queued is not aged as if it had slowed. SLOW_WAKE_CAP consecutive slow
/// wakes halve the hold, anything else ages it one part in 64, and the
/// peak may rise only once the warmup is done.
fn class_peak_after(seq: &[Sample]) -> u32 {
    let mut avg = 0u64;
    let mut samples = 0u32;
    let mut peak = 0u32;
    let mut slow = 0u32;

    for s in seq {
        // A pause restarts the average and keeps both the warmup and the
        // peak. It is one slow wake unless the stamp shows a short sleep.
        if s.delta_ns >= 1_000 * NS_PER_MS {
            avg = 0;
            if peak == 0 {
                samples = 0;
            }
            if s.slept_ns == 0 || s.slept_ns > SLEEP_SLOW_NS {
                if slow < SLOW_WAKE_CAP {
                    slow += 1;
                }
            } else {
                slow = 0;
            }
            if slow >= SLOW_WAKE_CAP {
                peak >>= 1;
            } else {
                peak -= peak >> 6;
            }
            continue;
        }

        avg = wake_rate_blend(avg, s.raw, samples);
        if samples < consts_WAKE_SANE_MIN {
            samples += 1;
        }
        if s.slept_ns > SLEEP_SLOW_NS {
            if slow < SLOW_WAKE_CAP {
                slow += 1;
            }
        } else if s.slept_ns > 0 {
            slow = 0;
        }
        if slow >= SLOW_WAKE_CAP {
            peak >>= 1;
        } else {
            peak -= peak >> 6;
        }
        if samples >= consts_WAKE_SANE_MIN {
            let cand = avg as u32;

            if cand > peak {
                peak = cand;
            }
        }
    }
    peak
}

/// Mirror of the seat-guard arm of update_bursts(): the peak is zeroed
/// once the runtime since the last wake passes the demotion bar. Wakes
/// alone cannot demote a task that stopped waking, so this is the only
/// path that unlatches the class.
fn wakeless_peak(guard: bool, peak: u32, runs: &[u64]) -> u32 {
    let total: u64 = runs.iter().sum();

    if guard && total > consts_WAKELESS_DEMOTE_NS as u64 {
        0
    } else {
        peak
    }
}

#[test]
fn rounded_blend_reaches_the_wake_bar() {
    // 100Hz reaches 10; a 50Hz sample of 5 reaches the class bar of 5. A
    // truncating 3:1 blend has a fixed point at 9 for the 100Hz input, so
    // the round-up matters.
    assert_eq!(
        wake_rate_blend(9, consts_FOREGROUND_WAKE_FREQ as u64, consts_WAKE_SANE_MIN),
        consts_FOREGROUND_WAKE_FREQ as u64
    );
    assert!(class_peak_after(&[Sample::cadence(10); 8]) >= consts_FOREGROUND_WAKE_FREQ);
    assert!(class_peak_after(&[Sample::cadence(5); 8]) >= consts_LAT_CRI_WAKE_FREQ);
}

#[test]
fn the_two_bars_stay_distinct() {
    // The bug this pins: the two bars were both 5, so is_foreground()
    // collapsed into "latency critical with real work" and every
    // 60Hz-class poller earned the fourfold slice. The bars live in
    // intf.h and baby.bpf.h carries static assertions for the
    // relationship; this test pins the consequence: a 60Hz cadence (six
    // wakes per 100ms) clears the latency bar and stays below the
    // foreground bar, a 100Hz cadence clears both.
    let sixty = class_peak_after(&[Sample::cadence(6); 16]);
    assert!(
        sixty >= consts_LAT_CRI_WAKE_FREQ,
        "60Hz must clear the latency bar, got {sixty}"
    );
    assert!(
        sixty < consts_FOREGROUND_WAKE_FREQ,
        "60Hz must not reach the foreground bar, got {sixty}"
    );

    let hundred = class_peak_after(&[Sample::cadence(10); 16]);
    assert!(
        hundred >= consts_FOREGROUND_WAKE_FREQ,
        "100Hz must reach the foreground bar, got {hundred}"
    );
}

#[test]
fn sixty_hz_clears_the_wake_bar() {
    // 60Hz is six wakes per 100ms: above the class bar of 5. The
    // foreground test adds the runtime floor on top of the bar, which
    // this mirror does not model.
    let peak = class_peak_after(&[Sample::cadence(6); 16]);
    assert!(peak >= consts_LAT_CRI_WAKE_FREQ);
}

#[test]
fn one_startup_spike_is_smoothed_out() {
    // One very short interval followed by three slow wakes blends down to
    // 7 by the time the peak can arm; it does not latch the spike.
    let spike = [
        Sample::cadence(100),
        Sample::cadence(0),
        Sample::cadence(0),
        Sample::cadence(0),
    ];

    assert_eq!(class_peak_after(&spike), 7);
}

#[test]
fn media_and_game_cadences_keep_the_class() {
    // A waker that settles at the bar keeps the class: six wakes per
    // 100ms sleeps 16.7ms, well under the 50ms floor, so the hold only
    // ages by 1/64.
    assert!(class_peak_after(&[Sample::cadence(12); 8]) >= consts_LAT_CRI_WAKE_FREQ);
    assert!(class_peak_after(&[Sample::cadence(6); 16]) >= consts_LAT_CRI_WAKE_FREQ);
    // The 50ms floor is what protects the frame-paced range. A 30Hz
    // thread sleeps 33ms and a 40Hz one 25ms, both under it, so both keep
    // a class they earned even though their own sample of 3 or 4 sits
    // below the earn bar of 5: ageing only takes a class away, it never
    // grants one.
    for raw in [3, 4] {
        let mut seq = vec![Sample::cadence(12); 8];

        seq.extend_from_slice(&[Sample::cadence(raw); 16]);
        assert!(
            class_peak_after(&seq) >= consts_LAT_CRI_WAKE_FREQ,
            "{raw} wakes per 100ms must keep the class"
        );
    }
}

#[test]
fn slow_wakers_lose_the_class() {
    // 10Hz sleeps 100ms and 5Hz sleeps 200ms. Both are slow wakes, so
    // SLOW_WAKE_CAP of them in a row halve the hold on every further wake
    // until it is under the bar. The averages settle at 4 and 3, so the
    // rise gate cannot lift the halved hold back over the bar.
    for (raw, slept) in [(1u64, 100_000_000u64), (0, 200_000_000)] {
        let mut seq = vec![Sample::cadence(12); 8];

        seq.extend_from_slice(&[Sample::queued(raw, slept); 16]);
        let peak = class_peak_after(&seq);

        assert!(
            peak < consts_LAT_CRI_WAKE_FREQ,
            "a {slept}ns sleep must lose the class, got {peak}"
        );
    }
}

#[test]
fn queue_delay_does_not_age_the_hold() {
    // The saturated shape: a 5ms thread whose wakes are queued reports a
    // 10Hz interval while it slept 5ms. The sleep is under the 50ms
    // floor, so every wake resets the slow count and the class its
    // cadence earned survives the queue delay.
    let mut queued = vec![Sample::cadence(12); 8];

    queued.extend_from_slice(&[Sample::queued(1, 5_000_000); 16]);
    assert!(
        class_peak_after(&queued) >= consts_LAT_CRI_WAKE_FREQ,
        "queue delay must not age a prompt waker"
    );
    // A real slow sleep ages it, which is what separates a slowed cadence
    // from a queued wake at the same reported interval.
    let mut slept = vec![Sample::cadence(12); 8];

    slept.extend_from_slice(&[Sample::queued(1, 120_000_000); 16]);
    assert!(class_peak_after(&slept) < consts_LAT_CRI_WAKE_FREQ);
}

#[test]
fn pauses_age_the_hold_without_stripping_it_at_once() {
    // A long sleep is one slow wake, not a cadence: a task that earned
    // the class keeps it across a single pause and loses it only once the
    // pauses reach the cap in a row. A pause with no stamp counts as
    // slow: it slept a second or more whatever last_acc_at says.
    for slept in [2_000_000_000u64, 0] {
        let mut seq = vec![Sample::cadence(12); 8];

        seq.push(Sample::pause(slept));
        let peak = class_peak_after(&seq);

        assert!(
            peak >= consts_LAT_CRI_WAKE_FREQ,
            "one pause must not strip the class, got {peak}"
        );
        for _ in 0..4 {
            seq.push(Sample::pause(slept));
        }
        assert!(
            class_peak_after(&seq) < consts_LAT_CRI_WAKE_FREQ,
            "five pauses in a row must strip the class"
        );
    }
}

#[test]
fn a_pause_after_a_short_sleep_is_not_slow() {
    // The pause branch tests the sleep, not the interval. A wake a second
    // after the last one whose stamp says the task slept only 5ms means
    // the task ran for most of that second; it must not accumulate
    // towards the halving, or a long-running task that wakes once a
    // second would lose a class it never stopped deserving.
    let mut seq = vec![Sample::cadence(12); 8];

    for _ in 0..8 {
        seq.push(Sample::ran_through_pause(5_000_000));
    }
    let peak = class_peak_after(&seq);

    assert!(
        peak >= consts_LAT_CRI_WAKE_FREQ,
        "a short sleep inside a long interval must not age the hold, got {peak}"
    );
}

#[test]
fn a_burst_then_hog_loses_the_peak() {
    // One 120Hz burst earns the foreground hold, then the task runs
    // continuously and never wakes again. A run exactly at the demotion
    // bar keeps the credit, the next accounting tick past it drops the
    // peak.
    let peak = class_peak_after(&[Sample::cadence(12); 48]);
    let at_bar = (consts_WAKELESS_DEMOTE_NS as u64 / RUN_NS) as usize;

    assert!(peak >= consts_FOREGROUND_WAKE_FREQ);
    assert_eq!(wakeless_peak(true, peak, &vec![RUN_NS; at_bar]), peak);
    assert_eq!(wakeless_peak(true, peak, &vec![RUN_NS; at_bar + 1]), 0);
}

#[test]
fn wakeless_demotion_is_off_outside_the_guard() {
    // --game and every plain variant read the seat guard as !plain, which
    // is false there, so the verifier prunes the demotion branch and their
    // behaviour is unchanged no matter how long a task runs without waking.
    for args in [&["--game"][..], &["--plain"][..], &["--plain-1x"][..]] {
        let mut argv = vec!["scx_baby"];
        argv.extend_from_slice(args);

        let mode = Mode::from_opts(&Opts::try_parse_from(&argv).unwrap(), false);

        assert_eq!(
            wakeless_peak(!mode.plain, 12, &[3_000_000_000]),
            12,
            "{args:?}"
        );
    }
}

#[test]
fn the_latency_bar_interval_stays_under_the_demotion_bar() {
    // A task exactly at the latency bar wakes every 20ms, well under the
    // 50ms demotion bar, so a waker that still meets the bar is never
    // demoted between two of its wakes.
    let interval = (consts_TIME_PERIOD / 2) / consts_LAT_CRI_WAKE_FREQ;

    assert_eq!(
        wakeless_peak(true, consts_LAT_CRI_WAKE_FREQ, &[interval as u64]),
        consts_LAT_CRI_WAKE_FREQ
    );
}

#[test]
fn a_hitch_re_earns_the_class_from_the_kept_average() {
    // The peak is zeroed but wake_samples and wakeup_freq are kept, so a
    // throttled 60Hz thread re-earns the class on its next wakes instead
    // of replaying the four-sample warmup.
    let avg = wake_rate_blend(6, 1, consts_WAKE_SANE_MIN);

    assert_eq!(avg, consts_LAT_CRI_WAKE_FREQ as u64);
    assert!(wake_rate_blend(avg, 6, consts_WAKE_SANE_MIN) >= consts_LAT_CRI_WAKE_FREQ as u64);
}

#[test]
fn woke_task_keeps_interactive_through_a_zero_window() {
    // Mirror of is_interactive: runtime in either window, or
    // WAKE_SANE_MIN wake samples, keeps a task interactive; a fresh hog is
    // rejected by the burst bound.
    let burst_bar = consts_TIME_PERIOD as u64 / 4;

    fn interactive(prev: u64, curr: u64, samples: u32, burst_bar: u64) -> bool {
        (prev > 0 || curr > 0 || samples >= consts_WAKE_SANE_MIN)
            && prev < burst_bar
            && curr < burst_bar
    }

    assert!(interactive(0, 10_000_000, consts_WAKE_SANE_MIN, burst_bar));
    assert!(interactive(0, 10_000_000, 0, burst_bar));
    assert!(!interactive(0, 60_000_000, 0, burst_bar));
    assert!(!interactive(
        60_000_000,
        10_000_000,
        consts_WAKE_SANE_MIN,
        burst_bar
    ));
}
