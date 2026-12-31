// SPDX-License-Identifier: GPL-2.0
//
// This software may be used and distributed according to the terms of the
// GNU General Public License version 2.

mod bpf_skel;
pub use bpf_skel::*;
pub mod bpf_intf;
pub use bpf_intf::*;

mod stats;
mod tiers;

#[cfg(test)]
mod class_model;
use stats::Census;
use stats::Ranks;
use stats::WaitB;
use stats::WaitCls;
use stats::WaitGateMiss;
use stats::{WaitLCRI, WaitType};
use std::collections::HashMap;
use std::mem::MaybeUninit;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use clap::Parser;
use crossbeam::channel::RecvTimeoutError;
use libbpf_rs::OpenObject;
use libbpf_rs::ProgramInput;
use log::debug;
use log::info;
use log::warn;
use scx_stats::prelude::*;
use scx_utils::CoreType;
use scx_utils::NR_CPU_IDS;
use scx_utils::Topology;
use scx_utils::UserExitInfo;
use scx_utils::build_id;
use scx_utils::compat;
use scx_utils::libbpf_clap_opts::LibbpfOpts;
use scx_utils::scx_ops_attach;
use scx_utils::scx_ops_load;
use scx_utils::scx_ops_open;
use scx_utils::try_set_rlimit_infinity;
use scx_utils::uei_exited;
use scx_utils::uei_report;
use stats::Metrics;
use tiers::CoreClasses;

const SCHEDULER_NAME: &str = "scx_baby";

/// Highest id a sysfs cpulist/cpumap string names, from either the CPU
/// or the NUMA node class. The kernel writes one decimal id or a
/// first-last range per comma-separated span, so the end of each span is
/// its highest id.
fn cpulist_span_end(text: &str) -> Result<Option<usize>> {
    let mut max: Option<usize> = None;
    for part in text.trim().split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let end = part.rsplit('-').next().unwrap().trim();
        let end: usize = end
            .parse()
            .with_context(|| format!("parsing id range {part:?}"))?;
        max = Some(max.map_or(end, |m| m.max(end)));
    }
    Ok(max)
}

/// Highest possible NUMA node id plus one, from sysfs. The topology's
/// node map only holds nodes with online CPUs, while the BPF side
/// creates a DSQ for every possible node id.
fn possible_node_ids() -> Result<usize> {
    let text = match std::fs::read_to_string("/sys/devices/system/node/possible") {
        Ok(text) => text,
        /*
         * CONFIG_NUMA=n publishes no node class at all: the machine has
         * one node and the BPF side creates one DSQ for it. Treating
         * that as an error refused to start on every non-NUMA kernel.
         */
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(1),
        Err(err) => {
            return Err(err).context("reading /sys/devices/system/node/possible");
        }
    };
    cpulist_span_end(&text)?
        .map(|m| m + 1)
        .context("empty possible NUMA node list")
}

/// Highest possible CPU id plus one, from sysfs.
///
/// scx_utils' NR_CPU_IDS is the count its topology walk ended on, and a
/// machine with an offline tail or a stranded high id can publish fewer
/// CPUs than the kernel's id space holds. The BPF side bounds its CPU
/// loops by the rodata count, so both inputs are candidates and the
/// larger one wins. A kernel without the file falls back to NR_CPU_IDS.
fn possible_cpu_ids() -> Result<usize> {
    let text = match std::fs::read_to_string("/sys/devices/system/cpu/possible") {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(*NR_CPU_IDS),
        Err(err) => {
            return Err(err).context("reading /sys/devices/system/cpu/possible");
        }
    };
    cpulist_span_end(&text)?
        .map(|m| m + 1)
        .context("empty possible CPU list")
}

/// The original prio_factor[40] table, in nanoseconds at the original
/// 1.18ms deadline. Userspace rescales it to the configured deadline
/// so the base offset and the nice shift keep their proportions.
const PRIO_FACTOR_BASE: [i64; 40] = [
    /* -20 */ -1080000, -980000, -880000, -780000, -680000, /* -15 */ -580000, -480000,
    -380000, -280000, -180000, /* -10 */ -80000, -79000, -78000, -77000, -76000,
    /*  -5 */ -75000, -74000, -73000, -72000, -71000, /*   0 */ 0, 1080000, 1090000,
    1100000, 1110000, /*   5 */ 1120000, 1130000, 1140000, 1150000, 1160000,
    /*  10 */ 1170000, 1180000, 1190000, 1200000, 1210000, /*  15 */ 1220000, 1230000,
    1240000, 1250000, 1260000,
];

const DEADLINE_NS_DEFAULT: i64 = 1_180_000;

/// Rescale the nice table to the configured deadline. The result is an
/// absolute offset from now, so the BPF side never multiplies: the
/// floor keeps a boosted task's deadline in the future even at the
/// smallest accepted `-d`.
fn scaled_prio_offsets(deadline_ns: u64) -> [i64; consts_BABY_PRIO_OFFSET_NR as usize] {
    let base = deadline_ns as i64;
    let floor = (base >> 5).max(10_000);
    let mut table = [0i64; consts_BABY_PRIO_OFFSET_NR as usize];

    for (slot, factor) in table.iter_mut().zip(PRIO_FACTOR_BASE) {
        *slot = (base + factor * base / DEADLINE_NS_DEFAULT).max(floor);
    }
    table
}

/// Classify the cores from the topology and the sysfs capacity and
/// frequency ladders. Pure over its inputs, so the tier counts can be
/// written as rodata before load.
fn classify_cores(topo: &Topology) -> (CoreClasses, tiers::TierSource) {
    // The kernel's own per-CPU capacity, exported by hybrid and ARM
    // parts.
    let capacity = |id: usize| {
        std::fs::read_to_string(format!("/sys/devices/system/cpu/cpu{id}/cpu_capacity"))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
    };
    // The core types as scx_utils derived them from its capacity
    // ladder; the input of the fallback branch.
    let is_big_core_type = |id: usize| {
        topo.all_cpus
            .get(&id)
            .map(|cpu| matches!(cpu.core_type, CoreType::Big { .. }))
    };
    // The hardware maximum frequency: the corroboration input that
    // keeps a claimed core-type split from being a ranking artifact
    // (see tiers::classify).
    let max_freq = |id: usize| {
        std::fs::read_to_string(format!(
            "/sys/devices/system/cpu/cpu{id}/cpufreq/cpuinfo_max_freq"
        ))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|freq| *freq > 0)
    };

    let ids: Vec<usize> = topo.all_cpus.keys().copied().collect();
    tiers::classify(&ids, &capacity, &is_big_core_type, &max_freq)
}

/// How many cpufreq policies exist under `root`, and how many of them
/// run schedutil, as `(schedutil, total)`.
///
/// The BPF side gates the automatic performance level on schedutil
/// owning a CPU's update hook, so a machine whose policies are all
/// governed by something else starts with the ledger dormant. This
/// reads the attribute the governor publishes, counts it, and treats an
/// unreadable or governless policy as ungoverned rather than guessing;
/// a machine without cpufreq reports no policies at all.
///
/// `root` is the cpufreq class directory, which lets the census run
/// against a fixture; `schedutil_policies()` is the live one.
fn schedutil_policies_in(root: &Path) -> (usize, usize) {
    let mut total = 0;
    let mut schedutil = 0;

    let Ok(entries) = std::fs::read_dir(root) else {
        return (0, 0);
    };
    for entry in entries.flatten() {
        if !entry.file_name().to_string_lossy().starts_with("policy") {
            continue;
        }
        total += 1;
        let gov = std::fs::read_to_string(entry.path().join("scaling_governor"));
        if gov.is_ok_and(|gov| gov.trim() == "schedutil") {
            schedutil += 1;
        }
    }
    (schedutil, total)
}

/// How many cpufreq policies the live machine has, and how many run
/// schedutil, as `(schedutil, total)`.
fn schedutil_policies() -> (usize, usize) {
    schedutil_policies_in(Path::new("/sys/devices/system/cpu/cpufreq"))
}

/// The automatic level's startup label, from the policy census.
///
/// The count is the state at load: the BPF side reconciles the ledger
/// with the governor afterwards at 1Hz, so a policy that changes hands
/// later does not match the label.
fn auto_cpuperf_text(schedutil: usize, total: usize) -> String {
    if total == 0 {
        "auto".to_string()
    } else if schedutil == 0 {
        "auto (at load: dormant; no policy governed by schedutil)".to_string()
    } else if schedutil == total {
        "auto (at load: schedutil active)".to_string()
    } else {
        format!("auto (at load: schedutil on {schedutil}/{total} policies)")
    }
}

/// The startup label for `-p -1`, read from the live policies.
fn auto_cpuperf_label() -> String {
    let (schedutil, total) = schedutil_policies();
    auto_cpuperf_text(schedutil, total)
}

#[derive(Debug, clap::Parser)]
#[command(
    name = "scx_baby",
    version,
    disable_version_flag = true,
    about = "An earliest-deadline-first sched_ext scheduler with warm seats and hybrid-tier compaction.",
    long_about = r#"
Every runnable task owns a deadline, an absolute timestamp by which it
would like to run, and each CPU serves the earliest deadline it can
reach: waking tasks go straight onto idle cores, and once the machine
is oversubscribed they park in the warm seat on the CPU they last ran
on, behind the task holding it.

Four classes - latency-critical, interactive, foreground and heavy,
classified from burst history and wake frequency - set the slice
lengths and decide who may preempt whom. A latency-critical waiter cuts
a saturated CPU's holding slice short at the tick, and on hybrid
platforms light work compacts onto the little cores while heavy tasks
hold the big ones.

Tasks that voluntarily sleep before consuming their deadline are
treated as interactive: their effective nice level is boosted by one
step (down to -20), which pulls their future deadlines earlier.

CPU hogs are accounted by a burst tracker over a 200ms window. The
wake-path preemption will not displace a task inside the narrow band
where its current window is about to complete the previous one; a
proven hog is always reschedulable by an earlier deadline.

The deadline scheme, the burst throttle and the sleep-before-deadline
boost descend from Hamad Al Marri's Baby CPU Scheduler, deadline
variant (baby-dl); the queue topology, warm seats, classes and
placement are original to this scheduler.
"#
)]
struct Opts {
    /// Exit debug dump buffer length. 0 indicates default.
    #[clap(long, default_value = "0")]
    exit_dump_len: u32,

    /// Deadline offset in microseconds: every task is assigned
    /// deadline = now + deadline offset. This is also the base time
    /// slice of each task. The default is 1180us (the original
    /// DEADLINE_NS), except under `gaming`, which uses 800us; an
    /// explicit -d always wins. The scheduler is a deadline machine, so
    /// a value near zero collapses every slice to nothing; accepted
    /// range is 100 to 100000. Above 10000 the tick is the only
    /// preemption source for a full slice, and the scheduler warns.
    #[clap(
        short = 'd',
        long,
        value_parser = clap::value_parser!(u64).range(100..=100_000)
    )]
    deadline_us: Option<u64>,

    /// CPU frequency performance level (0 = min, 1024 = max). Accepted
    /// range is -2 to 1024.
    ///
    /// By default (-1, auto) the scheduler scales the performance level
    /// of each CPU in function of its utilization. -2 leaves the
    /// platform's cpufreq setup entirely alone.
    #[clap(
        short = 'p',
        long,
        allow_hyphen_values = true,
        default_value = "-1",
        value_parser = clap::value_parser!(i64).range(-2..=1024)
    )]
    perf_lvl: i64,

    /// Scheduling profile. `default` keeps the throughput-first
    /// placement on the 1180us slice. `gaming` runs the plain
    /// virtual-time queue on an 800us slice with the SMT-pair game pin
    /// armed, trading throughput under saturation for lower frame
    /// latency.
    #[clap(
        long,
        default_value = "default",
        value_parser = clap::builder::PossibleValuesParser::new([
            "default", "gaming"
        ])
    )]
    profile: String,

    /// Shorthand for `--profile gaming`: the plain virtual-time queue
    /// on the 800us slice, with the SMT-pair game pin armed.
    /// `--no-game-pin` turns the pin off under either spelling.
    #[clap(long, action = clap::ArgAction::SetTrue, conflicts_with = "profile")]
    game: bool,

    /// Minimal EDF baseline: bypass the warm seats and the two-lane
    /// bulk/fast-lane split. One shared deadline queue per node plus
    /// direct dispatch to an idle CPU. For scheduler comparisons, not
    /// for production.
    #[clap(long, action = clap::ArgAction::SetTrue)]
    plain: bool,

    /// Plain EDF on the base slice. Implies --plain.
    #[clap(long, action = clap::ArgAction::SetTrue)]
    plain_1x: bool,

    /// Bounded wake preemption on plain mode. Implies --plain-1x.
    #[clap(long, action = clap::ArgAction::SetTrue)]
    plain_wake: bool,

    /// Virtual-time ordering on plain mode: one per-node queue keyed by
    /// weighted runtime instead of an absolute deadline, with a
    /// wake-frequency bounded credit. Implies --plain-1x.
    #[clap(long, action = clap::ArgAction::SetTrue)]
    plain_vtime: bool,

    /// Credit window for --plain-vtime, in microseconds: a waking task
    /// may sort ahead by at most this much virtual time per unit of
    /// wake frequency, and by one second in all, less the longer the queue
    /// is. 20 ms is cosmos's slice_lag.
    #[clap(long, default_value = "20000")]
    vtime_lag_us: u64,

    /// Arm the SMT-pair game pin: the two busiest threads of one process
    /// each keep a physical core to themselves, so a game's render and
    /// submission threads do not share a core with their helpers. On the
    /// default profile the gaming queue runs while a thread is pinned.
    /// --game arms the pin, and so does the default profile on a machine
    /// whose cores are SMT pairs of one tier. This asks for it on other
    /// machines and on --plain-vtime.
    #[clap(long, action = clap::ArgAction::SetTrue)]
    game_pin: bool,

    /// Never pin. Under --game the gaming queue runs without the pin, and
    /// the default profile never switches to that queue.
    #[clap(long, action = clap::ArgAction::SetTrue, conflicts_with = "game_pin")]
    no_game_pin: bool,

    /// Grace window of the game pin, in microseconds: how long a pinned
    /// thread's core stays reserved after it leaves the CPU or is
    /// enqueued. It has to span the gap between two frames, not one
    /// frame, or a thread that sleeps through a whole frame hands the
    /// core away and pays a migration on every wake. Default 20000us;
    /// inert unless the pin resolves on.
    #[clap(
        long,
        default_value = "20000",
        value_parser = clap::value_parser!(u64).range(0..=1_000_000)
    )]
    pin_grace_us: u64,

    /// Pin slots: 1 keeps one core for the busiest thread of the game,
    /// 2 (the default) also holds a second core for another thread of
    /// the same process once the first has proven its duty. Inert
    /// unless the pin resolves on.
    #[clap(
        long,
        default_value = "2",
        value_parser = clap::value_parser!(u32).range(1..=2)
    )]
    pin_max: u32,

    /// Enable stats monitoring with the specified interval.
    #[clap(long)]
    stats: Option<f64>,

    /// Run in stats monitoring mode with the specified interval. Scheduler
    /// is not launched.
    #[clap(long)]
    monitor: Option<f64>,

    /// Deprecated; `-D`/`--debug` is accepted but has no effect.
    #[clap(short = 'D', long, hide = true, action = clap::ArgAction::SetTrue)]
    debug: bool,

    /// Enable verbose output, including libbpf details.
    #[clap(short = 'v', long, action = clap::ArgAction::SetTrue)]
    verbose: bool,

    /// Print scheduler version and exit.
    #[clap(short = 'V', long, action = clap::ArgAction::SetTrue)]
    version: bool,

    /// Show descriptions for statistics.
    #[clap(long)]
    help_stats: bool,

    #[clap(flatten, next_help_heading = "Libbpf Options")]
    pub libbpf: LibbpfOpts,
}

/// The base slice and the plain-family rodata the options resolve to.
///
/// `gaming` selects `--plain-vtime` on an 800us slice and arms the game
/// pin. The default profile keeps the throughput dispatch and the 1180us
/// slice, and with `game_auto` set it switches to the gaming queue and
/// `game_slice_ns` for as long as the pin is held.
struct Mode {
    gaming: bool,
    deadline_us: u64,
    plain: bool,
    plain_1x: bool,
    plain_wake: bool,
    plain_vtime: bool,
    game_pin: bool,
    game_auto: bool,
    game_slice_ns: u64,
    pin_grace_ns: u64,
    pin_max: u32,
    stats: bool,
}

/// The `-d` defaults: the original DEADLINE_NS, and the gaming slice.
const DEADLINE_US_DEFAULT: u64 = 1180;
const DEADLINE_US_GAMING: u64 = 800;

impl Mode {
    /// `paired` is whether the machine is one the default profile arms
    /// the pin on by itself (see `pin_by_default()`).
    fn from_opts(opts: &Opts, paired: bool) -> Self {
        let gaming = opts.game || opts.profile == "gaming";
        let deadline_us = opts.deadline_us.unwrap_or(if gaming {
            DEADLINE_US_GAMING
        } else {
            DEADLINE_US_DEFAULT
        });

        /*
         * Each plain variant implies --plain, and --plain-wake and
         * --plain-vtime both imply --plain-1x.
         *
         * The game pin runs in two places. Under the gaming profile it
         * is an overlay on the plain virtual-time queue, which an
         * explicit --game-pin can also ask for on a bare --plain-vtime.
         * Under the default profile it drives game mode: the lanes run
         * until a game thread claims a core, and the gaming queue runs
         * for as long as it holds one. That is armed by itself on a
         * machine whose cores are SMT pairs of one tier, and by
         * --game-pin anywhere else. --no-game-pin clears both, and the
         * plain modes without the virtual-time queue never have it.
         */
        let plain_vtime = opts.plain_vtime || gaming;
        let plain_1x = opts.plain_1x || opts.plain_wake || plain_vtime;
        let plain = opts.plain || plain_1x;
        let game_auto = !opts.no_game_pin && !plain && (opts.game_pin || paired);
        let game_pin = game_auto || (!opts.no_game_pin && plain_vtime && (gaming || opts.game_pin));

        Self {
            gaming,
            deadline_us,
            plain,
            plain_1x,
            plain_wake: opts.plain_wake,
            plain_vtime,
            game_pin,
            game_auto,
            game_slice_ns: if game_auto {
                deadline_us.min(DEADLINE_US_GAMING) * 1000
            } else {
                0
            },
            /*
             * The pin's knobs are rodata the BPF side reads only when
             * game_pin holds. Publish the resolved values: with the pin
             * off both read zero, so a default run's rodata is inert
             * field by field rather than only through the verifier
             * pruning the pin branches.
             */
            pin_grace_ns: if game_pin {
                opts.pin_grace_us * 1000
            } else {
                0
            },
            pin_max: if game_pin { opts.pin_max } else { 0 },
            /*
             * The wait/census instrument and the distance histograms run
             * only when the scheduler was started with --stats: the flag
             * is fixed at load. The wait stamps stay unconditional: they
             * carry the earliest unserved arrival and are consumed in
             * ops.running().
             */
            stats: opts.stats.is_some(),
        }
    }
}

/// The least number of physical cores the default profile gives one of
/// up to a game thread without being asked. Below it a whole core is too
/// large a share of the machine.
const PIN_BY_DEFAULT_MIN_CORES: usize = 4;

/// Whether the default profile arms the game pin on this machine: every
/// core is an SMT pair and all of them are of one tier. Without SMT there
/// is no sibling to keep clear, and on a hybrid machine the tier placement
/// already decides where the busy thread goes.
fn pin_by_default(topo: &Topology, classes: &CoreClasses) -> bool {
    let mut threads: std::collections::HashMap<(usize, usize), usize> =
        std::collections::HashMap::new();
    for cpu in topo.all_cpus.values() {
        *threads.entry((cpu.node_id, cpu.core_id)).or_default() += 1;
    }
    classes.little.is_empty()
        && classes.lp.is_empty()
        && threads.len() >= PIN_BY_DEFAULT_MIN_CORES
        && threads.values().all(|&n| n >= 2)
}

/// Whether a file descriptor's target is a GPU device node.
fn is_gpu_node(target: &Path) -> bool {
    let target = target.as_os_str().as_encoded_bytes();
    target.starts_with(b"/dev/dri/") || target.starts_with(b"/dev/nvidia")
}

/// Whether the process holds a GPU open. A process that is gone, or whose
/// descriptors cannot be read, does not.
fn has_gpu_open(proc_root: &Path, tgid: u32) -> bool {
    let Ok(fds) = std::fs::read_dir(proc_root.join(tgid.to_string()).join("fd")) else {
        return false;
    };
    fds.flatten()
        .any(|fd| std::fs::read_link(fd.path()).is_ok_and(|target| is_gpu_node(&target)))
}

/// How long a process found without a GPU stays cached before `/proc/<tgid>/fd`
/// is scanned again. Keeps a busy non-GPU process with many open descriptors
/// from being walked every second while still picking up late GPU opens.
const PIN_DENY_TTL: Duration = Duration::from_secs(5);

struct PinVerifier {
    denied: HashMap<u32, Instant>,
}

impl PinVerifier {
    fn new() -> Self {
        Self {
            denied: HashMap::new(),
        }
    }

    /// Drain the BPF ask slots atomically, clear a stale approval whose
    /// process has exited, and publish the newest GPU-holding process.
    ///
    /// Both targets live in the BPF map's `.bss`, which BPF mutates
    /// concurrently, so every read and write goes through raw-pointer
    /// atomics rather than `&mut` references.
    fn poll(
        &mut self,
        proc_root: &Path,
        now: Instant,
        ask: *mut [u32; consts_BABY_PIN_ASK_NR as usize],
        game: *mut u32,
    ) {
        // SAFETY: `game` points to a naturally aligned u32 in `.bss`.
        let game_atom = unsafe { AtomicU32::from_ptr(game) };
        let cur = game_atom.load(Ordering::Relaxed);
        if cur != 0 && !proc_root.join(cur.to_string()).exists() {
            let _ = game_atom.compare_exchange(cur, 0, Ordering::Relaxed, Ordering::Relaxed);
        }

        self.denied.retain(|_, exp| *exp > now);

        let base = ask.cast::<u32>();
        let mut approved = 0u32;
        for i in 0..consts_BABY_PIN_ASK_NR as usize {
            // SAFETY: `base.add(i)` is in bounds of the `.bss` array and
            // every element is a naturally aligned u32.
            let tgid = unsafe { AtomicU32::from_ptr(base.add(i)) }.swap(0, Ordering::Relaxed);
            if tgid == 0 || tgid == approved || self.denied.contains_key(&tgid) {
                continue;
            }
            if has_gpu_open(proc_root, tgid) {
                approved = tgid;
            } else {
                self.denied.insert(tgid, now + PIN_DENY_TTL);
            }
        }
        if approved != 0 {
            game_atom.store(approved, Ordering::Relaxed);
        }
    }
}

/// Publish every rodata field the profile resolves to.
///
/// `init()` resolves the live argv; `load_synthetic()` resolves each
/// verifier-matrix shape through the same parser, so both publish the
/// same bytes for the same argv. A hand-kept table of flags would drift
/// from `from_opts()` and load a profile no argv can produce.
///
/// The slice and the plain family are one block because they are one
/// decision: gaming selects the plain virtual-time queue on an 800us
/// slice, and a shape that published only some of them would describe a
/// run the parser never emits.
fn publish_mode(ro: &mut bpf_skel::types::rodata, mode: &Mode) {
    ro.deadline_ns = mode.deadline_us * 1000;
    ro.prio_offset_ns = scaled_prio_offsets(ro.deadline_ns);
    ro.plain = mode.plain;
    ro.plain_1x = mode.plain_1x;
    ro.plain_wake = mode.plain_wake;
    ro.plain_vtime = mode.plain_vtime;
    /*
     * The BPF branches below the pin and below game mode are
     * verifier-pruned when they are off.
     */
    ro.game_pin = mode.game_pin;
    ro.game_auto = mode.game_auto;
    ro.game_slice_ns = mode.game_slice_ns;
    ro.pin_grace_ns = mode.pin_grace_ns;
    ro.pin_max = mode.pin_max;
    /*
     * The instrument gates every stats branch below it, so a shape that
     * leaves it cold loads the profile production runs without --stats,
     * and one that arms it loads the profile production runs with it.
     */
    ro.stats_enabled = mode.stats;
}

/// Split the class census into (other, fast-lane) run counts.
///
/// Class 2 and 3 are the two latency-critical classes, so the BPF side
/// counted a fast-lane run exactly when the class was one of them, and
/// it only did so on the profiles that keep the plain dispatch off. That
/// gate is why the split is not simply the sum of those two classes:
/// under `plain` every run belongs to the other lane, whatever its
/// class. The total is the whole census, so the two lanes always add up
/// to it.
fn lane_split(nr_class: &[u64], plain: bool) -> Vec<u64> {
    let fast = if plain {
        0
    } else {
        nr_class.get(2).copied().unwrap_or(0) + nr_class.get(3).copied().unwrap_or(0)
    };
    let total: u64 = nr_class.iter().sum();
    vec![total - fast, fast]
}

struct Scheduler<'a> {
    /*
     * Drop order is declaration order. The link holds the ops the
     * programs belong to, so it goes before the skeleton that owns
     * them; a link dropped after the skeleton is a use-after-free the
     * kernel reports as a bad unregister.
     */
    struct_ops: Option<libbpf_rs::Link>,
    stats_server: StatsServer<(), Metrics>,
    game_pin: bool,
    pin_verifier: PinVerifier,
    skel: BpfSkel<'a>,
}

/// The wait maxima one snapshot took, in the widths the stats helpers
/// read. `get_metrics` fills it and swaps each BPF maximum to zero
/// atomically, so each maximum belongs to one interval (counts are read
/// right after).
struct WaitMaxima {
    cls: [u64; consts_BABY_WDEPTH_NR as usize * consts_BABY_WCLS_NR as usize],
    typ: [u64; consts_BABY_WDEPTH_NR as usize * consts_BABY_WTYPE_NR as usize],
    lcri: [u64; consts_BABY_WDEPTH_NR as usize * 2],
    wg: [u64; consts_BABY_WDEPTH_NR as usize * consts_BABY_WG_NR as usize],
}

impl<'a> Scheduler<'a> {
    fn init(opts: &'a Opts, open_object: &'a mut MaybeUninit<OpenObject>) -> Result<Self> {
        try_set_rlimit_infinity();

        // Initialize CPU topology.
        let topo = Topology::new().context("failed to read CPU topology")?;

        // The BPF side iterates every possible node id, including
        // memory-only nodes the topology does not list, so the bound is
        // the kernel's possible-node range, not the online node count.
        let nr_node_ids = possible_node_ids().context("failed to read possible NUMA nodes")?;
        // The CPU id space the BPF side bounds its loops by: the wider
        // of what the topology walk counted and what sysfs says the
        // kernel can ever bring online. An offline tail makes the two
        // disagree, and the id-indexed tables are sized by the wider.
        let nr_cpu_ids =
            (*NR_CPU_IDS).max(possible_cpu_ids().context("failed to read possible CPUs")?);
        // Distinct LLCs, from the same cache dump that fills topo_llc.
        // The BPF side drops its node ring on a machine with one LLC,
        // where that ring can only re-read the LLC ring's CPUs.
        let nr_llc_ids = topo
            .all_cpus
            .values()
            .map(|c| c.llc_id)
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        ensure!(
            nr_node_ids <= consts_BABY_MAX_NODES as usize,
            "too many NUMA node ids ({}) for the {} node DSQs the id layout holds",
            nr_node_ids,
            consts_BABY_MAX_NODES
        );
        ensure!(
            nr_cpu_ids <= consts_BABY_MAX_CPUS as usize,
            "scx_baby supports at most {} CPU IDs, this host has {}",
            consts_BABY_MAX_CPUS,
            nr_cpu_ids
        );

        // The tier split is pure over its sysfs inputs, so classify it
        // before load: the counts are rodata the verifier reads, and
        // only the cpumasks need the loaded program.
        let (classes, tier_source) = classify_cores(&topo);
        info!(
            "core classes ({tier_source:?}): big={:?} little={:?} lp={:?}",
            classes.big, classes.little, classes.lp
        );

        info!(
            "{} {} {}",
            SCHEDULER_NAME,
            build_id::full_version(env!("CARGO_PKG_VERSION")),
            if topo.smt_enabled {
                "SMT on"
            } else {
                "SMT off"
            }
        );

        // Print command line.
        info!(
            "scheduler options: {}",
            std::env::args().collect::<Vec<_>>().join(" ")
        );

        // Initialize BPF connector.
        let mut skel_builder = BpfSkelBuilder::default();
        skel_builder.obj_builder.debug(opts.verbose);
        let open_opts = opts.libbpf.clone().into_bpf_open_opts();
        let mut skel = scx_ops_open!(skel_builder, open_object, baby_ops, open_opts)?;

        skel.struct_ops.baby_ops_mut().exit_dump_len = opts.exit_dump_len;

        if opts.debug {
            warn!("-D/--debug is deprecated and has no effect");
        }

        // Override default BPF scheduling parameters.
        let rodata = skel.maps.rodata_data.as_mut().unwrap();
        let mode = Mode::from_opts(opts, pin_by_default(&topo, &classes));
        publish_mode(rodata, &mode);

        // Topology counts are rodata: the verifier folds every bound
        // check and prunes the hybrid arms when a tier is empty.
        rodata.nr_cpu_ids = nr_cpu_ids as u64;
        rodata.nr_node_ids = nr_node_ids as u64;
        rodata.nr_llc_ids = nr_llc_ids as u64;
        rodata.nr_big_cpus = classes.big.len() as u64;
        rodata.nr_little_cpus = classes.little.len() as u64;

        // Publish the cache-topology distance tables. The BPF side
        // compares ids for equality, and 0 means "unfilled" there, so
        // every id is stored offset by one: an id of 0 becomes 1, and
        // an entry the userspace never filled can never compare equal
        // to a filled one. Entries are indexed by CPU id, so an
        // offline CPU leaves its entry unfilled instead of shifting
        // the table under the following CPUs.
        let mut by_core: std::collections::HashMap<usize, Vec<usize>> =
            std::collections::HashMap::new();
        for cpu in topo.all_cpus.values() {
            by_core.entry(cpu.core_id).or_default().push(cpu.id);
        }
        for cpu in topo.all_cpus.values() {
            rodata.topo_node[cpu.id] = cpu.node_id as u32 + 1;
            rodata.topo_llc[cpu.id] = cpu.llc_id as u32 + 1;
            rodata.topo_l2[cpu.id] = cpu.l2_id as u32 + 1;
            rodata.topo_core[cpu.id] = cpu.core_id as u32 + 1;
            let sib = by_core
                .get(&cpu.core_id)
                .and_then(|v| v.iter().copied().find(|&c| c != cpu.id));
            rodata.topo_sibling[cpu.id] = sib.map(|c| c as u32 + 1).unwrap_or(0);
        }
        info!(
            "distance ladder: smt={} l2s={} llcs={} nodes={}",
            topo.smt_enabled,
            topo.all_cpus
                .values()
                .map(|c| c.l2_id)
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            nr_llc_ids,
            topo.nodes.len(),
        );

        // Set the CPU frequency performance level (-1 = automatic). In
        // auto mode the BPF side only scales CPUs schedutil governs,
        // so the label says which of the two states the load starts
        // from.
        info!(
            "cpuperf level: {}",
            match opts.perf_lvl {
                -2 => "off".into(),
                -1 => auto_cpuperf_label(),
                n if n < 0 => n.to_string(),
                0 => "min".into(),
                1024 => "max".into(),
                n => n.to_string(),
            }
        );
        rodata.cpuperf_lvl = opts.perf_lvl;

        // Scheduling profile: the default keeps the throughput
        // placement; the gaming profile runs the plain virtual-time
        // queue on the 800us slice.
        info!(
            "profile: {}",
            if mode.gaming { "gaming" } else { "default" }
        );
        /* 1 s bounds the BPF-side product (lag * freq cap * weight). */
        let vtime_lag_ns = opts.vtime_lag_us.min(1_000_000) * 1000;
        rodata.vtime_lag_ns = vtime_lag_ns;
        if mode.plain {
            info!("plain EDF baseline: warm seats and the lane split are off");
        }
        if mode.plain_vtime {
            info!(
                "plain virtual time: node queues keyed by weighted runtime, \
                 credit window {}us",
                vtime_lag_ns / 1000
            );
        }
        if mode.game_pin {
            info!(
                "game pin: {} slot(s), grace {}us{}",
                mode.pin_max,
                mode.pin_grace_ns / 1000,
                if mode.game_auto {
                    ", gaming queue while it is held"
                } else {
                    ""
                }
            );
        }

        // Set scheduler flags.
        //
        // SCX_OPS_ENQ_LAST stops the kernel from automatically keeping
        // prev and refilling it with the 20ms SCX_SLICE_DFL when
        // ops.dispatch() leaves the local DSQ empty. The task instead
        // re-enters ops.enqueue() with SCX_ENQ_LAST and keeps its
        // deadline.
        skel.struct_ops.baby_ops_mut().flags = *compat::SCX_OPS_ENQ_LAST
            | *compat::SCX_OPS_ENQ_EXITING
            | *compat::SCX_OPS_ENQ_MIGRATION_DISABLED;
        info!(
            "scheduler flags: {:#x}",
            skel.struct_ops.baby_ops_mut().flags
        );

        // Load the BPF program for validation.
        let mut skel = scx_ops_load!(skel, baby_ops, uei)?;

        // Publish the tier masks; the counts went in as rodata above.
        Self::publish_core_classes(&mut skel, &classes)?;

        /*
         * The stats server is up before the ops attach: a client that
         * connects the moment the scheduler goes live must find the
         * channel open, not a refused connection that only a later
         * retry can repair.
         */
        let stats_server = StatsServer::new(stats::server_data()).launch()?;

        // Attach the scheduler.
        let struct_ops = Some(scx_ops_attach!(skel, baby_ops)?);

        Ok(Self {
            struct_ops,
            stats_server,
            game_pin: mode.game_pin,
            pin_verifier: PinVerifier::new(),
            skel,
        })
    }

    fn publish_core_classes(skel: &mut BpfSkel<'_>, classes: &CoreClasses) -> Result<()> {
        for id in &classes.big {
            Self::enable_core_class(skel, *id, core_tier_CORE_TIER_BIG)?;
        }
        for id in &classes.little {
            Self::enable_core_class(skel, *id, core_tier_CORE_TIER_LITTLE)?;
        }
        for id in &classes.lp {
            Self::enable_core_class(skel, *id, core_tier_CORE_TIER_LP)?;
        }
        Ok(())
    }

    fn enable_core_class(skel: &mut BpfSkel<'_>, cpu: usize, tier: u32) -> Result<()> {
        let prog = &mut skel.progs.enable_core_class;
        let mut args = core_arg {
            cpu_id: cpu as i32,
            tier: tier as i32,
        };
        let input = ProgramInput {
            context_in: Some(unsafe {
                std::slice::from_raw_parts_mut(
                    &mut args as *mut _ as *mut u8,
                    std::mem::size_of_val(&args),
                )
            }),
            ..Default::default()
        };
        let out = prog
            .test_run(input)
            .context("enable_core_class test_run failed")?;
        if out.return_value != 0 {
            return Err(anyhow::anyhow!(
                "enable_core_class failed for CPU {}: {}",
                cpu,
                out.return_value
            ));
        }

        Ok(())
    }

    /// Take the wait maxima out of the BPF map and zero them in place.
    ///
    /// One atomic swap per element: a charge that lands between the
    /// read and the reset is either in this interval's maximum or the
    /// next one, and a plain read followed by a zero fill would drop
    /// it. The counts are read after, so a charge racing the swap is
    /// still counted.
    fn get_metrics(&mut self) -> Metrics {
        let maxima = {
            let bss_data = self.skel.maps.bss_data.as_mut().unwrap();
            WaitMaxima {
                cls: Self::take_max(std::ptr::addr_of_mut!(bss_data.nr_wait_cls_max)),
                typ: Self::take_max(std::ptr::addr_of_mut!(bss_data.nr_wait_type_max)),
                lcri: Self::take_max(std::ptr::addr_of_mut!(bss_data.nr_wait_lcri_max)),
                wg: Self::take_max(std::ptr::addr_of_mut!(bss_data.nr_wait_wg_max)),
            }
        };

        self.read_metrics(&maxima)
    }

    /// Swap one fixed-width array of BPF maxima to zero and return what
    /// it held.
    ///
    /// The array lives in the BPF map's `.bss`, which a charge on
    /// another CPU still mutates, so the swap takes a raw pointer: a
    /// `&mut [u64; N]` would assert exclusive access to memory the
    /// atomic updates for the whole interval.
    fn take_max<const N: usize>(a: *mut [u64; N]) -> [u64; N] {
        let base = a.cast::<u64>();

        std::array::from_fn(|i| {
            // SAFETY: `base.add(i)` is in bounds of the map value's
            // array and every element is a naturally aligned u64.
            unsafe { AtomicU64::from_ptr(base.add(i)) }.swap(0, Ordering::Relaxed)
        })
    }

    fn read_metrics(&self, maxima: &WaitMaxima) -> Metrics {
        let bss_data = self.skel.maps.bss_data.as_ref().unwrap();
        let rodata = self.skel.maps.rodata_data.as_ref().unwrap();
        // The class table is the single source for the per-depth totals
        // and the lane split; both folds are exact because the BPF side
        // charges the class entry in the same block as the run itself.
        let (wait_n, wait_ns, wait_max, wait_slow) = WaitB::from_cls(
            &bss_data.nr_wait_cls_n,
            &bss_data.nr_wait_cls_ns,
            &maxima.cls,
            &bss_data.nr_wait_cls_slow,
        );
        Metrics {
            nr_running: (bss_data.nr_running as i64).max(0) as u64,
            stats_enabled: rodata.stats_enabled as u64,
            nr_direct_dispatches: bss_data.nr_direct_dispatches,
            nr_preemptions: bss_data.nr_preemptions,
            nr_preempt_refused_lat: bss_data.nr_preempt_refused_lat,
            nr_boosts: bss_data.nr_boosts,
            nr_sticky: bss_data.nr_sticky,
            nr_coldspreads: bss_data.nr_coldspreads,
            nr_class: bss_data.nr_class.to_vec(),
            nr_lane: lane_split(&bss_data.nr_class, rodata.plain),
            nr_tick_preempts: bss_data.nr_tick_preempts,
            nr_tick_preempts_warm: bss_data.nr_tick_preempts_warm,
            nr_tick_preempts_lat: bss_data.nr_tick_preempts_lat,
            nr_tick_cut_refused: bss_data.nr_tick_cut_refused,
            nr_lease_requeues: bss_data.nr_lease_requeues,
            nr_home_takebacks: bss_data.nr_home_takebacks,
            nr_depth1_pulls: bss_data.nr_depth1_pulls,
            nr_depth1_pulls_seat: bss_data.nr_depth1_pulls_seat,
            nr_bulk_backstop: bss_data.nr_bulk_backstop,
            nr_wake_preempts: bss_data.nr_wake_preempts,
            nr_compact: bss_data.nr_compact.to_vec(),
            nr_land: Ranks::of(&bss_data.nr_land),
            nr_wake_land: Ranks::of(&bss_data.nr_wake_land),
            nr_seat_self: bss_data.nr_seat_self,
            nr_seat_move: Ranks::of(&bss_data.nr_seat_move),
            nr_pull_land: Ranks::of(&bss_data.nr_pull_land),
            // The per-type arrival array is the single source: a seat
            // arrival is type * 2, a shared arrival type * 2 + 1.
            nr_arr_seat: bss_data.nr_arr_type[0] + bss_data.nr_arr_type[2],
            nr_arr_shared: bss_data.nr_arr_type[1] + bss_data.nr_arr_type[3],
            wait_n,
            wait_ns,
            wait_max,
            wait_slow,
            wait_cls: WaitCls::of(
                &bss_data.nr_wait_cls_n,
                &bss_data.nr_wait_cls_ns,
                &maxima.cls,
                &bss_data.nr_wait_cls_slow,
            ),
            wait_type: WaitType::of(
                &bss_data.nr_wait_type_n,
                &bss_data.nr_wait_type_ns,
                &maxima.typ,
                &bss_data.nr_wait_type_slow,
            ),
            wait_lcri: WaitLCRI::of(
                &bss_data.nr_wait_lcri_n,
                &bss_data.nr_wait_lcri_ns,
                &maxima.lcri,
                &bss_data.nr_wait_lcri_slow,
            ),
            wait_wg: WaitGateMiss::of(
                &bss_data.nr_wait_wg_n,
                &bss_data.nr_wait_wg_ns,
                &maxima.wg,
                &bss_data.nr_wait_wg_slow,
            ),
            nr_arr_wake_seat: bss_data.nr_arr_type[2],
            nr_arr_wake_shared: bss_data.nr_arr_type[3],
            nr_arr_rot_seat: bss_data.nr_arr_type[0],
            nr_arr_rot_shared: bss_data.nr_arr_type[1],
            census: Census::of(&bss_data.nr_census_seat, &bss_data.nr_census_shared),
        }
    }

    pub fn exited(&mut self) -> bool {
        uei_exited!(&self.skel, uei)
    }

    /// Answer the game pin's questions: a busy thread belongs to a game only
    /// if its process has a GPU open. BPF records qualifying tgids into a
    /// small array, and userspace drains it atomically with a short negative
    /// cache so busy non-GPU processes cannot starve a game or force repeated
    /// descriptor scans every second.
    fn answer_pin(&mut self) {
        if !self.game_pin {
            return;
        }
        let Some(bss_data) = self.skel.maps.bss_data.as_mut() else {
            return;
        };
        let ask = std::ptr::addr_of_mut!(bss_data.pin_ask_tgids);
        let game = std::ptr::addr_of_mut!(bss_data.pin_game_tgid);
        self.pin_verifier
            .poll(Path::new("/proc"), Instant::now(), ask, game);
    }

    fn run(&mut self, shutdown: Arc<AtomicBool>) -> Result<UserExitInfo> {
        let (res_ch, req_ch) = self.stats_server.channels();
        let mut stats_alive = true;

        while !shutdown.load(Ordering::Relaxed) && !self.exited() {
            self.answer_pin();
            match req_ch.recv_timeout(Duration::from_secs(1)) {
                Ok(()) => {
                    /*
                     * res_ch is the channel back to the stats server
                     * thread, so a failed send means that thread is
                     * gone, not that a client closed. Losing telemetry
                     * must not take the scheduler down with it: drop
                     * monitoring and keep serving.
                     */
                    if stats_alive && res_ch.send(self.get_metrics()).is_err() {
                        warn!("stats server closed the reply channel; monitoring off");
                        stats_alive = false;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    if stats_alive {
                        warn!("stats request channel closed; monitoring off");
                        stats_alive = false;
                    }
                    // The receiver is gone for good; sleep the poll
                    // interval instead of spinning on a dead channel.
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
        }

        let _ = self.struct_ops.take();
        uei_report!(&self.skel, uei)
    }
}

impl Drop for Scheduler<'_> {
    fn drop(&mut self) {
        info!("Unregister {SCHEDULER_NAME} scheduler");
    }
}

fn main() -> Result<()> {
    scx_utils::init_libbpf_logging(None);
    let opts = Opts::parse();

    if opts.version {
        println!(
            "{} {}",
            SCHEDULER_NAME,
            build_id::full_version(env!("CARGO_PKG_VERSION"))
        );
        return Ok(());
    }

    if opts.help_stats {
        stats::server_data().describe_meta(&mut std::io::stdout(), None)?;
        return Ok(());
    }

    let loglevel = simplelog::LevelFilter::Info;

    let mut lcfg = simplelog::ConfigBuilder::new();
    lcfg.set_time_offset_to_local()
        .expect("Failed to set local time offset")
        .set_time_level(simplelog::LevelFilter::Error)
        .set_location_level(simplelog::LevelFilter::Off)
        .set_target_level(simplelog::LevelFilter::Off)
        .set_thread_level(simplelog::LevelFilter::Off);
    simplelog::TermLogger::init(
        loglevel,
        lcfg.build(),
        simplelog::TerminalMode::Stderr,
        simplelog::ColorChoice::Auto,
    )?;

    let mode = Mode::from_opts(&opts, false);
    if mode.deadline_us > 10_000 {
        warn!(
            "-d {}us is above 10ms: the tick is the only preemption source for a full slice",
            mode.deadline_us
        );
    }
    if opts.game_pin && !mode.game_pin {
        warn!(
            "--game-pin works on the default profile, --game and \
             --plain-vtime, not on the other plain modes: ignoring it"
        );
    }

    /*
     * -p is applied by the BPF side only on CPUs whose policy runs
     * schedutil, and the auto path reports the same census at load. A
     * fixed level on a machine governed otherwise is silently inert,
     * which reads as a broken knob, so say which policies it reaches.
     */
    if opts.perf_lvl >= 0 {
        let (schedutil, total) = schedutil_policies();
        if total > 0 && schedutil < total {
            warn!(
                "-p {}: the level only takes effect on schedutil-governed policies \
                 ({schedutil} of {total})",
                opts.perf_lvl
            );
        }
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_clone = shutdown.clone();
    ctrlc::set_handler(move || {
        shutdown_clone.store(true, Ordering::Relaxed);
    })
    .context("Error setting Ctrl-C handler")?;

    let mut monitor = None;
    if let Some(intv) = opts.monitor.or(opts.stats) {
        /*
         * try_from_secs_f64 rejects nan, infinity, negative values and
         * anything that rounds to zero: from_secs_f64 panics on the
         * first three and a zero period spins the monitor.
         */
        let period = Duration::try_from_secs_f64(intv)
            .ok()
            .filter(|d| !d.is_zero())
            .context("--stats/--monitor interval must be a positive number of seconds")?;
        let shutdown_copy = shutdown.clone();
        let jh = std::thread::spawn(move || match stats::monitor(period, shutdown_copy) {
            Ok(_) => {
                debug!("stats monitor thread finished successfully")
            }
            Err(error_object) => {
                warn!(
                    "stats monitor thread finished because of an error {}",
                    error_object
                )
            }
        });
        if opts.monitor.is_some() {
            let _ = jh.join();
            return Ok(());
        }
        monitor = Some(jh);
    }

    let mut open_object = MaybeUninit::uninit();
    loop {
        // Ctrl-C between a restart and the next load: never load and
        // attach a scheduler the operator already asked to stop.
        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        let mut sched = Scheduler::init(&opts, &mut open_object)?;
        if !sched.run(shutdown.clone())?.should_restart() {
            break;
        }
    }

    /*
     * Stop the monitor with the scheduler. Without this the thread
     * outlives run(), across every hotplug restart, and keeps asking a
     * skeleton that is about to be dropped for metrics.
     */
    shutdown.store(true, Ordering::Relaxed);
    if let Some(jh) = monitor {
        let _ = jh.join();
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn cpulist_span_end_reads_ranges_and_singletons() {
        // The kernel's two cpulist forms: a span, and a comma list of
        // singletons and spans. The highest span end is the bound.
        assert_eq!(cpulist_span_end("0-31\n").unwrap(), Some(31));
        assert_eq!(cpulist_span_end("0,2,4-7\n").unwrap(), Some(7));
        assert_eq!(cpulist_span_end("3\n").unwrap(), Some(3));
        assert_eq!(cpulist_span_end("\n").unwrap(), None);
        assert!(cpulist_span_end("0-31x\n").is_err());
    }

    #[test]
    fn has_gpu_open_finds_a_device_node() {
        let root = std::env::temp_dir().join(format!("scx_baby-gpu-{}", std::process::id()));
        for (tgid, target) in [
            (1, "/dev/null"),
            (2, "/dev/dri/renderD128"),
            (3, "/dev/nvidia0"),
            (4, "/home/user/dev/dri/notes"),
        ] {
            let fd = root.join(tgid.to_string()).join("fd");
            std::fs::create_dir_all(&fd).unwrap();
            std::os::unix::fs::symlink("socket:[1]", fd.join("0")).unwrap();
            std::os::unix::fs::symlink(target, fd.join("1")).unwrap();
        }
        let found: Vec<bool> = (1..=5).map(|tgid| has_gpu_open(&root, tgid)).collect();
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(found, [false, true, true, false, false]);
    }

    #[test]
    fn pin_verifier_drains_slots_caches_denials_and_clears_exited() {
        let root = std::env::temp_dir().join(format!("scx_baby-pinv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mk = |tgid: u32, target: &str| {
            let fd = root.join(tgid.to_string()).join("fd");
            std::fs::create_dir_all(&fd).unwrap();
            std::os::unix::fs::symlink(target, fd.join("0")).unwrap();
        };
        for tgid in 1..=7 {
            mk(tgid, "/dev/null");
        }
        mk(8, "/dev/dri/renderD128");

        let mut verifier = PinVerifier::new();
        let mut ask = [1, 2, 3, 4, 5, 6, 7, 8];
        let mut game = 0u32;
        let t0 = Instant::now();

        // Seven non-GPU processes alongside one game: all slots drain and
        // the game is approved in one poll.
        verifier.poll(&root, t0, &mut ask, &mut game);
        assert_eq!(ask, [0; consts_BABY_PIN_ASK_NR as usize]);
        assert_eq!(game, 8);

        // Process 1 opens a GPU late: ignored while inside the deny TTL,
        // picked up once the TTL expires.
        std::os::unix::fs::symlink("/dev/dri/renderD128", root.join("1/fd/1")).unwrap();
        ask[0] = 1;
        verifier.poll(&root, t0 + Duration::from_secs(1), &mut ask, &mut game);
        assert_eq!(game, 8);

        ask[0] = 1;
        verifier.poll(
            &root,
            t0 + PIN_DENY_TTL + Duration::from_secs(1),
            &mut ask,
            &mut game,
        );
        assert_eq!(game, 1);

        // Once the approved process exits, the stale approval is cleared.
        std::fs::remove_dir_all(root.join("1")).unwrap();
        verifier.poll(
            &root,
            t0 + PIN_DENY_TTL + Duration::from_secs(2),
            &mut ask,
            &mut game,
        );
        assert_eq!(game, 0);

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn possible_cpu_ids_takes_the_wider_bound() {
        // A machine whose topology walk counted 12 CPUs but whose id
        // space runs to 31: the BPF side covers every possible id, so
        // the wider bound wins.
        let span = cpulist_span_end("0-31\n").unwrap().unwrap() + 1;
        assert_eq!(12usize.max(span), 32);

        // The sparse form the offline-tail machines publish.
        let span = cpulist_span_end("0,2,4-7\n").unwrap().unwrap() + 1;
        assert_eq!(span, 8);
        assert_eq!(6usize.max(span), 8);

        // And the live path: the sysfs read (or its NotFound fallback)
        // can only widen the parent's bound, never shrink it.
        assert!(possible_cpu_ids().unwrap() >= *NR_CPU_IDS);
    }

    #[test]
    fn deadline_us_outside_the_range_is_rejected() {
        assert!(Opts::try_parse_from(["scx_baby", "-d", "50"]).is_err());
        assert!(Opts::try_parse_from(["scx_baby", "-d", "0"]).is_err());
        assert!(Opts::try_parse_from(["scx_baby", "-d", "100001"]).is_err());

        let ok = Opts::try_parse_from(["scx_baby", "-d", "500"]).unwrap();
        assert_eq!(ok.deadline_us, Some(500));
    }

    /// `gaming` is the flag that changes the dispatch: it selects
    /// --plain-vtime on an 800us slice, an explicit -d still wins, and
    /// the default profile resolves to exactly what it did before.
    #[test]
    fn game_selects_plain_vtime_on_the_800us_slice() {
        let game = Mode::from_opts(
            &Opts::try_parse_from(["scx_baby", "--game"]).unwrap(),
            false,
        );
        assert!(game.gaming);
        assert!(game.plain && game.plain_1x && game.plain_vtime);
        assert!(!game.plain_wake);
        assert_eq!(game.deadline_us, 800);

        let alias = Mode::from_opts(
            &Opts::try_parse_from(["scx_baby", "--profile", "gaming"]).unwrap(),
            false,
        );
        assert!(alias.gaming && alias.plain_vtime);
        assert_eq!(alias.deadline_us, 800);

        let explicit = Mode::from_opts(
            &Opts::try_parse_from(["scx_baby", "--game", "-d", "1000"]).unwrap(),
            false,
        );
        assert!(explicit.plain_vtime);
        assert_eq!(explicit.deadline_us, 1000);

        let default = Mode::from_opts(&Opts::try_parse_from(["scx_baby"]).unwrap(), false);
        assert!(!default.gaming);
        assert!(!default.plain && !default.plain_1x);
        assert!(!default.plain_wake && !default.plain_vtime);
        assert_eq!(default.deadline_us, 1180);

        let bench = Mode::from_opts(
            &Opts::try_parse_from(["scx_baby", "--plain-vtime", "-d", "800"]).unwrap(),
            false,
        );
        assert!(!bench.gaming);
        assert!(bench.plain_vtime);
        assert_eq!(bench.deadline_us, 800);
    }

    /// `--stats` is resolved by the same publish pass as every other
    /// rodata gate, so the synthetic matrix can load the instrument-on
    /// profile production runs.
    #[test]
    fn stats_resolves_from_the_flag_into_the_mode() {
        let default = Mode::from_opts(&Opts::try_parse_from(["scx_baby"]).unwrap(), false);
        assert!(!default.stats);

        let on = Mode::from_opts(
            &Opts::try_parse_from(["scx_baby", "--stats", "1"]).unwrap(),
            false,
        );
        assert!(on.stats);

        let game = Mode::from_opts(
            &Opts::try_parse_from(["scx_baby", "--game", "--stats", "1"]).unwrap(),
            false,
        );
        assert!(game.stats && game.gaming && game.plain_vtime);
        assert_eq!(game.deadline_us, 800);
    }

    /// The wait totals and the lane split are folds over the class
    /// tables, so dropping the five per-purpose BPF globals moves no
    /// reported number. The lane split is gated on `plain`, because the
    /// class counters are not: class 2 and 3 survive under plain, where
    /// the fast-lane count did not.
    #[test]
    fn derived_wait_totals_and_lane_split_fold_the_class_tables() {
        // Depth-minor: entry class * 4 + depth, the layout the BPF side
        // writes and WaitCls already folds.
        let mut n = [0u64; 16];
        let mut ns = [0u64; 16];
        let mut max = [0u64; 16];
        let mut slow = [0u64; 16];
        for c in 0..4u64 {
            for b in 0..4u64 {
                let i = (c * 4 + b) as usize;
                n[i] = (c + 1) * 10 + b;
                ns[i] = (c + 1) * 100 + b;
                max[i] = c * 10 + b;
                slow[i] = u64::from(b > 1);
            }
        }

        let (wn, wns, wmax, wslow) = WaitB::from_cls(&n, &ns, &max, &slow);
        assert_eq!([wn.b0, wn.b1, wn.b2, wn.b3], [100, 104, 108, 112]);
        assert_eq!([wns.b0, wns.b1, wns.b2, wns.b3], [1000, 1004, 1008, 1012]);
        assert_eq!([wmax.b0, wmax.b1, wmax.b2, wmax.b3], [30, 31, 32, 33]);
        assert_eq!([wslow.b0, wslow.b1, wslow.b2, wslow.b3], [0, 0, 4, 4]);

        // Class 2 plus 3 is the fast lane on the default profile; under
        // plain the same census reports every run in the other lane.
        assert_eq!(lane_split(&[5, 6, 7, 8], false), vec![11, 15]);
        assert_eq!(lane_split(&[5, 6, 7, 8], true), vec![26, 0]);
    }

    /// The pin knobs bind their ranges at parse time: at most two slots
    /// (the SMT pair) and a grace window the BPF side sees in
    /// nanoseconds.
    #[test]
    fn pin_knobs_reject_out_of_range_values() {
        assert!(Opts::try_parse_from(["scx_baby", "--pin-max", "0"]).is_err());
        assert!(Opts::try_parse_from(["scx_baby", "--pin-max", "3"]).is_err());
        assert!(Opts::try_parse_from(["scx_baby", "--pin-grace-us", "1000001"]).is_err());

        let one = Opts::try_parse_from(["scx_baby", "--pin-max", "1"]).unwrap();
        assert_eq!(one.pin_max, 1);
        let two = Opts::try_parse_from(["scx_baby", "--pin-max", "2"]).unwrap();
        assert_eq!(two.pin_max, 2);
        assert_eq!(two.pin_grace_us, 20000);
    }

    /// The pin state a case expects: (gaming, plain, plain_1x,
    /// plain_vtime, game_pin, game_auto, deadline_us, pin_grace_ns,
    /// pin_max).
    type PinExpect = (bool, bool, bool, bool, bool, bool, u64, u64, u32);

    /*
     * The pin resolves from the profile and the queue: --game and
     * --profile gaming arm it, --no-game-pin clears it, and an explicit
     * --game-pin arms it on --plain-vtime and, as game mode, on the
     * default profile. The plain modes without the virtual-time queue
     * stay off whatever the flags say, and --game --plain-wake selects
     * that queue, which makes it a pin-on shape the verifier gate has to
     * load. The knobs are rodata the BPF side reads only when the pin is
     * on, so they publish zero whenever it is off.
     */
    #[test]
    fn game_pin_resolves_from_the_profile_and_the_plain_queue() {
        // argv, then the expected PinExpect fields.
        let cases: &[(&[&str], PinExpect)] = &[
            (&[], (false, false, false, false, false, false, 1180, 0, 0)),
            (
                &["--game"],
                (true, true, true, true, true, false, 800, 20_000_000, 2),
            ),
            (
                &["--profile", "gaming"],
                (true, true, true, true, true, false, 800, 20_000_000, 2),
            ),
            (
                &["--game", "--no-game-pin"],
                (true, true, true, true, false, false, 800, 0, 0),
            ),
            (
                &["--profile", "gaming", "--no-game-pin"],
                (true, true, true, true, false, false, 800, 0, 0),
            ),
            (
                &["--plain-vtime"],
                (false, true, true, true, false, false, 1180, 0, 0),
            ),
            (
                &["--plain-vtime", "--game-pin"],
                (false, true, true, true, true, false, 1180, 20_000_000, 2),
            ),
            (
                &["--game-pin"],
                (false, false, false, false, true, true, 1180, 20_000_000, 2),
            ),
            (
                &["--plain-wake", "--game-pin"],
                (false, true, true, false, false, false, 1180, 0, 0),
            ),
            (
                &["--game", "--plain-wake"],
                (true, true, true, true, true, false, 800, 20_000_000, 2),
            ),
        ];

        for (args, want) in cases {
            let mut argv = vec!["scx_baby"];
            argv.extend_from_slice(args);
            let mode = Mode::from_opts(&Opts::try_parse_from(&argv).unwrap(), false);
            let got = (
                mode.gaming,
                mode.plain,
                mode.plain_1x,
                mode.plain_vtime,
                mode.game_pin,
                mode.game_auto,
                mode.deadline_us,
                mode.pin_grace_ns,
                mode.pin_max,
            );

            assert_eq!(got, *want, "{args:?}");
        }

        assert!(Opts::try_parse_from(["scx_baby", "--game-pin", "--no-game-pin"]).is_err());
    }

    /// Game mode is the default profile's alone: a machine that arms it
    /// by itself changes nothing for the other profiles, and the slice it
    /// runs on is the gaming one unless the user asked for a shorter one.
    #[test]
    fn game_mode_arms_itself_on_the_default_profile_only() {
        let mode = |args: &[&str]| {
            let argv = std::iter::once(&"scx_baby").chain(args);
            Mode::from_opts(&Opts::try_parse_from(argv).unwrap(), true)
        };

        let default = mode(&[]);
        assert!(default.game_auto && default.game_pin && !default.plain);
        assert_eq!(
            (default.deadline_us, default.game_slice_ns),
            (1180, 800_000)
        );
        assert_eq!(mode(&["-d", "500"]).game_slice_ns, 500_000);

        let off = mode(&["--no-game-pin"]);
        assert!(!off.game_auto && !off.game_pin);
        assert_eq!(
            (off.game_slice_ns, off.pin_grace_ns, off.pin_max),
            (0, 0, 0)
        );

        for args in [["--game"], ["--plain"], ["--plain-1x"], ["--plain-vtime"]] {
            assert!(!mode(&args).game_auto, "{args:?}");
        }
        assert!(mode(&["--game"]).game_pin);
        assert!(!mode(&["--plain-vtime"]).game_pin);
    }

    /// The seat guard is the default profile's alone, and the BPF side
    /// reads it as `!plain`. The substitution is exact only while
    /// `!plain && !gaming == !plain` holds for every reachable argv:
    /// gaming is the one profile that can set a flag while staying
    /// outside the default, and it implies plain.
    #[test]
    fn seat_guard_resolves_to_the_default_profile_only() {
        let cases: &[&[&str]] = &[
            &[],
            &["--game"],
            &["--profile", "gaming"],
            &["--game", "--no-game-pin"],
            &["--game", "-d", "1000"],
            &["--plain"],
            &["--plain-1x"],
            &["--plain-wake"],
            &["--plain-vtime"],
            &["--plain-vtime", "--game-pin"],
            &["--game", "--plain-wake"],
        ];

        for args in cases {
            let mut argv = vec!["scx_baby"];
            argv.extend_from_slice(args);
            let mode = Mode::from_opts(&Opts::try_parse_from(&argv).unwrap(), false);

            assert_eq!(!mode.plain && !mode.gaming, !mode.plain, "{args:?}");
            assert!(
                !(mode.gaming && !mode.plain),
                "gaming implies plain: {args:?}"
            );
        }
    }

    #[test]
    fn prio_offsets_keep_nice_zero_at_the_base() {
        for deadline_ns in [100_000u64, 500_000, 1_180_000, 10_000_000] {
            let table = scaled_prio_offsets(deadline_ns);
            assert_eq!(table[20], deadline_ns as i64);
        }
    }

    #[test]
    fn negative_nice_offsets_stay_in_the_future() {
        let table = scaled_prio_offsets(100_000);
        // Nice -20 at the smallest accepted -d: the floor, not a
        // deadline in the past.
        assert_eq!(table[0], 10_000);
        // Nice -1 is pulled earlier than the base but stays positive.
        assert!(table[19] > 0 && table[19] < 100_000);
    }

    #[test]
    fn prio_offsets_scale_with_the_deadline() {
        let small = scaled_prio_offsets(1_180_000);
        let large = scaled_prio_offsets(2_360_000);
        assert!(large[0] > small[0]);
        assert_eq!(small[20], 1_180_000);
        assert_eq!(large[20], 2_360_000);
    }

    #[test]
    fn perf_lvl_outside_the_range_is_rejected() {
        assert!(Opts::try_parse_from(["scx_baby", "-p", "-3"]).is_err());
        assert!(Opts::try_parse_from(["scx_baby", "-p", "1025"]).is_err());

        let ok = Opts::try_parse_from(["scx_baby", "-p", "-2"]).unwrap();
        assert_eq!(ok.perf_lvl, -2);
        let ok = Opts::try_parse_from(["scx_baby", "-p", "1024"]).unwrap();
        assert_eq!(ok.perf_lvl, 1024);
    }

    /// A cpufreq class directory under the system temporary directory,
    /// removed when the fixture drops, so a failing assertion leaves
    /// nothing behind. `schedutil_policies_in()` takes the directory as
    /// an argument, so the census can be exercised without a machine
    /// whose governors happen to be the ones under test.
    struct CpufreqFixture {
        root: std::path::PathBuf,
    }

    impl CpufreqFixture {
        fn new(tag: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "scx_baby-cpufreq-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("clock before the epoch")
                    .as_nanos()
            ));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(&root).expect("create fixture root");
            Self { root }
        }

        /// One entry under the fixture root. `governor` writes a
        /// `scaling_governor` file; `None` leaves the policy
        /// governless, the state a driver that owns the policy shows.
        fn entry(&self, name: &str, governor: Option<&str>) {
            let dir = self.root.join(name);
            std::fs::create_dir_all(&dir).expect("create fixture entry");
            if let Some(governor) = governor {
                std::fs::write(dir.join("scaling_governor"), format!("{governor}\n"))
                    .expect("write scaling_governor");
            }
        }
    }

    impl Drop for CpufreqFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    /// The census counts only `policy*` entries, reads the governor the
    /// policy publishes rather than the one it is expected to have, and
    /// treats a governless or unreadable policy as ungoverned.
    #[test]
    fn cpufreq_census_counts_only_governed_policy_entries() {
        let fixture = CpufreqFixture::new("census");
        fixture.entry("policy0", Some("schedutil"));
        fixture.entry("policy1", Some("schedutil"));
        fixture.entry("policy2", Some("powersave"));
        // The kernel writes the name with a newline; the census trims.
        fixture.entry("policy3", Some(" schedutil "));
        // A policy with no governor file at all: ungoverned, counted.
        fixture.entry("policy4", None);
        // Not a policy entry, whatever it contains.
        fixture.entry("cpufreq", Some("schedutil"));

        assert_eq!(schedutil_policies_in(&fixture.root), (3, 5));

        // A root that does not exist reads as a machine with no
        // cpufreq, not as an error.
        assert_eq!(schedutil_policies_in(&fixture.root.join("missing")), (0, 0));

        // The guard removes the tree, so the fixture does not
        // accumulate in the temporary directory across runs.
        let root = fixture.root.clone();
        drop(fixture);
        assert!(!root.exists(), "fixture left behind at {}", root.display());
    }

    /// The automatic level's startup label names the state the BPF side
    /// will find: no policies at all, every policy on schedutil, and
    /// the two mixed cases.
    #[test]
    fn auto_cpuperf_label_names_the_schedutil_census() {
        assert_eq!(auto_cpuperf_text(0, 0), "auto");
        assert_eq!(
            auto_cpuperf_text(0, 8),
            "auto (at load: dormant; no policy governed by schedutil)"
        );
        assert_eq!(auto_cpuperf_text(8, 8), "auto (at load: schedutil active)");
        assert_eq!(
            auto_cpuperf_text(3, 8),
            "auto (at load: schedutil on 3/8 policies)"
        );

        // The label the census just took produces.
        let fixture = CpufreqFixture::new("label");
        fixture.entry("policy0", Some("schedutil"));
        fixture.entry("policy1", Some("powersave"));
        let (schedutil, total) = schedutil_policies_in(&fixture.root);
        assert_eq!(
            auto_cpuperf_text(schedutil, total),
            "auto (at load: schedutil on 1/2 policies)"
        );
    }

    /*
     * Verifier telemetry for the synthetic loads. The kernel reports
     * verified_insns and the xlated and jited program lengths per
     * loaded program, which is the only signal that shows a move
     * changing what the verifier walks. SCX_BABY_VERIFIER_LOG names a
     * file, or holds "1", "true" or "stderr" for stderr; unset or
     * empty leaves the sink cold and every load pays one option test.
     */
    enum VerifierSink {
        Stderr,
        File(std::io::BufWriter<std::fs::File>),
    }

    struct VerifierLog {
        sink: Option<VerifierSink>,
        warned: bool,
    }

    impl VerifierLog {
        fn from_env() -> Self {
            let spec = match std::env::var("SCX_BABY_VERIFIER_LOG") {
                Ok(spec) if !spec.is_empty() => spec,
                _ => {
                    return Self {
                        sink: None,
                        warned: false,
                    };
                }
            };
            let sink = match spec.as_str() {
                "1" | "true" | "stderr" => VerifierSink::Stderr,
                path => match std::fs::File::create(path) {
                    Ok(file) => VerifierSink::File(std::io::BufWriter::new(file)),
                    Err(error) => {
                        eprintln!("SCX_BABY_VERIFIER_LOG={path}: {error}, using stderr");
                        VerifierSink::Stderr
                    }
                },
            };
            Self {
                sink: Some(sink),
                warned: false,
            }
        }

        fn enabled(&self) -> bool {
            self.sink.is_some()
        }

        fn record(
            &mut self,
            shape: &str,
            width: usize,
            prog: &str,
            info: &libbpf_sys::bpf_prog_info,
        ) {
            let row = |out: &mut dyn std::io::Write| {
                writeln!(
                    out,
                    "{shape},{width},{prog},{},{},{}",
                    info.verified_insns, info.xlated_prog_len, info.jited_prog_len
                )
            };
            match self.sink.as_mut() {
                None => {}
                Some(VerifierSink::Stderr) => {
                    let _ = row(&mut std::io::stderr());
                }
                Some(VerifierSink::File(file)) => {
                    let _ = row(file);
                }
            }
        }

        /* baby_enqueue is the program closest to the -E2BIG budget. */
        fn warn_if_hot(&mut self, info: &libbpf_sys::bpf_prog_info) {
            if self.warned || info.verified_insns <= 900_000 {
                return;
            }
            self.warned = true;
            eprintln!(
                "scx_baby: baby_enqueue verified_insns {} is within 10% of the 1M budget",
                info.verified_insns
            );
        }

        fn finish(&mut self) {
            if let Some(VerifierSink::File(file)) = self.sink.as_mut() {
                let _ = file.flush();
            }
        }
    }

    /*
     * A real machine's topology at its own width: the tier sets and the
     * per-CPU cache ids the target publishes. `llc`, `l2`, `core` and
     * `sibling` are 1-based like the rodata the BPF side compares, and
     * `sibling` is 0 where the machine has no SMT.
     */
    struct RealTopo {
        big: &'static [usize],
        little: &'static [usize],
        lp: &'static [usize],
        llc: &'static [u32],
        l2: &'static [u32],
        core: &'static [u32],
        sibling: &'static [u32],
        nr_llc_ids: u64,
    }

    /*
     * H225: 4 P + 8 E + 2 LP-E (Core Ultra 5 225H). LLC 1 holds CPUs
     * 0..11 and the LP islands sit on LLC 2; the P cores have private
     * L2s, the E cores two groups of four, the islands one; no SMT.
     */
    const H225_BIG: [usize; 4] = [0, 1, 2, 3];
    const H225_LITTLE: [usize; 8] = [4, 5, 6, 7, 8, 9, 10, 11];
    const H225_LP: [usize; 2] = [12, 13];
    const H225_LLC: [u32; 14] = [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2];
    const H225_L2: [u32; 14] = [1, 2, 3, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7];
    const H225_CORE: [u32; 14] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
    const H225_SIB: [u32; 14] = [0; 14];

    /*
     * Homo12: twelve identical cores on one LLC, SMT pairs sharing an
     * L2, and nothing in the little or LP tiers.
     */
    const HOMO12_BIG: [usize; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
    const HOMO12_LLC: [u32; 12] = [1; 12];
    const HOMO12_L2: [u32; 12] = [1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6];
    const HOMO12_CORE: [u32; 12] = [1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6];
    const HOMO12_SIB: [u32; 12] = [2, 1, 4, 3, 6, 5, 8, 7, 10, 9, 12, 11];

    /*
     * H12900: a 24-thread hybrid with SMT, sixteen P threads over eight
     * cores and eight E cores without it. One LLC; each P core has a
     * private L2 shared by its pair, the E cores sit in two clusters of
     * four, and the sibling table pairs only the P threads.
     */
    const H12900_BIG: [usize; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    const H12900_LITTLE: [usize; 8] = [16, 17, 18, 19, 20, 21, 22, 23];
    const H12900_LLC: [u32; 24] = [1; 24];
    const H12900_L2: [u32; 24] = [
        1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 9, 9, 10, 10, 10, 10,
    ];
    const H12900_CORE: [u32; 24] = [
        1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 10, 11, 12, 13, 14, 15, 16,
    ];
    const H12900_SIB: [u32; 24] = [
        2, 1, 4, 3, 6, 5, 8, 7, 10, 9, 12, 11, 14, 13, 16, 15, 0, 0, 0, 0, 0, 0, 0, 0,
    ];

    /*
     * Nosmt5600: the 6C/12T part booted with SMT off, so ids 6..11 are
     * offline while the width stays 12. The id-indexed tables leave the
     * offline half at their unfilled zero instead of shifting the live
     * CPUs down, which is the shape a hotplug tail produces.
     */
    const NOSMT5600_BIG: [usize; 6] = [0, 1, 2, 3, 4, 5];
    const NOSMT5600_LLC: [u32; 12] = [1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0];
    const NOSMT5600_L2: [u32; 12] = [1, 2, 3, 4, 5, 6, 0, 0, 0, 0, 0, 0];
    const NOSMT5600_CORE: [u32; 12] = [1, 2, 3, 4, 5, 6, 0, 0, 0, 0, 0, 0];
    const NOSMT5600_SIB: [u32; 12] = [0; 12];

    // Load only, never attach: the synthetic shapes drive no live
    // scheduler. The topology counts are rodata, so the BPF loops and
    // bounds checks are verified against the synthetic width too, and
    // both hybrid-gate arms are exercised by publishing a tier split
    // for every shape. The plain flags, the game pin, the profile and
    // the frequency level are rodata as well, so every combination
    // `Mode::from_opts` can produce is loaded with its production
    // rodata: a branch the verifier prunes when a flag is off is still
    // checked when it is on, and a reachable combination left out of
    // the matrix is a load-time regression waiting for the kernel that
    // trips it.
    fn load_synthetic(
        shape: &str,
        args: &str,
        nr_cpus: usize,
        real: Option<&RealTopo>,
        log: &mut VerifierLog,
    ) -> anyhow::Result<()> {
        /*
         * The topology tables are BABY_MAX_CPUS long and the BPF side
         * masks the cpu with BABY_MAX_CPUS - 1, so a width past the
         * table publishes a topology the program never sees. init()
         * rejects that width for the host; the synthetic widths need
         * the same bound.
         */
        ensure!(
            nr_cpus <= consts_BABY_MAX_CPUS as usize,
            "scx_baby supports at most {} CPU IDs, this shape asks for {}",
            consts_BABY_MAX_CPUS,
            nr_cpus
        );
        let mut object = MaybeUninit::uninit();
        let builder = BpfSkelBuilder::default();
        let mut skel = scx_ops_open!(builder, &mut object, baby_ops, None)?;
        /*
         * Resolve the shape through the real parser, so this load
         * publishes the rodata that argv publishes in production. A
         * second, hand-kept flag list is what lets a reachable profile
         * go unloaded.
         */
        let mut argv = vec!["scx_baby"];
        argv.extend(args.split_whitespace());
        let opts = Opts::try_parse_from(&argv)?;
        let mode = Mode::from_opts(&opts, false);
        let ro = skel.maps.rodata_data.as_mut().unwrap();
        publish_mode(ro, &mode);
        /* -2 (off), -1 (auto) and a fixed level each verify differently. */
        ro.cpuperf_lvl = opts.perf_lvl;
        ro.nr_cpu_ids = nr_cpus as u64;
        ro.vtime_lag_ns = 20_000_000;
        /*
         * The tier sets this load publishes. The ladder splits in half
         * and has no island; a real shape carries the sets its machine
         * reports, so the hybrid and LP arms are live at the widths that
         * machine runs.
         */
        let classes = match real {
            None => CoreClasses {
                big: (0..nr_cpus / 2).collect(),
                little: (nr_cpus / 2..nr_cpus).collect(),
                lp: Vec::new(),
            },
            Some(topo) => CoreClasses {
                big: topo.big.to_vec(),
                little: topo.little.to_vec(),
                lp: topo.lp.to_vec(),
            },
        };
        ro.nr_big_cpus = classes.big.len() as u64;
        ro.nr_little_cpus = classes.little.len() as u64;
        match real {
            None => {
                /*
                 * Two node-ish halves, eight LLCs, per-pair L2 groups
                 * and SMT pairs - a denser distance ladder than any
                 * real host of this size.
                 */
                ro.nr_node_ids = 2;
                ro.nr_llc_ids = nr_cpus.min(8) as u64;
                for cpu in 0..nr_cpus.min(ro.topo_node.len()) {
                    ro.topo_node[cpu] = if cpu < nr_cpus / 2 { 1 } else { 2 };
                    ro.topo_llc[cpu] = (cpu % 8) as u32 + 1;
                    ro.topo_l2[cpu] = (cpu / 2) as u32 + 1;
                    ro.topo_core[cpu] = (cpu / 2) as u32 + 1;
                }
            }
            Some(topo) => {
                ro.nr_node_ids = 1;
                ro.nr_llc_ids = topo.nr_llc_ids;
                for cpu in 0..nr_cpus.min(ro.topo_node.len()) {
                    ro.topo_node[cpu] = 1;
                    ro.topo_llc[cpu] = topo.llc[cpu];
                    ro.topo_l2[cpu] = topo.l2[cpu];
                    ro.topo_core[cpu] = topo.core[cpu];
                }
            }
        }
        /*
         * The sibling table production fills from the core map. A
         * synthetic shape has no core map: pair the ladder's cores
         * lsb-first, and let a real shape's own table say where SMT is.
         */
        for cpu in 0..nr_cpus.min(ro.topo_sibling.len()) {
            ro.topo_sibling[cpu] = match real {
                Some(topo) => topo.sibling[cpu],
                None if nr_cpus >= 2 && (cpu ^ 1) < nr_cpus => (cpu ^ 1) as u32 + 1,
                None => 0,
            };
        }
        let mut loaded = scx_ops_load!(skel, baby_ops, uei)?;
        /*
         * The tier masks are written by test_running enable_core_class
         * on a live CPU id, so only a shape that fits inside the host's
         * CPU ids can publish them. The load cost is the same either
         * way; this covers the program's inputs, not the verifier.
         */
        if nr_cpus <= *NR_CPU_IDS {
            Scheduler::publish_core_classes(&mut loaded, &classes)?;
        }
        if log.enabled() {
            use libbpf_rs::skel::Skel as _;
            use std::os::fd::AsFd as _;
            use std::os::fd::AsRawFd as _;

            for prog in loaded.object().progs() {
                let mut info = libbpf_sys::bpf_prog_info::default();
                let mut size = std::mem::size_of::<libbpf_sys::bpf_prog_info>() as u32;
                let fd = prog.as_fd().as_raw_fd();
                if unsafe { libbpf_sys::bpf_prog_get_info_by_fd(fd, &mut info, &mut size) } < 0 {
                    continue;
                }
                let name = prog.name().to_string_lossy();
                log.record(shape, nr_cpus, &name, &info);
                if name == "baby_enqueue" {
                    log.warn_if_hot(&info);
                }
            }
        }
        drop(loaded);
        Ok(())
    }

    #[test]
    #[ignore = "requires BPF load capabilities and a sched_ext kernel"]
    fn verifier_load_synthetic_topologies() -> anyhow::Result<()> {
        libbpf_rs::set_print(Some((libbpf_rs::PrintLevel::Warn, |_, message| {
            eprint!("{message}");
        })));

        let mut failures = Vec::new();
        let mut log = VerifierLog::from_env();
        /*
         * Every tuple Mode::from_opts can produce, named by the argv
         * that produces it, at three widths: a reachable
         * combination that is missing here is a load the verifier
         * never sees. The stats pair arms the instrument no profile
         * tuple resolves, and the four frequency-level rows publish
         * -p 0 and -p -2 under both profiles, because cpuperf_lvl is
         * const volatile and the power programs branch on it.
         *
         * Every row that leaves -p at -1 also loads read_schedutil_cap(),
         * so the matrix is the only place the load is exercised against
         * the target BTF's sugov_policy and sugov_cpu:
         * bpf_core_type_exists(struct sugov_policy) and the
         * bpf_core_field_exists() tests are what let a kernel without
         * them load with the ledger dormant instead of failing the
         * relocation, and a field rename on the target shows up as a
         * load failure only in those rows.
         */
        for (shape, args) in [
            /* default */
            ("default", ""),
            /* The default profile with game mode armed. */
            ("--game-pin", "--game-pin"),
            ("game-pin+stats", "--game-pin --stats 1"),
            ("game-pin+pin1", "--game-pin --pin-max 1"),
            ("game-pin+p_off", "--game-pin -p -2"),
            ("--plain", "--plain"),
            ("--plain-1x", "--plain-1x"),
            ("--plain-wake", "--plain-wake"),
            ("--plain-vtime", "--plain-vtime"),
            ("--plain-wake --plain-vtime", "--plain-wake --plain-vtime"),
            ("--plain-vtime --game-pin", "--plain-vtime --game-pin"),
            (
                "--plain-wake --plain-vtime --game-pin",
                "--plain-wake --plain-vtime --game-pin",
            ),
            ("--game --no-game-pin", "--game --no-game-pin"),
            ("--game", "--game"),
            (
                "--game --no-game-pin --plain-wake",
                "--game --no-game-pin --plain-wake",
            ),
            ("--game --plain-wake", "--game --plain-wake"),
            /* The pin's one-slot shape: a narrower rodata tuple. */
            ("game+pin1", "--game --pin-max 1"),
            /*
             * The stats instrument on the two profiles that ship. The
             * interval is inert at load: only stats_enabled is rodata.
             */
            ("default+stats", "--stats 1"),
            ("--game+stats", "--game --stats 1"),
            /* A rising wake on the gaming queue with the instrument on. */
            ("game+wake+stats", "--game --plain-wake --stats 1"),
            /*
             * The frequency level: 0 (min) and -2 (off), on top of the
             * -1 (auto) every row above now publishes.
             */
            ("default+p0", "-p 0"),
            ("default+p_off", "-p -2"),
            ("game+p0", "--game -p 0"),
            ("game+p_off", "--game -p -2"),
        ] {
            for nr_cpus in [1usize, 14, 128] {
                if let Err(error) = load_synthetic(shape, args, nr_cpus, None, &mut log) {
                    failures.push(format!("{nr_cpus} CPUs {shape}: {error:#}"));
                }
            }
        }
        /*
         * The two deployed shapes at their own widths, on the profiles
         * the fleet ships. A ladder of the same width is a different
         * topology: one LLC with SMT pairs, or a 4+8+2 split whose LP
         * islands sit on an LLC of their own.
         */
        let real = [
            (
                "Homo12",
                RealTopo {
                    big: &HOMO12_BIG,
                    little: &[],
                    lp: &[],
                    llc: &HOMO12_LLC,
                    l2: &HOMO12_L2,
                    core: &HOMO12_CORE,
                    sibling: &HOMO12_SIB,
                    nr_llc_ids: 1,
                },
            ),
            (
                "H225",
                RealTopo {
                    big: &H225_BIG,
                    little: &H225_LITTLE,
                    lp: &H225_LP,
                    llc: &H225_LLC,
                    l2: &H225_L2,
                    core: &H225_CORE,
                    sibling: &H225_SIB,
                    nr_llc_ids: 2,
                },
            ),
            (
                "H12900",
                RealTopo {
                    big: &H12900_BIG,
                    little: &H12900_LITTLE,
                    lp: &[],
                    llc: &H12900_LLC,
                    l2: &H12900_L2,
                    core: &H12900_CORE,
                    sibling: &H12900_SIB,
                    nr_llc_ids: 1,
                },
            ),
            (
                "Nosmt5600",
                RealTopo {
                    big: &NOSMT5600_BIG,
                    little: &[],
                    lp: &[],
                    llc: &NOSMT5600_LLC,
                    l2: &NOSMT5600_L2,
                    core: &NOSMT5600_CORE,
                    sibling: &NOSMT5600_SIB,
                    nr_llc_ids: 1,
                },
            ),
        ];
        for (shape, topo) in &real {
            let nr_cpus = topo.llc.len();
            for (profile, args) in [
                ("default", ""),
                ("--game-pin", "--game-pin"),
                ("--game", "--game"),
                ("default+stats", "--stats 1"),
                ("--game-pin+stats", "--game-pin --stats 1"),
                ("--game+stats", "--game --stats 1"),
            ] {
                let label = format!("{shape} {profile}");
                if let Err(error) = load_synthetic(&label, args, nr_cpus, Some(topo), &mut log) {
                    failures.push(format!("{nr_cpus} CPUs {label}: {error:#}"));
                }
            }
        }
        log.finish();
        anyhow::ensure!(failures.is_empty(), "{}", failures.join("\n"));
        Ok(())
    }
}
