// SPDX-License-Identifier: MIT
//! Full-system fuzzer for soc2qemu ports, driven by a generated harness.toml.
//!
//! Snapshot at `target.start`, deliver each input, run until `target.end` (ok) or any other
//! stop (crash; `target.crashes` are breakpoints on known fault paths). Input delivery:
//! - buffer mode: the input is written to RAM at `target.input`.
//! - mmio mode: the input is written to the window of the `soc2qemu-fuzz-mmio` QEMU device
//!   (`target.mmio_buf`), which answers firmware reads of one peripheral with it. Running out
//!   of input ends the run cleanly (SyncExit).
//! Crashes are deduplicated by signature (see `Signature`): only the first input per
//! signature is saved. Cortex-M: stacked PC + CFSR. RISC-V: mepc + mcause.
//! An optional `dict` (AFL format) feeds LibAFL's token mutations.
//!
//!     soc2qemu-fuzz <harness.toml>                      fuzz
//!     soc2qemu-fuzz <harness.toml> --replay <input>     run one input, report how it stopped
//!     soc2qemu-fuzz <harness.toml> --triage <dir>       group saved crashes by signature,
//!                                                      keep the smallest per group in
//!                                                      <harness dir>/crashes-unique/
//!
//! Fuzzing loop adapted from LibAFL's `fuzzers/full_system/qemu_baremetal/src/fuzzer_low_level.rs`
//! (LibAFL 0.16.1, Apache-2.0 OR MIT; used under MIT, see NOTICE).
use core::time::Duration;
use std::{
    collections::BTreeMap,
    env, fs,
    path::PathBuf,
    process,
    sync::mpsc::{self, RecvTimeoutError},
    thread,
};

use libafl::{
    corpus::{Corpus, InMemoryCorpus, OnDiskCorpus},
    events::{launcher::Launcher, EventConfig},
    executors::ExitKind,
    feedback_and_fast, feedback_or, feedback_or_fast,
    feedbacks::{CrashFeedback, MaxMapFeedback, NewHashFeedback, TimeFeedback, TimeoutFeedback},
    fuzzer::{Fuzzer, StdFuzzer},
    inputs::{BytesInput, HasTargetBytes},
    monitors::MultiMonitor,
    mutators::{
        havoc_mutations::havoc_mutations,
        scheduled::{tokens_mutations, HavocScheduledMutator},
        Tokens,
    },
    observers::{CanTrack, HitcountsMapObserver, TimeObserver, ValueObserver, VariableMapObserver},
    schedulers::{IndexesLenTimeMinimizerScheduler, QueueScheduler},
    stages::StdMutationalStage,
    state::{HasCorpus, StdState},
    Error, HasMetadata,
};
use libafl_bolts::{
    core_affinity::Cores,
    current_nanos,
    ownedref::{OwnedMutSlice, OwnedRef},
    rands::StdRand,
    shmem::{ShMemProvider, StdShMemProvider},
    tuples::{tuple_list, Merge},
};
use libafl_qemu::{
    command::NopCommandManager, executor::QemuExecutor, modules::edges::StdEdgeCoverageModuleBuilder,
    Emulator, FastSnapshotPtr, GuestAddr, GuestPhysAddr, NopEmulatorDriver, NopSnapshotManager, Qemu,
    QemuExitError, QemuExitReason, QemuShutdownCause, Regs,
    sys::libafl_exit_request_timeout,
};
use libafl_targets::{edges_map_mut_ptr, EDGES_MAP_DEFAULT_SIZE, MAX_EDGES_FOUND};
use serde::Deserialize;

#[derive(Deserialize)]
struct Harness {
    soc: String,
    /// soc2qemu spec profile: "m" enables Cortex-M fault signatures.
    #[serde(default)]
    #[cfg_attr(not(feature = "arm"), allow(dead_code))]
    profile: String,
    qemu_args: Vec<String>,
    /// AFL-format dictionary for the token mutations (gen.py writes dict.txt).
    #[serde(default)]
    dict: Option<String>,
    target: Target,
}

#[derive(Deserialize)]
struct Target {
    start: u64,
    /// 0: no end point (MMIO mode runs end when the input runs out).
    #[serde(default)]
    end: u64,
    crashes: Vec<u64>,
    /// "buffer" (default) or "mmio".
    #[serde(default)]
    mode: String,
    /// Buffer mode: RAM address of the input buffer.
    #[serde(default)]
    input: u64,
    /// MMIO mode: guest-physical address of the device's input window.
    #[serde(default)]
    mmio_buf: u64,
    input_max_len: usize,
    timeout_ms: u64,
}

/// Header of the soc2qemu-fuzz-mmio input window: magic, length, cursor, reserved.
const MMIO_MAGIC: u32 = 0x4651_3253;
const MMIO_HDR: usize = 16;

/// Puts one input where the firmware will read it.
unsafe fn deliver(qemu: Qemu, t: &Target, input: &[u8]) {
    let buf = &input[..input.len().min(t.input_max_len)];
    if t.mode == "mmio" {
        let mut win = Vec::with_capacity(MMIO_HDR + buf.len());
        win.extend_from_slice(&MMIO_MAGIC.to_le_bytes());
        win.extend_from_slice(&(buf.len() as u32).to_le_bytes());
        win.extend_from_slice(&[0u8; 8]);
        win.extend_from_slice(buf);
        unsafe { qemu.write_phys_mem(t.mmio_buf as GuestPhysAddr, &win) };
    } else {
        unsafe { qemu.write_phys_mem(t.input as GuestPhysAddr, buf) };
    }
}

/// Cortex-M Configurable Fault Status Register (UFSR:BFSR:MMFSR).
#[cfg(feature = "arm")]
const CFSR: GuestAddr = 0xE000_ED28;

unsafe extern "C" {
    /// From qemu/soc2qemu-fuzz-mmio.c (installed into every tree fuzz.sh builds): gdb register
    /// number of a named register, or -1. libafl_qemu's `Regs` has neither the Cortex-M PSP nor
    /// RISC-V CSRs.
    fn soc2qemu_fuzz_reg_index(cpu_index: i32, name: *const core::ffi::c_char) -> i32;
}

/// gdb register number of a named register on CPU 0, looked up once per cell.
fn named_reg(cell: &std::sync::OnceLock<i32>, name: &core::ffi::CStr) -> Option<i32> {
    let n = *cell.get_or_init(|| unsafe { soc2qemu_fuzz_reg_index(0, name.as_ptr()) });
    (n >= 0).then_some(n)
}

#[cfg(feature = "arm")]
fn psp_reg() -> Option<i32> {
    static PSP: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
    named_reg(&PSP, c"psp")
}

/// Hash of the last crash's signature, read by the dedup observer. Only the fuzzing client's
/// single thread touches it.
static mut CRASH_SIG: u64 = 0;

/// What a stop looked like, as precisely as the architecture lets us tell.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Signature {
    /// Clean finish at the end breakpoint.
    Ok,
    /// Cortex-M fault: faulting PC from the exception frame on the main stack, plus CFSR.
    #[cfg_attr(not(feature = "arm"), allow(dead_code))]
    MFault { pc: GuestAddr, cfsr: u32 },
    /// Cortex-M fault taken on the process stack whose frame couldn't be read (no PSP).
    #[cfg_attr(not(feature = "arm"), allow(dead_code))]
    MFaultPsp { cfsr: u32 },
    /// RISC-V trap: mepc + mcause. mtval (the address or instruction) is left out so one bug
    /// reached with different addresses stays one signature.
    #[cfg_attr(not(any(feature = "riscv32", feature = "riscv64")), allow(dead_code))]
    Trap { pc: GuestAddr, cause: u64 },
    /// Any other stop (crash breakpoint without fault info, unexpected breakpoint, QEMU exit).
    Stop { kind: &'static str, pc: GuestAddr },
    /// No end, crash or end of input within timeout_ms: a hang, or firmware that stopped
    /// reading input (e.g. a shell command waiting for a terminal reply). One signature for
    /// all of them, since where a wall-clock timeout lands is arbitrary.
    Timeout,
}

impl Signature {
    fn describe(&self) -> String {
        match self {
            Signature::Ok => "ok".into(),
            Signature::MFault { pc, cfsr } => format!("fault pc={pc:#x} cfsr={cfsr:#010x} ({})", cfsr_names(*cfsr)),
            Signature::MFaultPsp { cfsr } => format!("fault pc=? (process stack) cfsr={cfsr:#010x} ({})", cfsr_names(*cfsr)),
            Signature::Trap { pc, cause } => format!("trap pc={pc:#x} mcause={cause:#x} ({})", mcause_name(*cause)),
            Signature::Stop { kind, pc } => format!("{kind} pc={pc:#x}"),
            Signature::Timeout => "timeout".into(),
        }
    }

    /// Stable within a build; FNV-1a over the description.
    fn hash(&self) -> u64 {
        self.describe()
            .bytes()
            .fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100_0000_01b3))
    }

    fn short(&self) -> String {
        match self {
            Signature::MFault { pc, cfsr } => format!("pc{pc:x}-cfsr{cfsr:x}"),
            Signature::MFaultPsp { cfsr } => format!("psp-cfsr{cfsr:x}"),
            Signature::Trap { pc, cause } => format!("pc{pc:x}-mcause{cause:x}"),
            Signature::Stop { kind, pc } => format!("{kind}-pc{pc:x}"),
            Signature::Timeout => "timeout".into(),
            Signature::Ok => "ok".into(),
        }
    }
}

/// RISC-V privileged spec, mcause exception codes (interrupts have the top bit set).
fn mcause_name(cause: u64) -> String {
    let code = cause & 0xffff;
    // bit 31 on RV32, bit 63 on RV64; exception codes never reach bit 31.
    if cause & (1 << 31) != 0 || cause >> 63 != 0 {
        return format!("interrupt {code}");
    }
    let name = match code {
        0 => "instruction address misaligned",
        1 => "instruction access fault",
        2 => "illegal instruction",
        3 => "breakpoint",
        4 => "load address misaligned",
        5 => "load access fault",
        6 => "store address misaligned",
        7 => "store access fault",
        8 => "ecall from U",
        9 => "ecall from S",
        11 => "ecall from M",
        12 => "instruction page fault",
        13 => "load page fault",
        15 => "store page fault",
        _ => "other",
    };
    name.into()
}

fn cfsr_names(cfsr: u32) -> String {
    const BITS: [(u32, &str); 17] = [
        (0, "IACCVIOL"), (1, "DACCVIOL"), (3, "MUNSTKERR"), (4, "MSTKERR"), (5, "MLSPERR"),
        (8, "IBUSERR"), (9, "PRECISERR"), (10, "IMPRECISERR"), (11, "UNSTKERR"), (12, "STKERR"),
        (13, "LSPERR"), (16, "UNDEFINSTR"), (17, "INVSTATE"), (18, "INVPC"), (19, "NOCP"),
        (24, "UNALIGNED"), (25, "DIVBYZERO"),
    ];
    let names: Vec<&str> = BITS.iter().filter(|(b, _)| cfsr & (1 << b) != 0).map(|(_, n)| *n).collect();
    if names.is_empty() { "none".into() } else { names.join("|") }
}

/// Reads the stop state after `qemu.run()` returned at a breakpoint.
fn classify(qemu: Qemu, h: &Harness, end: GuestAddr, crash_pcs: &[GuestAddr]) -> Signature {
    let Some(cpu) = qemu.cpu_from_index(0) else {
        return Signature::Stop { kind: "stop", pc: 0 };
    };
    let reg = |r: Regs| cpu.read_reg(r).map(|v| v as GuestAddr).unwrap_or(0);
    let pc = reg(Regs::Pc);
    if end != 0 && pc == end {
        return Signature::Ok;
    }
    #[cfg(any(feature = "riscv32", feature = "riscv64"))]
    if crash_pcs.contains(&pc) {
        static MEPC: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
        static MCAUSE: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
        let csr = |cell, name| named_reg(cell, name).and_then(|n| cpu.read_reg(n).ok());
        if let (Some(epc), Some(cause)) = (csr(&MEPC, c"mepc"), csr(&MCAUSE, c"mcause")) {
            return Signature::Trap { pc: epc as GuestAddr, cause: cause as u64 };
        }
    }
    #[cfg(not(feature = "arm"))]
    let _ = h;
    #[cfg(feature = "arm")]
    if h.profile == "m" && crash_pcs.contains(&pc) {
        let mut word = [0u8; 4];
        let cfsr = cpu.read_mem(CFSR, &mut word).map(|_| u32::from_le_bytes(word)).unwrap_or(0);
        let exc_return = reg(Regs::Lr);
        // EXC_RETURN bit 2 set: the frame was pushed on PSP (RTOS threads), else on MSP (= SP
        // in the handler). Only valid at the vector entry, where LR still holds EXC_RETURN.
        let sp = if exc_return & 0xffff_ff00 == 0xffff_ff00 && exc_return & 0x4 != 0 {
            match psp_reg().and_then(|n| cpu.read_reg(n).ok()) {
                Some(psp) => psp as GuestAddr,
                None => return Signature::MFaultPsp { cfsr },
            }
        } else {
            reg(Regs::Sp)
        };
        // Basic and extended frames both keep the return address at SP + 24.
        if cpu.read_mem(sp + 24, &mut word).is_ok() {
            return Signature::MFault { pc: u32::from_le_bytes(word) as GuestAddr, cfsr };
        }
    }
    let kind = if crash_pcs.contains(&pc) { "crash-bp" } else { "stop" };
    Signature::Stop { kind, pc }
}

pub fn main() {
    env_logger::init();

    let args: Vec<String> = env::args().collect();
    let harness_path = PathBuf::from(
        args.get(1)
            .cloned()
            .or_else(|| env::var("HARNESS").ok())
            .expect("usage: soc2qemu-fuzz <harness.toml> [--replay <input> | --triage <dir>]"),
    );
    let harness_dir = harness_path.parent().unwrap().to_path_buf();
    let h: Harness = toml::from_str(&fs::read_to_string(&harness_path).expect("read harness.toml"))
        .expect("parse harness.toml");

    match args.get(2).map(String::as_str) {
        Some("--replay") => {
            let path = PathBuf::from(args.get(3).expect("--replay needs an input file"));
            let mut r = Runner::new(&h);
            let (sig, exit) = r.run(&fs::read(&path).expect("read input"));
            println!("replay: {} -> {} [{exit}]", path.display(), sig.describe());
            return;
        }
        Some("--triage") => {
            triage(&h, &PathBuf::from(args.get(3).expect("--triage needs a directory")), &harness_dir.join("crashes-unique"));
            return;
        }
        Some(other) => panic!("unknown option {other}"),
        None => {}
    }
    fuzz(&h, &harness_dir);
}

/// QEMU arguments for replay/triage: with SERIAL=<file> in the environment, the first serial
/// port goes to that file instead of nowhere, to see what the firmware printed.
fn replay_args(args: &[String]) -> Vec<String> {
    let mut out = args.to_vec();
    if let Ok(path) = env::var("SERIAL") {
        if let Some(i) = out.iter().position(|a| a == "-serial") {
            out[i + 1] = format!("file:{path}");
        }
    }
    out
}

/// One QEMU instance stopped at the snapshot point, for replay and triage.
struct Runner<'h> {
    h: &'h Harness,
    qemu: Qemu,
    snap: FastSnapshotPtr,
    _emulator: Emulator<(), NopCommandManager, NopEmulatorDriver, (), BytesInput, (), NopSnapshotManager>,
}

impl<'h> Runner<'h> {
    fn new(h: &'h Harness) -> Self {
        // No fuzzer here, so nothing infers the input/state types; no modules or state needed.
        let emulator: Emulator<(), NopCommandManager, NopEmulatorDriver, (), BytesInput, (), NopSnapshotManager> =
            Emulator::empty()
                .qemu_parameters(replay_args(&h.qemu_args))
                .modules(tuple_list!())
                .build()
                .expect("start QEMU");
        let qemu = emulator.qemu();
        let start = h.target.start as GuestAddr;
        unsafe {
            qemu.set_breakpoint(start);
            match qemu.run() {
                Ok(QemuExitReason::Breakpoint(_)) => {}
                e => panic!("did not reach start {start:#x}: {e:?}"),
            }
            qemu.remove_breakpoint(start);
        }
        if h.target.end != 0 {
            qemu.set_breakpoint(h.target.end as GuestAddr);
        }
        for &pc in &h.target.crashes {
            qemu.set_breakpoint(pc as GuestAddr);
        }
        let snap = qemu.create_fast_snapshot(true);
        Self { h, qemu, snap, _emulator: emulator }
    }

    /// Run one input from the snapshot; returns its signature and the raw exit for display.
    fn run(&mut self, input: &[u8]) -> (Signature, String) {
        let t = &self.h.target;
        let crash_pcs: Vec<GuestAddr> = t.crashes.iter().map(|&a| a as GuestAddr).collect();
        unsafe {
            deliver(self.qemu, t, input);
            // Same timeout as fuzzing. The fuzzer's executor requests it from a signal handler;
            // here a watchdog thread does (it only sets a flag and wakes QEMU's main loop).
            let (done, wait) = mpsc::channel::<()>();
            let limit = Duration::from_millis(t.timeout_ms);
            let watchdog = thread::spawn(move || {
                if wait.recv_timeout(limit) == Err(RecvTimeoutError::Timeout) {
                    libafl_exit_request_timeout();
                }
            });
            let exit = self.qemu.run();
            let _ = done.send(());
            let _ = watchdog.join();
            let sig = match &exit {
                Ok(QemuExitReason::Breakpoint(_)) => classify(self.qemu, self.h, t.end as GuestAddr, &crash_pcs),
                Ok(QemuExitReason::SyncExit) => Signature::Ok,
                Ok(QemuExitReason::Timeout) => Signature::Timeout,
                _ => Signature::Stop { kind: "exit", pc: 0 },
            };
            self.qemu.restore_fast_snapshot(self.snap);
            (sig, format!("{exit:?}"))
        }
    }
}

fn triage(h: &Harness, dir: &PathBuf, out: &PathBuf) {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .expect("read crash dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_file() && !p.file_name().unwrap().to_string_lossy().starts_with('.'))
        .collect();
    files.sort();
    let mut r = Runner::new(h);
    let mut groups: BTreeMap<Signature, Vec<(usize, PathBuf)>> = BTreeMap::new();
    for f in files {
        let data = fs::read(&f).expect("read input");
        let (sig, _) = r.run(&data);
        groups.entry(sig).or_default().push((data.len(), f));
    }
    fs::create_dir_all(out).expect("create output dir");
    let crashing = groups.keys().filter(|s| !matches!(s, Signature::Ok | Signature::Timeout)).count();
    println!("{crashing} unique crash signature(s):");
    for (sig, mut inputs) in groups {
        inputs.sort();
        let (len, best) = &inputs[0];
        if sig == Signature::Ok {
            println!("  {:>4} input(s) no longer crash", inputs.len());
            continue;
        }
        if sig == Signature::Timeout {
            // Not counted as a crash: hangs and firmware that stopped reading input look alike.
            let name = format!("timeout-{}", best.file_name().unwrap().to_string_lossy());
            fs::copy(best, out.join(&name)).expect("copy input");
            println!("  {:>4} input(s) time out (a hang, or input left unread)  smallest {len} bytes -> {}",
                     inputs.len(), out.join(&name).display());
            continue;
        }
        let name = format!("{}-{}", sig.short(), best.file_name().unwrap().to_string_lossy());
        fs::copy(best, out.join(&name)).expect("copy input");
        println!("  {:>4} input(s)  {}  smallest {len} bytes -> {}", inputs.len(), sig.describe(), out.join(&name).display());
    }
}

fn fuzz(h: &Harness, harness_dir: &PathBuf) {
    let start = h.target.start as GuestAddr;
    let end = h.target.end as GuestAddr;
    let crash_pcs: Vec<GuestAddr> = h.target.crashes.iter().map(|&a| a as GuestAddr).collect();
    let max_len = h.target.input_max_len;
    let timeout = Duration::from_millis(h.target.timeout_ms);
    let delivery = if h.target.mode == "mmio" {
        format!("mmio window {:#x}", h.target.mmio_buf)
    } else {
        format!("input {:#x}", h.target.input)
    };
    println!("{}: start {start:#x}, end {end:#x}, crashes {crash_pcs:x?}, {delivery} ({max_len} bytes)", h.soc);

    let cores = Cores::from_cmdline(&env::var("CORES").unwrap_or_else(|_| "1".into())).unwrap();
    let broker_port: u16 = env::var("BROKER_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(1338);
    let corpus_dirs = [harness_dir.join("corpus")];
    let objective_dir = harness_dir.join("crashes");

    let mut run_client = |state: Option<_>, mut mgr, _client_description| {
        let mut edges_observer = unsafe {
            HitcountsMapObserver::new(VariableMapObserver::from_mut_slice(
                "edges",
                OwnedMutSlice::from_raw_parts_mut(edges_map_mut_ptr(), EDGES_MAP_DEFAULT_SIZE),
                &raw mut MAX_EDGES_FOUND,
            ))
            .track_indices()
        };
        // The harness writes CRASH_SIG before reporting a crash; NewHashFeedback keeps only
        // crashes whose signature it hasn't seen in this client's state.
        let sig_observer = ValueObserver::new("crash_sig", unsafe { OwnedRef::from_ptr(&raw const CRASH_SIG) });

        let emulator_modules = tuple_list!(StdEdgeCoverageModuleBuilder::default()
            .map_observer(edges_observer.as_mut())
            .build()?);

        let emulator = Emulator::empty()
            .qemu_parameters(h.qemu_args.clone())
            .modules(emulator_modules)
            .build()?;
        let qemu = emulator.qemu();

        // Boot to the snapshot point.
        qemu.set_breakpoint(start);
        unsafe {
            match qemu.run() {
                Ok(QemuExitReason::Breakpoint(_)) => {}
                e => panic!("did not reach start {start:#x}: {e:?}"),
            }
        }
        qemu.remove_breakpoint(start);

        if end != 0 {
            qemu.set_breakpoint(end);
        }
        for &pc in &crash_pcs {
            qemu.set_breakpoint(pc);
        }
        let snap = qemu.create_fast_snapshot(true);

        let mut harness =
            |emulator: &mut Emulator<_, _, _, _, _, _, _>, _state: &mut _, input: &BytesInput| {
                let target = input.target_bytes();
                unsafe {
                    deliver(qemu, &h.target, &target[..]);

                    let sig = match emulator.qemu().run() {
                        Ok(QemuExitReason::Breakpoint(_)) => classify(qemu, h, end, &crash_pcs),
                        // soc2qemu-fuzz-mmio ran out of input: the firmware consumed all of it.
                        Ok(QemuExitReason::SyncExit) => Signature::Ok,
                        Ok(QemuExitReason::Timeout) => Signature::Timeout,
                        Ok(QemuExitReason::End(QemuShutdownCause::HostSignal(signal))) => {
                            // The fuzzer is being stopped; don't let this input count as a crash.
                            signal.handle();
                            qemu.restore_fast_snapshot(snap);
                            return ExitKind::Ok;
                        }
                        Err(QemuExitError::UnexpectedExit) => Signature::Stop { kind: "exit", pc: 0 },
                        e => panic!("unexpected QEMU exit: {e:?}"),
                    };
                    qemu.restore_fast_snapshot(snap);

                    match sig {
                        Signature::Ok => ExitKind::Ok,
                        Signature::Timeout => {
                            CRASH_SIG = sig.hash();
                            ExitKind::Timeout
                        }
                        _ => {
                            CRASH_SIG = sig.hash();
                            ExitKind::Crash
                        }
                    }
                }
            };

        let time_observer = TimeObserver::new("time");
        let mut feedback = feedback_or!(
            MaxMapFeedback::new(&edges_observer),
            TimeFeedback::new(&time_observer)
        );
        let mut objective = feedback_and_fast!(
            feedback_or_fast!(CrashFeedback::new(), TimeoutFeedback::new()),
            NewHashFeedback::new(&sig_observer)
        );

        let mut state = state.unwrap_or_else(|| {
            StdState::new(
                StdRand::with_seed(current_nanos()),
                InMemoryCorpus::new(),
                OnDiskCorpus::new(objective_dir.clone()).unwrap(),
                &mut feedback,
                &mut objective,
            )
            .unwrap()
        });

        let scheduler =
            IndexesLenTimeMinimizerScheduler::new(&edges_observer, QueueScheduler::new());
        let mut fuzzer = StdFuzzer::new(scheduler, feedback, objective);

        let mut executor = QemuExecutor::new(
            emulator,
            &mut harness,
            tuple_list!(edges_observer, time_observer, sig_observer),
            &mut fuzzer,
            &mut state,
            &mut mgr,
            timeout,
        )
        .expect("Failed to create QemuExecutor");
        executor.break_on_timeout();

        if state.must_load_initial_inputs() {
            state
                .load_initial_inputs(&mut fuzzer, &mut executor, &mut mgr, &corpus_dirs)
                .unwrap_or_else(|err| {
                    println!("Failed to load initial corpus at {corpus_dirs:?}: {err:?}");
                    process::exit(0);
                });
            println!("Imported {} inputs from disk.", state.corpus().count());
        }

        if let Some(dict) = &h.dict {
            if !state.has_metadata::<Tokens>() {
                state.add_metadata(Tokens::from_file(dict).expect("read dict"));
            }
        }
        // Token mutations skip themselves when there is no dictionary.
        let mutator = HavocScheduledMutator::new(havoc_mutations().merge(tokens_mutations()));
        let mut stages = tuple_list!(StdMutationalStage::new(mutator));
        // Returns Err(ShuttingDown) on Ctrl-C/SIGINT; the launcher handles it.
        fuzzer.fuzz_loop(&mut stages, &mut executor, &mut state, &mut mgr)?;
        Ok(())
    };

    let shmem_provider = StdShMemProvider::new().expect("Failed to init shared memory");
    let monitor = MultiMonitor::new(|s| println!("{s}"));
    match Launcher::builder()
        .shmem_provider(shmem_provider)
        .broker_port(broker_port)
        .configuration(EventConfig::from_build_id())
        .monitor(monitor)
        .run_client(&mut run_client)
        .cores(&cores)
        .build()
        .launch()
    {
        Ok(()) => (),
        Err(Error::ShuttingDown) => println!("Fuzzing stopped by user. Good bye."),
        Err(err) => panic!("Failed to run launcher: {err:?}"),
    }
}
