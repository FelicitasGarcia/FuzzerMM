extern crate libafl;
extern crate libafl_bolts;
extern crate num_bigint;

use std::path::PathBuf;

use libafl::{
    corpus::{InMemoryCorpus, OnDiskCorpus},
    events::SimpleEventManager,
    executors::{command::CommandExecutor, StdChildArgs},
    feedbacks::{ConstFeedback, CrashFeedback},
    fuzzer::{Fuzzer, StdFuzzer},
    inputs::BytesInput,
    monitors::SimpleMonitor,
    mutators::{scheduled::HavocScheduledMutator, havoc_mutations},
    schedulers::QueueScheduler,
    stages::mutational::StdMutationalStage,
    state::StdState,
};
use libafl_bolts::{
    rands::StdRand,
    tuples::tuple_list,
    StdTargetArgs,
};

// ── main ─────────────────────────────────────────────────────────────────────
fn main() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let seeds_dir = manifest_dir.join("seeds");
    let crashes_dir = manifest_dir.join("crashes");

    let pua_path = std::env::var("MM_PUA_PATH").unwrap_or_else(|_| {
        "/home/felicitas/Desktop/DOC/MM/MimicryMonitor/llvm/feli/outputs/instrumentedPUA".to_string()
    });

    if !seeds_dir.is_dir() {
        panic!("Seeds directory not found at {}", seeds_dir.display());
    }

    let mon = SimpleMonitor::new(|s| println!("{s}"));
    let mut mgr = SimpleEventManager::new(mon);

    let mut feedback = ConstFeedback::new(true);
    let mut objective = CrashFeedback::new();

    let mut state = StdState::new(
        StdRand::new(),
        InMemoryCorpus::<BytesInput>::new(),
        OnDiskCorpus::new(crashes_dir).unwrap(),
        &mut feedback,
        &mut objective,
    )
    .unwrap();

    let scheduler = QueueScheduler::new();
    let mut fuzzer = StdFuzzer::new(scheduler, feedback, objective);

    let mut executor = CommandExecutor::builder()
        .program(pua_path)
        .arg_input_arg()
        .timeout(std::time::Duration::from_secs(5))
        .build(tuple_list!())
        .unwrap();

    state.load_initial_inputs(
        &mut fuzzer,
        &mut executor,
        &mut mgr,
        &[seeds_dir],
    )
    .expect("Failed to load seeds");

    let mutator = HavocScheduledMutator::new(havoc_mutations());
    let mut stages = tuple_list!(StdMutationalStage::new(mutator));

    loop {
        match fuzzer.fuzz_one(&mut stages, &mut executor, &mut state, &mut mgr) {
            Ok(_) => {}
            Err(libafl::Error::OsError(..)) => {}
            Err(e) => panic!("Error fatal en el loop: {e}"),
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}
