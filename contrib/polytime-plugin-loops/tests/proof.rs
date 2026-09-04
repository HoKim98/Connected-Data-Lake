//! What this check will and will not state about a body.
//!
//! Every assertion here is about the difference between a claim and a proof. A
//! program is built with the transfers a body would really carry, the check is
//! handed it, and what it answers afterwards is compared against what the
//! program said about itself, which is written to disagree on purpose, because
//! an image that lies is the case the whole arrangement exists for.

use ::polyasm_format::{
    error::{Error, ErrorKind},
    executable::Opcode,
    ir::{Attributes, Program, Record, Step},
    result::Result,
};
use ::polytime_core::{
    capability::Capabilities,
    plugin::{ChainPlugin, Guard, Plugin},
};
use ::polytime_plugin_loops::{LoopsPlugin, consts};
use ::wasm_direct_core::primitive::{Primitive, ShortPrimitive};

/// A program built out of exactly the transfers a test means to state.
///
/// Records are the outer list and steps the inner one, so a record's ordinal
/// is its index and a step's index is its own. It carries what each record
/// *claims* separately from what it does, which is what lets a test write an
/// image whose claim is false.
struct Built {
    /// One list of steps per record, indexed by record ordinal.
    records: Vec<Vec<Step>>,
    /// What each record claims of itself, indexed the same way.
    claims: Vec<Attributes>,
}

impl Built {
    /// Builds a program whose records carry the transfer targets given.
    ///
    /// Each step is a `Nop` carrying a target, because nothing here reads an
    /// opcode: what this check looks at is where a transfer goes, and a step
    /// that transfers nowhere is spelled with no target at all.
    fn new(records: &[&[Option<u32>]]) -> Self {
        Self {
            records: records
                .iter()
                .map(|targets| {
                    targets
                        .iter()
                        .enumerate()
                        .map(|(index, target)| Step {
                            opcode: Opcode::Nop,
                            registers:
                                [::polyasm_format::register::Register::ZERO;
                                    ::polyasm_format::ir::STEP_REGISTERS],
                            immediate: 0,
                            auxiliary: 0,
                            mask: 0,
                            target: *target,
                            callee: None,
                            pc: u32::try_from_usize(index)
                                .expect("a fixture is shorter than an ordinal"),
                        })
                        .collect()
                })
                .collect(),
            claims: records.iter().map(|_| Attributes::NONE).collect(),
        }
    }

    /// Writes a claim onto one record, as an image's producer would.
    fn claiming(mut self, record: u32, claim: Attributes) -> Self {
        self.claims[record.to_usize()] = claim;
        self
    }
}

impl Program for Built {
    fn entry(&self) -> Option<u32> {
        Some(0)
    }

    fn records(&self) -> u32 {
        u32::try_from_usize(self.records.len())
            .expect("a fixture is shorter than an ordinal")
    }

    fn record(&self, ordinal: u32) -> Option<Record> {
        self.records.get(ordinal.to_usize()).map(|steps| Record {
            ordinal,
            steps: u32::try_from_usize(steps.len())
                .expect("a fixture is shorter than an ordinal"),
            pc: 0,
            code_size: u32::try_from_usize(steps.len())
                .expect("a fixture is shorter than an ordinal"),
            answers: None,
        })
    }

    fn record_name(&self, _ordinal: u32) -> &str {
        ""
    }

    fn attributes(&self, record: u32) -> Attributes {
        self.claims
            .get(record.to_usize())
            .copied()
            .unwrap_or(Attributes::NONE)
    }

    fn steps(&self, record: u32) -> u32 {
        self.records.get(record.to_usize()).map_or(0, |steps| {
            u32::try_from_usize(steps.len())
                .expect("a fixture is shorter than an ordinal")
        })
    }

    fn step(&self, record: u32, index: u32) -> Option<Step> {
        self.records
            .get(record.to_usize())
            .and_then(|steps| steps.get(index.to_usize()))
            .copied()
    }

    fn callee(&self, _record: u32, _index: u32) -> Option<u32> {
        None
    }

    fn replace_step(
        &mut self,
        _record: u32,
        _index: u32,
        _step: Step,
    ) -> Result<()> {
        Err(Error::module(ErrorKind::InvalidSection))
    }

    fn table(
        &self,
        _record: u32,
        _index: u32,
        _arms: &mut [Option<u32>],
    ) -> usize {
        0
    }

    /// Answers no wide immediate, because this program carries none.
    ///
    /// Nothing that builds one emits a byte shuffle, so no step here is ever
    /// asked for a mask. A program that gains one has to gain somewhere to
    /// keep it, and this is the accessor that would read it.
    #[inline]
    fn mask(&self, _record: u32, _index: u32) -> u128 {
        0
    }

    fn constants(&self) -> &[u8] {
        &[]
    }

    fn stage(&mut self, _record: u32, _index: u32, _step: Step) -> Result<()> {
        Err(Error::module(ErrorKind::InvalidSection))
    }

    fn commit(&mut self) -> Result<()> {
        Ok(())
    }
}

/// Hands one program to one check and answers the check.
fn read(plugin: &LoopsPlugin, program: &mut Built) {
    Plugin::transform(plugin, program, &Capabilities::BPF)
        .expect("this check rewrites nothing and cannot fail");
}

/// A record whose transfers all go forward has no loop to bound.
#[test]
fn a_record_with_no_backward_transfer_is_proved() {
    let plugin = LoopsPlugin::default();
    let mut program = Built::new(&[&[Some(2), None, None]]);

    read(&plugin, &mut program);

    assert_eq!(plugin.proven(0), Attributes::BOUNDED_LOOPS);
    assert!(plugin.proven(0).contains(Attributes::BOUNDED_LOOPS));
}

/// A transfer that goes back is a loop, and this walk bounds no loop.
#[test]
fn a_record_with_a_backward_transfer_is_declined() {
    let plugin = LoopsPlugin::default();
    let mut program = Built::new(&[&[None, None, Some(0)]]);

    read(&plugin, &mut program);

    assert_eq!(
        plugin.proven(0),
        Attributes::NONE,
        "a walk over steps alone cannot say a counted loop ends",
    );
}

/// A step that transfers to itself is the tightest loop there is.
#[test]
fn a_transfer_to_the_step_that_names_it_is_a_loop() {
    let plugin = LoopsPlugin::default();
    let mut program = Built::new(&[&[Some(0)]]);

    read(&plugin, &mut program);

    assert_eq!(plugin.proven(0), Attributes::NONE);
}

/// Each record is answered for itself, not for the program it sits in.
#[test]
fn one_record_looping_does_not_decide_another() {
    let plugin = LoopsPlugin::default();
    let mut program =
        Built::new(&[&[None, Some(0)], &[Some(1), None], &[None, None]]);

    read(&plugin, &mut program);

    assert_eq!(plugin.proven(0), Attributes::NONE);
    assert_eq!(plugin.proven(1), Attributes::BOUNDED_LOOPS);
    assert_eq!(plugin.proven(2), Attributes::BOUNDED_LOOPS);
}

/// An image that claims what it has not got is not believed.
#[test]
fn a_claim_the_body_contradicts_loses_to_the_walk() {
    let plugin = LoopsPlugin::default();
    let mut program =
        Built::new(&[&[None, Some(0)]]).claiming(0, Attributes::BOUNDED_LOOPS);

    assert!(
        program.attributes(0).contains(Attributes::BOUNDED_LOOPS),
        "the image is written to claim it, which is the case under test",
    );

    read(&plugin, &mut program);

    assert_eq!(
        plugin.proven(0),
        Attributes::NONE,
        "the request is believed over the body the walk actually read",
    );
}

/// A record no walk has read is proved nothing about.
#[test]
fn a_program_that_was_never_read_proves_nothing() {
    let plugin = LoopsPlugin::default();

    for record in 0..4 {
        assert_eq!(plugin.proven(record), Attributes::NONE);
    }
}

/// A record past the end of what is read is not proved either.
#[test]
fn a_record_the_program_has_not_got_is_not_proved() {
    let plugin = LoopsPlugin::default();
    let mut program = Built::new(&[&[None]]);

    read(&plugin, &mut program);

    assert_eq!(plugin.proven(0), Attributes::BOUNDED_LOOPS);
    assert_eq!(plugin.proven(1), Attributes::NONE);
    assert_eq!(plugin.proven(u32::MAX), Attributes::NONE);
}

/// Reading a second program forgets what the first one answered.
#[test]
fn a_verdict_belongs_to_the_program_it_was_read_from() {
    let plugin = LoopsPlugin::default();
    let mut first = Built::new(&[&[None], &[None]]);
    read(&plugin, &mut first);
    assert_eq!(plugin.proven(1), Attributes::BOUNDED_LOOPS);

    let mut second = Built::new(&[&[None]]);
    read(&plugin, &mut second);

    assert_eq!(plugin.proven(0), Attributes::BOUNDED_LOOPS);
    assert_eq!(
        plugin.proven(1),
        Attributes::NONE,
        "a record of the program before this one is still answered for",
    );
}

/// A check told to state nothing states nothing, however plain the body.
#[test]
fn a_check_turned_off_proves_nothing() {
    let plugin = LoopsPlugin::new(false, consts::MAX_TABLE_ARMS);
    let mut program = Built::new(&[&[None, None]]);

    read(&plugin, &mut program);

    assert_eq!(plugin.proven(0), Attributes::NONE);
}

/// The unit check is what a build with no plugin has, and it proves nothing.
#[test]
fn the_check_that_is_not_there_proves_nothing() {
    assert_eq!(Guard::proven(&(), 0), Attributes::NONE);
    assert_eq!(Guard::proven(&(), u32::MAX), Attributes::NONE);
}

/// Chaining keeps what either link proved, unlike every permission it carries.
#[test]
fn a_chain_keeps_what_either_link_proved() {
    let plugin = LoopsPlugin::default();
    let mut program = Built::new(&[&[None]]);
    read(&plugin, &mut program);

    let after = ChainPlugin::new((), plugin);
    assert_eq!(after.proven(0), Attributes::BOUNDED_LOOPS);

    let plugin = LoopsPlugin::default();
    let mut program = Built::new(&[&[None]]);
    read(&plugin, &mut program);
    let before = ChainPlugin::new(plugin, ());
    assert_eq!(before.proven(0), Attributes::BOUNDED_LOOPS);
}

/// A cloned check has read no program, so it has proved nothing.
#[test]
fn a_clone_carries_the_options_and_not_the_verdict() {
    let plugin = LoopsPlugin::default();
    let mut program = Built::new(&[&[None]]);
    read(&plugin, &mut program);
    assert_eq!(plugin.proven(0), Attributes::BOUNDED_LOOPS);

    let copy = plugin.clone();
    assert_eq!(copy.proved, plugin.proved);
    assert_eq!(copy.max_table_arms, plugin.max_table_arms);
    assert_eq!(
        copy.proven(0),
        Attributes::NONE,
        "a verdict travelled to a check that had read no program",
    );
}

/// Forgetting is explicit, so a caller may reuse one check deliberately.
#[test]
fn resetting_forgets_every_verdict() {
    let plugin = LoopsPlugin::default();
    let mut program = Built::new(&[&[None]]);
    read(&plugin, &mut program);
    assert_eq!(plugin.proven(0), Attributes::BOUNDED_LOOPS);

    plugin.reset();

    assert_eq!(plugin.proven(0), Attributes::NONE);
}

/// This check names itself, so a refusal can say which one answered.
#[test]
fn the_check_names_itself() {
    assert_eq!(
        Guard::name(&LoopsPlugin::default()),
        ::polyasm_format::plugin::Role::Loops
    );
}
