// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! Who may read and write a suite (spec sections 7.1 and 11.3, ADR 0057,
//! ADR 0061), on made-up registry attributes: the rules must hold for tiers
//! and states that no registered suite has. Every case runs with and without
//! a recorded upstream revision, which must change nothing.

use crate::encrypt::{WriterSwitches, check_writable};
use crate::inspect::trial_suite;
use crate::policy::SuiteAttributes;
use crate::{ConfigError, Error, Policy, SignatureSuite, SuiteRef, SuiteState, SuiteTier};
use SuiteState::{Active, Deprecated, Proposed, Retired, Withdrawn};
use SuiteTier::{Core, Experimental, Optional};

const STATES: [SuiteState; 5] = [Proposed, Active, Deprecated, Retired, Withdrawn];
const TIERS: [SuiteTier; 3] = [Core, Optional, Experimental];
const STANDARD_ID: u16 = 0x0007;
const EXPERIMENTAL_ID: u16 = 0x8107;

fn suite(tier: SuiteTier, state: SuiteState, id: u16, upstream: bool) -> SuiteAttributes {
    SuiteAttributes {
        id,
        name: "MADE-UP",
        state,
        tier,
        security_class: 5,
        test_only: false,
        upstream_revision: upstream.then_some("r1"),
        review_date: upstream.then_some("2026-01-01"),
    }
}

/// The named policy accepts the suite in exactly the `expected` states, and
/// never when its allowed set omits the suite.
#[track_caller]
fn assert_reads(policy: &str, tier: SuiteTier, id: u16, named: bool, expected: &[SuiteState]) {
    let p = Policy::named(policy).expect("named policy");
    for upstream in [false, true] {
        let mut admitted = Vec::new();
        for state in STATES {
            let s = suite(tier, state, id, upstream);
            match p.check_attributes(&s, named, true) {
                Ok(()) => admitted.push(state),
                Err(e) => assert_eq!(e, Error::Policy),
            }
            assert_eq!(
                p.check_attributes(&s, named, false),
                Err(Error::Policy),
                "{policy}: omitted from the allowed set: {s:?}"
            );
        }
        assert_eq!(
            admitted, expected,
            "{policy}, {tier:?}, named {named}, upstream {upstream}"
        );
    }
}

#[test]
fn core_suites_follow_the_lifecycle_table() {
    let released = [Active, Deprecated, Retired, Withdrawn];
    for (policy, expected) in [
        ("default", &released[..2]),
        ("strict", &released[..1]),
        ("allow-experimental", &released[..2]),
        ("optional-tier", &released[..2]),
        ("upgrade-source", &released[..]),
        ("upgrade-source+optional-tier", &released[..]),
    ] {
        assert_reads(policy, Core, STANDARD_ID, false, expected);
    }
}

#[test]
fn naming_a_core_suite_admits_only_its_proposed_state() {
    let named = |policy, expected| assert_reads(policy, Core, STANDARD_ID, true, expected);
    named("default", &[Proposed, Active, Deprecated]);
    named("strict", &[Proposed, Active]);
    named("upgrade-source", &STATES);
}

#[test]
fn core_suites_with_experimental_ids_need_the_experimental_setting() {
    let released = [Active, Deprecated, Retired, Withdrawn];
    assert_reads("default", Core, EXPERIMENTAL_ID, false, &[]);
    assert_reads("optional-tier", Core, EXPERIMENTAL_ID, false, &[]);
    assert_reads(
        "allow-experimental",
        Core,
        EXPERIMENTAL_ID,
        false,
        &released[..2],
    );
    assert_reads("upgrade-source", Core, EXPERIMENTAL_ID, false, &released);
    // Naming lifts the range check only while the suite is a trial suite.
    assert_reads("default", Core, EXPERIMENTAL_ID, true, &[Proposed]);
}

#[test]
fn optional_suites_need_the_tier_switch_or_their_name() {
    for id in [STANDARD_ID, EXPERIMENTAL_ID] {
        for policy in ["default", "strict", "allow-experimental", "upgrade-source"] {
            assert_reads(policy, Optional, id, false, &[]);
        }
        assert_reads("optional-tier", Optional, id, false, &STATES[..3]);
        assert_reads("upgrade-source+optional-tier", Optional, id, false, &STATES);
        assert_reads("default", Optional, id, true, &STATES[..3]);
        assert_reads("strict", Optional, id, true, &STATES[..2]);
        assert_reads("upgrade-source", Optional, id, true, &STATES);
    }
}

#[test]
fn experimental_suites_need_their_name() {
    for id in [STANDARD_ID, EXPERIMENTAL_ID] {
        for policy in [
            "default",
            "strict",
            "allow-experimental",
            "optional-tier",
            "upgrade-source",
            "upgrade-source+optional-tier",
        ] {
            assert_reads(policy, Experimental, id, false, &[]);
        }
        assert_reads("default", Experimental, id, true, &STATES[..3]);
        assert_reads("strict", Experimental, id, true, &STATES[..2]);
        assert_reads("upgrade-source", Experimental, id, true, &STATES);
    }
}

#[test]
fn the_minimum_class_applies_to_every_suite() {
    for tier in TIERS {
        for state in STATES {
            let weak = SuiteAttributes {
                security_class: 3,
                ..suite(tier, state, STANDARD_ID, true)
            };
            assert_eq!(
                Policy::defaults().check_attributes(&weak, true, true),
                Err(Error::Policy)
            );
        }
    }
}

/// A writer with these switches produces the suite in exactly the `expected`
/// states.
#[track_caller]
fn assert_writes(
    switches: WriterSwitches,
    tier: SuiteTier,
    id: u16,
    test_only: bool,
    expected: &[SuiteState],
) {
    for upstream in [false, true] {
        let mut written = Vec::new();
        for state in STATES {
            let s = SuiteAttributes {
                test_only,
                ..suite(tier, state, id, upstream)
            };
            match check_writable(&s, switches) {
                Ok(()) => written.push(state),
                Err(e) => assert_eq!(e, ConfigError::SuiteNotWritable),
            }
        }
        assert_eq!(
            written, expected,
            "{switches:?}, {tier:?}, upstream {upstream}"
        );
    }
}

#[test]
fn production_writers_produce_only_active_core_suites() {
    let production = WriterSwitches::default();
    assert_writes(production, Core, STANDARD_ID, false, &[Active]);
    assert_writes(production, Core, STANDARD_ID, true, &[]);
    assert_writes(production, Core, EXPERIMENTAL_ID, false, &[]);
    for tier in [Optional, Experimental] {
        assert_writes(production, tier, STANDARD_ID, false, &[]);
        assert_writes(production, tier, EXPERIMENTAL_ID, false, &[]);
    }
}

#[test]
fn test_writers_also_produce_proposed_suites() {
    let test = WriterSwitches {
        test_only: true,
        any_state: false,
    };
    let fixtures = WriterSwitches {
        test_only: true,
        any_state: true,
    };
    for tier in TIERS {
        for id in [STANDARD_ID, EXPERIMENTAL_ID] {
            for test_only in [false, true] {
                assert_writes(test, tier, id, test_only, &[Proposed, Active]);
                assert_writes(fixtures, tier, id, test_only, &STATES);
            }
        }
    }
}

#[test]
fn the_inspector_lists_only_trial_suites() {
    // The reference only labels the report; the attributes decide.
    let label = SuiteRef::Signature(SignatureSuite::MlDsa87);
    for upstream in [false, true] {
        for tier in TIERS {
            for state in STATES {
                let info = trial_suite(label, &suite(tier, state, STANDARD_ID, upstream));
                assert_eq!(
                    info.is_some(),
                    tier != Core || state == Proposed,
                    "{tier:?} {state:?}, upstream {upstream}"
                );
                if let Some(info) = info {
                    assert_eq!((info.tier, info.state), (tier, state));
                    assert_eq!(info.upstream_revision, if upstream { "r1" } else { "" });
                }
            }
        }
    }
}

/// The two cases ADR 0061 is about, spelled out.
#[test]
fn an_active_core_suite_with_upstream_metadata_is_an_ordinary_suite() {
    let active = suite(Core, Active, STANDARD_ID, true);
    assert_eq!(
        Policy::defaults().check_attributes(&active, false, true),
        Ok(())
    );
    assert_eq!(check_writable(&active, WriterSwitches::default()), Ok(()));
    let retired = suite(Core, Retired, STANDARD_ID, true);
    assert_eq!(
        Policy::defaults().check_attributes(&retired, true, true),
        Err(Error::Policy)
    );
    let test = WriterSwitches {
        test_only: true,
        any_state: false,
    };
    assert_eq!(
        check_writable(&retired, test),
        Err(ConfigError::SuiteNotWritable)
    );
}
