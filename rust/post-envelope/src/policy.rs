// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! Suite lifecycle states and reader policy (spec section 11.3, ADR 0032).

use crate::error::{ConfigError, Error};
use crate::header::Header;
use crate::wire::{MAX_RECIPIENTS, is_experimental_suite_id};
use crate::{ContentSuite, SignatureSuite, WrapSuite};
use std::fmt;

/// A suite's lifecycle state (spec section 11.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SuiteState {
    /// Test builds only; refused by readers, except a trial suite the
    /// policy admits (ADR 0057).
    Proposed,
    /// Written and read.
    Active,
    /// Read but no longer written.
    Deprecated,
    /// Read only with the legacy setting; a source for upgrades.
    Retired,
    /// Refused by readers; a source for priority upgrades.
    Withdrawn,
}

/// A suite's tier (ADR 0057).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SuiteTier {
    /// Standard suites, and the core-tier experimental ID W-0x8001.
    Core,
    /// Pending a final standard: experimental IDs, admitted by
    /// [`PolicyBuilder::optional_tier`] or by name.
    Optional,
    /// Admitted only by an allow-list entry that names the suite
    /// ([`PolicyBuilder::allow_suite`]).
    Experimental,
}

/// A reference to one registered suite of any kind, written `W-0x0001`,
/// `C-0x0001` or `S-0x0002` (spec section 11.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SuiteRef {
    /// A wrap suite.
    Wrap(WrapSuite),
    /// A content suite.
    Content(ContentSuite),
    /// A signature suite.
    Signature(SignatureSuite),
}

impl From<WrapSuite> for SuiteRef {
    fn from(s: WrapSuite) -> SuiteRef {
        SuiteRef::Wrap(s)
    }
}

impl From<ContentSuite> for SuiteRef {
    fn from(s: ContentSuite) -> SuiteRef {
        SuiteRef::Content(s)
    }
}

impl From<SignatureSuite> for SuiteRef {
    fn from(s: SignatureSuite) -> SuiteRef {
        SuiteRef::Signature(s)
    }
}

impl SuiteRef {
    /// The suite named by a reference such as `S-0x0002`, if the registry
    /// snapshot has it.
    pub fn parse(reference: &str) -> Option<SuiteRef> {
        let (kind, digits) = reference.split_at_checked(4)?;
        if digits.len() != 4 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let id = u16::from_str_radix(digits, 16).ok()?;
        match kind {
            "W-0x" => WrapSuite::from_id(id).map(SuiteRef::Wrap),
            "C-0x" => ContentSuite::from_id(id).map(SuiteRef::Content),
            "S-0x" => SignatureSuite::from_id(id).map(SuiteRef::Signature),
            _ => None,
        }
    }

    /// The registry ID.
    pub const fn id(self) -> u16 {
        match self {
            SuiteRef::Wrap(s) => s.id(),
            SuiteRef::Content(s) => s.id(),
            SuiteRef::Signature(s) => s.id(),
        }
    }

    /// The registry name.
    pub const fn name(self) -> &'static str {
        match self {
            SuiteRef::Wrap(s) => s.name(),
            SuiteRef::Content(s) => s.name(),
            SuiteRef::Signature(s) => s.name(),
        }
    }

    /// The lifecycle state in this registry snapshot.
    pub const fn state(self) -> SuiteState {
        match self {
            SuiteRef::Wrap(s) => s.state(),
            SuiteRef::Content(s) => s.state(),
            SuiteRef::Signature(s) => s.state(),
        }
    }

    /// The NIST post-quantum security category.
    pub const fn security_class(self) -> u8 {
        match self {
            SuiteRef::Wrap(s) => s.security_class(),
            SuiteRef::Content(s) => s.security_class(),
            SuiteRef::Signature(s) => s.security_class(),
        }
    }

    /// The tier (ADR 0057).
    pub const fn tier(self) -> SuiteTier {
        match self {
            SuiteRef::Wrap(s) => s.tier(),
            SuiteRef::Content(s) => s.tier(),
            SuiteRef::Signature(s) => s.tier(),
        }
    }

    /// The pinned upstream revision, if the registry records one.
    pub const fn upstream_revision(self) -> Option<&'static str> {
        match self {
            SuiteRef::Wrap(s) => s.upstream_revision(),
            SuiteRef::Content(s) => s.upstream_revision(),
            SuiteRef::Signature(s) => s.upstream_revision(),
        }
    }

    /// When the registry entry was last reviewed against upstream, if the
    /// registry records it.
    pub const fn review_date(self) -> Option<&'static str> {
        match self {
            SuiteRef::Wrap(s) => s.review_date(),
            SuiteRef::Content(s) => s.review_date(),
            SuiteRef::Signature(s) => s.review_date(),
        }
    }

    /// Whether this is a trial suite: its tier is not core, or its state is
    /// Proposed (ADR 0057, ADR 0061). Readers refuse trial suites unless the
    /// policy admits them, and only test builds write them.
    pub const fn is_trial(self) -> bool {
        self.attributes().is_trial()
    }

    pub(crate) const fn attributes(self) -> SuiteAttributes {
        SuiteAttributes {
            id: self.id(),
            name: self.name(),
            state: self.state(),
            tier: self.tier(),
            security_class: self.security_class(),
            test_only: match self {
                SuiteRef::Wrap(s) => s.is_test_only(),
                SuiteRef::Content(s) => s.is_test_only(),
                SuiteRef::Signature(s) => s.is_test_only(),
            },
            upstream_revision: self.upstream_revision(),
            review_date: self.review_date(),
        }
    }
}

/// What the registry says about one suite of any kind, as the rules that
/// decide who may read and write it see it. Library code only makes one with
/// [`SuiteRef::attributes`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct SuiteAttributes {
    pub(crate) id: u16,
    pub(crate) name: &'static str,
    pub(crate) state: SuiteState,
    pub(crate) tier: SuiteTier,
    pub(crate) security_class: u8,
    pub(crate) test_only: bool,
    /// Provenance: never decides admission (ADR 0061).
    pub(crate) upstream_revision: Option<&'static str>,
    /// Provenance: never decides admission (ADR 0061).
    pub(crate) review_date: Option<&'static str>,
}

impl SuiteAttributes {
    pub(crate) const fn is_trial(&self) -> bool {
        is_trial(self.tier, self.state)
    }
}

/// The trial-suite rule (spec section 11.3, ADR 0061): a suite is a trial
/// suite if and only if its tier is not core or its state is Proposed.
const fn is_trial(tier: SuiteTier, state: SuiteState) -> bool {
    !matches!(tier, SuiteTier::Core) || matches!(state, SuiteState::Proposed)
}

impl fmt::Display for SuiteRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            SuiteRef::Wrap(_) => 'W',
            SuiteRef::Content(_) => 'C',
            SuiteRef::Signature(_) => 'S',
        };
        write!(f, "{kind}-0x{:04x}", self.id())
    }
}

impl SuiteState {
    const fn bit(self) -> u8 {
        match self {
            SuiteState::Proposed => 1,
            SuiteState::Active => 2,
            SuiteState::Deprecated => 4,
            SuiteState::Retired => 8,
            SuiteState::Withdrawn => 16,
        }
    }
}

/// Which well-formed objects a reader accepts (spec section 11.3).
///
/// Every policy also enforces that every stanza's wrap suite has the same
/// security class, and that a required signature is present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    allowed_states: u8,
    allow_experimental: bool,
    minimum_security_class: u8,
    wrap_suites: Option<Vec<WrapSuite>>,
    content_suites: Option<Vec<ContentSuite>>,
    signature_suites: Option<Vec<SignatureSuite>>,
    require_signature: bool,
    max_chunk_size_exp: u8,
    max_recipients: usize,
    allowed_trial_suites: Vec<SuiteRef>,
    optional_tier: bool,
}

impl Default for Policy {
    fn default() -> Policy {
        Policy::defaults()
    }
}

impl Policy {
    /// The default policy (ADR 0032): Active and Deprecated suites, no
    /// experimental IDs, security class 5, signature optional.
    pub fn defaults() -> Policy {
        Policy {
            allowed_states: SuiteState::Active.bit() | SuiteState::Deprecated.bit(),
            allow_experimental: false,
            minimum_security_class: 5,
            wrap_suites: None,
            content_suites: None,
            signature_suites: None,
            require_signature: false,
            max_chunk_size_exp: 20,
            max_recipients: MAX_RECIPIENTS,
            allowed_trial_suites: Vec::new(),
            optional_tier: false,
        }
    }

    /// The default policy, accepting only Active suites.
    pub fn strict() -> Policy {
        Policy {
            allowed_states: SuiteState::Active.bit(),
            ..Policy::defaults()
        }
    }

    /// The CNSA 2.0 profile: ML-KEM-1024 stanzas only (W-0x0003), with the
    /// default content and signature suites.
    pub fn cnsa() -> Policy {
        Policy {
            wrap_suites: Some(vec![WrapSuite::Mlkem1024Base]),
            content_suites: Some(vec![ContentSuite::Aes256GcmStream]),
            signature_suites: Some(vec![SignatureSuite::MlDsa87]),
            ..Policy::defaults()
        }
    }

    /// The upgrade source policy: every known suite in any released state
    /// (not Proposed), experimental IDs allowed, minimum class 1.
    pub fn upgrade_source() -> Policy {
        Policy {
            allowed_states: SuiteState::Active.bit()
                | SuiteState::Deprecated.bit()
                | SuiteState::Retired.bit()
                | SuiteState::Withdrawn.bit(),
            allow_experimental: true,
            minimum_security_class: 1,
            ..Policy::defaults()
        }
    }

    /// A named policy of spec section 15.2: `default`,
    /// `allow-experimental`, `require-signature`, `upgrade-source`, `strict`
    /// or `cnsa`, then any number of trial settings joined with `+`:
    /// `allow:<suite>` (for example `allow:S-0x0002`) and `optional-tier`.
    /// If the first part is a trial setting, the base is `default`, so
    /// `allow:S-0x0002` and `require-signature+allow:S-0x0002` are both
    /// names.
    pub fn named(name: &str) -> Option<Policy> {
        let mut parts = name.split('+').peekable();
        let first = *parts.peek()?;
        let mut policy = if first == "optional-tier" || first.starts_with("allow:") {
            Policy::defaults()
        } else {
            parts.next();
            Policy::base(first)?
        };
        for part in parts {
            if part == "optional-tier" {
                policy.optional_tier = true;
            } else {
                let suite = SuiteRef::parse(part.strip_prefix("allow:")?)?;
                if !policy.allowed_trial_suites.contains(&suite) {
                    policy.allowed_trial_suites.push(suite);
                }
            }
        }
        Some(policy)
    }

    fn base(name: &str) -> Option<Policy> {
        Some(match name {
            "default" => Policy::defaults(),
            "allow-experimental" => Policy {
                allow_experimental: true,
                minimum_security_class: 3,
                ..Policy::defaults()
            },
            "require-signature" => Policy {
                require_signature: true,
                ..Policy::defaults()
            },
            "upgrade-source" => Policy::upgrade_source(),
            "strict" => Policy::strict(),
            "cnsa" => Policy::cnsa(),
            _ => return None,
        })
    }

    /// A builder starting from the default policy.
    pub fn builder() -> PolicyBuilder {
        PolicyBuilder(Policy::defaults())
    }

    /// Whether the policy requires a verified signature.
    pub fn requires_signature(&self) -> bool {
        self.require_signature
    }

    /// The state, experimental-range, minimum-class and allowed-set checks
    /// (spec section 11.3). A trial suite ([`SuiteRef::is_trial`]) is refused
    /// unless this policy names it, or, for the Optional tier, has the tier
    /// switch on; once admitted it also passes in state Proposed and in the
    /// experimental range. `allow_experimental` never admits a trial suite
    /// (ADR 0057, ADR 0061).
    fn check_suite(&self, suite: SuiteRef, listed: bool) -> Result<(), Error> {
        let named = self.allowed_trial_suites.contains(&suite);
        self.check_attributes(&suite.attributes(), named, listed)
    }

    /// [`Policy::check_suite`] on a suite's attributes: `named` is whether
    /// `allow_suite` names it, `listed` whether the allowed set of its kind
    /// has it.
    pub(crate) fn check_attributes(
        &self,
        suite: &SuiteAttributes,
        named: bool,
        listed: bool,
    ) -> Result<(), Error> {
        if !listed || suite.security_class < self.minimum_security_class {
            return Err(Error::Policy);
        }
        let state = suite.state;
        if suite.is_trial() {
            let admitted = named || (suite.tier == SuiteTier::Optional && self.optional_tier);
            if !admitted
                || (state != SuiteState::Proposed && self.allowed_states & state.bit() == 0)
            {
                return Err(Error::Policy);
            }
            return Ok(());
        }
        if self.allowed_states & state.bit() == 0
            || (is_experimental_suite_id(suite.id) && !self.allow_experimental)
        {
            return Err(Error::Policy);
        }
        Ok(())
    }

    /// Checks a parsed header (spec section 11.3).
    pub(crate) fn check(&self, header: &Header) -> Result<(), Error> {
        // The format version passes the state check (ADR 0039); readers need
        // no test-only gate for it.
        if self.allowed_states & header.format.state().bit() == 0 {
            return Err(Error::Policy);
        }
        let c = header.content_suite;
        self.check_suite(
            c.into(),
            self.content_suites.as_ref().is_none_or(|l| l.contains(&c)),
        )?;
        if header.chunk_size_exp > self.max_chunk_size_exp
            || header.stanzas.len() > self.max_recipients
        {
            return Err(Error::Policy);
        }
        let mut class = None;
        for s in &header.stanzas {
            let w = s.wrap_suite;
            self.check_suite(
                w.into(),
                self.wrap_suites.as_ref().is_none_or(|l| l.contains(&w)),
            )?;
            if class.is_some_and(|c| c != w.security_class()) {
                return Err(Error::Policy);
            }
            class = Some(w.security_class());
        }
        match &header.signature {
            Some((s, _)) => self.check_suite(
                (*s).into(),
                self.signature_suites.as_ref().is_none_or(|l| l.contains(s)),
            ),
            None if self.require_signature => Err(Error::Policy),
            None => Ok(()),
        }
    }
}

/// Builds a [`Policy`], starting from the default policy.
#[derive(Debug, Clone)]
pub struct PolicyBuilder(Policy);

impl PolicyBuilder {
    /// The lifecycle states to accept.
    pub fn allowed_states(mut self, states: &[SuiteState]) -> Self {
        self.0.allowed_states = states.iter().fold(0, |acc, s| acc | s.bit());
        self
    }

    /// Whether to accept experimental suite IDs (0x8000 to 0xfeff) of the
    /// core tier, such as W-0x8001. Trial suites need
    /// [`PolicyBuilder::allow_suite`] or [`PolicyBuilder::optional_tier`]
    /// instead (ADR 0057).
    pub fn allow_experimental(mut self, allow: bool) -> Self {
        self.0.allow_experimental = allow;
        self
    }

    /// Admits one trial suite by name (ADR 0057's `allowSuites`): the only
    /// way to admit an Experimental-tier suite or a Proposed core suite. An
    /// admitted suite passes in state Proposed and in the experimental range,
    /// but still needs the security class and the suite lists. Has no effect
    /// on other suites, such as S-0x0002, which was a trial suite until it
    /// became Active in 0.3 (ADR 0061).
    pub fn allow_suite(mut self, suite: impl Into<SuiteRef>) -> Self {
        let suite = suite.into();
        if !self.0.allowed_trial_suites.contains(&suite) {
            self.0.allowed_trial_suites.push(suite);
        }
        self
    }

    /// Admits every Optional-tier suite (ADR 0057). Never admits an
    /// Experimental-tier suite or a core suite.
    pub fn optional_tier(mut self, admit: bool) -> Self {
        self.0.optional_tier = admit;
        self
    }

    /// The lowest security class to accept (1 to 5).
    pub fn minimum_security_class(mut self, class: u8) -> Self {
        self.0.minimum_security_class = class;
        self
    }

    /// Accept only these wrap suites.
    pub fn wrap_suites(mut self, suites: &[WrapSuite]) -> Self {
        self.0.wrap_suites = Some(suites.to_vec());
        self
    }

    /// Accept only these content suites.
    pub fn content_suites(mut self, suites: &[ContentSuite]) -> Self {
        self.0.content_suites = Some(suites.to_vec());
        self
    }

    /// Accept only these signature suites.
    pub fn signature_suites(mut self, suites: &[SignatureSuite]) -> Self {
        self.0.signature_suites = Some(suites.to_vec());
        self
    }

    /// Whether to require a verified signature.
    pub fn require_signature(mut self, require: bool) -> Self {
        self.0.require_signature = require;
        self
    }

    /// A lower maximum `chunk_size_exp` (policies may narrow limits, never
    /// widen them).
    pub fn max_chunk_size_exp(mut self, exp: u8) -> Self {
        self.0.max_chunk_size_exp = exp;
        self
    }

    /// A lower maximum number of recipients.
    pub fn max_recipients(mut self, max: usize) -> Self {
        self.0.max_recipients = max;
        self
    }

    /// The policy; fails if a setting would widen a limit of spec section
    /// 5.10 or names an impossible security class.
    pub fn build(self) -> Result<Policy, ConfigError> {
        let p = self.0;
        if !(1..=5).contains(&p.minimum_security_class)
            || p.max_chunk_size_exp > 20
            || p.max_recipients == 0
            || p.max_recipients > MAX_RECIPIENTS
        {
            return Err(ConfigError::InvalidPolicy);
        }
        Ok(p)
    }
}
