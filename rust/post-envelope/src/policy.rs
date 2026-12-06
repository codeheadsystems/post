// SPDX-FileCopyrightText: 2026 The post authors
// SPDX-License-Identifier: MIT

//! Suite lifecycle states and reader policy (spec section 11.3, ADR 0032).

use crate::error::{ConfigError, Error};
use crate::header::Header;
use crate::wire::{MAX_RECIPIENTS, is_experimental_suite_id};
use crate::{ContentSuite, SignatureSuite, WrapSuite};

/// A suite's lifecycle state (spec section 11.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SuiteState {
    /// Test builds only; refused by readers.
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
    /// `allow-experimental`, `require-signature` or `upgrade-source`.
    pub fn named(name: &str) -> Option<Policy> {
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

    fn check_suite(
        &self,
        id: u16,
        state: SuiteState,
        class: u8,
        listed: bool,
    ) -> Result<(), Error> {
        let experimental = is_experimental_suite_id(id);
        if !listed
            || self.allowed_states & state.bit() == 0
            || (experimental && !self.allow_experimental)
            || class < self.minimum_security_class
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
            c.id(),
            c.state(),
            c.security_class(),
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
                w.id(),
                w.state(),
                w.security_class(),
                self.wrap_suites.as_ref().is_none_or(|l| l.contains(&w)),
            )?;
            if class.is_some_and(|c| c != w.security_class()) {
                return Err(Error::Policy);
            }
            class = Some(w.security_class());
        }
        match &header.signature {
            Some((s, _)) => self.check_suite(
                s.id(),
                s.state(),
                s.security_class(),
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

    /// Whether to accept experimental suite IDs (0x8000 to 0xfeff).
    pub fn allow_experimental(mut self, allow: bool) -> Self {
        self.0.allow_experimental = allow;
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
