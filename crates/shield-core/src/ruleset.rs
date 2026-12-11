//! Rule-set assembly, compile-time validation, and per-request evaluation.
//!
//! [`RuleSet`] is the serializable, mutable collection. [`CompiledRuleSet`]
//! is the startup-validated form used on the request path: disabled rules are
//! dropped, matchers are normalised for case policy, and regex patterns fail
//! fast via [`CompileError`].

use crate::{
    ShieldDecision, ShieldMatch,
    inspection::InspectionPath,
    matcher::{CaseSensitivity, MatchKind, PathMatcher},
    rule::{Rule, RuleDisposition},
};
use std::{collections::HashMap, sync::Arc};

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

#[cfg(feature = "regex")]
use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};

#[cfg(all(feature = "rayon", feature = "regex"))]
const PARALLEL_REGEX_COMPILE_THRESHOLD: usize = 256;

/// Schema version embedded in serialised rule files.
///
/// Bump when the on-disk / JSON shape of [`RuleSet`] changes incompatibly.
/// Rule *content* changes are covered by crate semver, not this field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct RuleSchemaVersion(pub u32);

impl RuleSchemaVersion {
    /// Schema version understood by this crate build.
    pub const CURRENT: Self = RuleSchemaVersion(1);
}

impl Default for RuleSchemaVersion {
    fn default() -> Self {
        Self::CURRENT
    }
}

/// Versioned, ordered collection of declarative [`Rule`] values.
///
/// This is the authoring and serialization form. Call [`RuleSet::compile`]
/// once at process startup (or after a config reload) to obtain a
/// [`CompiledRuleSet`] for evaluation.
#[derive(Debug, Clone, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct RuleSet {
    /// Schema version for forwards-compatibility checks by loaders.
    #[cfg_attr(feature = "serde", serde(rename = "schema-version"))]
    pub schema_version: RuleSchemaVersion,
    /// Ordered rules. Within each disposition pass, earlier list entries win.
    pub rules: Vec<Rule>,
}

impl RuleSet {
    /// Empty rule set at [`RuleSchemaVersion::CURRENT`].
    ///
    /// Prefer [`crate::DEFAULT_RULES`] when you want the built-in denylist as
    /// a starting point rather than an empty collection.
    pub fn new() -> Self {
        Self::default()
    }

    /// Append a rule at the end of the ordered list and return `self`.
    ///
    /// Within each disposition pass at evaluate time, earlier entries win.
    pub fn push(mut self, rule: Rule) -> Self {
        self.rules.push(rule);
        self
    }

    /// Validate and lower all **enabled** rules into a [`CompiledRuleSet`].
    ///
    /// Disabled rules are omitted. Invalid regex patterns surface as
    /// [`CompileError::InvalidRegex`]. With the optional `rayon` feature,
    /// large custom sets compile in parallel; normal-sized sets stay
    /// sequential to avoid thread-pool scheduling overhead.
    pub fn compile(self) -> Result<CompiledRuleSet, CompileError> {
        #[cfg(feature = "rayon")]
        let lowered = {
            use rayon::prelude::*;

            if should_compile_in_parallel(&self.rules) {
                // Collect every result in indexed order before propagating an
                // error so multiple invalid regexes remain deterministic.
                self.rules
                    .into_par_iter()
                    .map(lower_rule)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                self.rules
                    .into_iter()
                    .map(lower_rule)
                    .collect::<Result<Vec<_>, _>>()?
            }
        };

        #[cfg(not(feature = "rayon"))]
        let lowered = self
            .rules
            .into_iter()
            .map(lower_rule)
            .collect::<Result<Vec<_>, _>>()?;

        let allow_count = lowered
            .iter()
            .flatten()
            .filter(|(disposition, _)| *disposition == RuleDisposition::Allow)
            .count();
        let deny_count = lowered.iter().flatten().count() - allow_count;
        let mut allow_rules = Vec::with_capacity(allow_count);
        let mut deny_rules = Vec::with_capacity(deny_count);
        for (disposition, compiled) in lowered.into_iter().flatten() {
            match disposition {
                RuleDisposition::Allow => allow_rules.push(compiled),
                RuleDisposition::Deny => deny_rules.push(compiled),
            }
        }
        let deny_index = build_deny_index(&deny_rules);
        let remaining = &deny_rules[deny_index.as_ref().map_or(0, |(_, len)| *len)..];
        let remaining_case = remaining.split_first().and_then(|(first, rest)| {
            rest.iter()
                .all(|r| r.case == first.case)
                .then_some(first.case)
        });
        let exact_tail_lengths = if deny_index.is_some() && remaining_case.is_some() {
            exact_lengths(remaining)
        } else {
            None
        };
        Ok(CompiledRuleSet(Arc::new(CompiledTables {
            deny_index,
            remaining_case,
            exact_tail_lengths,
            allow_rules,
            deny_rules,
        })))
    }
}

#[cfg(all(feature = "rayon", feature = "regex"))]
fn should_compile_in_parallel(rules: &[Rule]) -> bool {
    rules
        .iter()
        .filter(|rule| rule.enabled && matches!(&rule.matcher, PathMatcher::Regex(_)))
        .take(PARALLEL_REGEX_COMPILE_THRESHOLD)
        .count()
        == PARALLEL_REGEX_COMPILE_THRESHOLD
}

#[cfg(all(feature = "rayon", not(feature = "regex")))]
fn should_compile_in_parallel(_rules: &[Rule]) -> bool {
    false
}

/// Drop disabled rules; normalise the matcher and surface regex compile errors.
fn lower_rule(rule: Rule) -> Result<Option<(RuleDisposition, CompiledRule)>, CompileError> {
    if !rule.enabled {
        return Ok(None);
    }
    let match_kind = MatchKind::from(&rule.matcher);
    let compiled = CompiledRule {
        id: rule.id,
        group: rule.group,
        match_kind,
        case: rule.case_sensitivity,
        inner: CompiledMatcher::new(rule.matcher, rule.case_sensitivity)?,
        builtin: rule.builtin,
    };
    Ok(Some((rule.disposition, compiled)))
}

/// Failure to lower a [`RuleSet`] into a [`CompiledRuleSet`].
///
/// Raised only for invalid regex patterns when the `regex` feature is
/// enabled. Exact, prefix, suffix, segment, contains, and wildcard matchers
/// always compile.
#[derive(Debug)]
pub enum CompileError {
    /// A regex matcher pattern failed to compile (requires the `regex` feature).
    InvalidRegex(String),
}

impl std::fmt::Display for CompileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidRegex(reason) => write!(f, "invalid regex in rule: {reason}"),
        }
    }
}

impl std::error::Error for CompileError {}

/// One rule after compile-time normalisation (case fold, regex build).
#[derive(Debug, Clone)]
struct CompiledRule {
    id: crate::rule::RuleId,
    group: crate::rule::RuleGroup,
    match_kind: MatchKind,
    case: CaseSensitivity,
    inner: CompiledMatcher,
    builtin: bool,
}

impl CompiledRule {
    fn block(&self) -> ShieldDecision {
        ShieldDecision::Block(ShieldMatch {
            rule_id: self.id.clone(),
            group: self.group.clone(),
            match_kind: self.match_kind,
            is_builtin: self.builtin,
        })
    }
}

#[derive(Debug, Clone)]
enum CompiledMatcher {
    Exact(String),
    Prefix(String),
    Suffix(String),
    Segment(String),
    Contains(String),
    Wildcard(WildcardPattern),
    #[cfg(feature = "regex")]
    Regex(Regex),
}

impl CompiledMatcher {
    fn new(m: PathMatcher, case: CaseSensitivity) -> Result<Self, CompileError> {
        let normalize = |mut value: String| {
            if case == CaseSensitivity::Insensitive {
                value.make_ascii_lowercase();
            }
            value
        };
        Ok(match m {
            PathMatcher::Exact(s) => CompiledMatcher::Exact(normalize(s)),
            PathMatcher::Prefix(s) => CompiledMatcher::Prefix(normalize(s)),
            PathMatcher::Suffix(s) => CompiledMatcher::Suffix(normalize(s)),
            PathMatcher::Segment(s) => CompiledMatcher::Segment(normalize(s)),
            PathMatcher::Contains(s) => CompiledMatcher::Contains(normalize(s)),
            PathMatcher::Wildcard(s) => {
                CompiledMatcher::Wildcard(WildcardPattern::compile(normalize(s)))
            }
            #[cfg(feature = "regex")]
            PathMatcher::Regex(s) => {
                let re = RegexBuilder::new(&s)
                    .case_insensitive(case == CaseSensitivity::Insensitive)
                    .unicode(false)
                    .build()
                    .map_err(|e| CompileError::InvalidRegex(format!("{}: {}", s, e)))?;
                CompiledMatcher::Regex(re)
            }
        })
    }

    fn matches(&self, path: &str) -> bool {
        // Pattern strings were case-folded at compile; caller must pass the
        // form from InspectionPath::for_case so both sides agree.
        match self {
            CompiledMatcher::Exact(v) => path == v.as_str(),
            CompiledMatcher::Prefix(v) => path.starts_with(v.as_str()),
            CompiledMatcher::Suffix(v) => path.ends_with(v.as_str()),
            CompiledMatcher::Segment(v) => segment_match(path, v),
            CompiledMatcher::Contains(v) => path.contains(v.as_str()),
            CompiledMatcher::Wildcard(w) => w.matches(path),
            #[cfg(feature = "regex")]
            CompiledMatcher::Regex(re) => re.is_match(path),
        }
    }
}

/// Startup-compiled rules ready for per-request evaluation.
///
/// Cheap to clone: compiled allow and deny tables are shared via [`Arc`].
#[derive(Clone)]
pub struct CompiledRuleSet(Arc<CompiledTables>);

impl std::fmt::Debug for CompiledRuleSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledRuleSet")
            .field("allow_rules", &self.0.allow_rules)
            .field("deny_rules", &self.0.deny_rules)
            .finish()
    }
}

struct CompiledTables {
    allow_rules: Vec<CompiledRule>,
    deny_rules: Vec<CompiledRule>,
    deny_index: Option<(DenyIndex, usize)>,
    // None for a mixed or empty remainder; neither permits eager case selection.
    remaining_case: Option<CaseSensitivity>,
    exact_tail_lengths: Option<Box<[usize]>>,
}

fn exact_lengths(rules: &[CompiledRule]) -> Option<Box<[usize]>> {
    // Short tails cost less to scan than to index separately.
    if rules.len() < 64 {
        return None;
    }
    let mut lengths = std::collections::BTreeSet::new();
    for rule in rules {
        let CompiledMatcher::Exact(key) = &rule.inner else {
            return None;
        };
        lengths.insert(key.len());
    }
    Some(lengths.into_iter().collect())
}

// Indexes cover rules 1..prefix_len; rule zero is always tested directly.
enum DenyIndex {
    Exact {
        lookup: HashMap<String, usize>,
        min_len: usize,
        max_len: usize,
    },
    LiteralCandidates(Box<[([u8; 4], usize)]>),
    #[cfg(feature = "regex")]
    Patterns(RegexSet),
}

const DENY_INDEX_TEXT_BUDGET: usize = 128 * 1024;

fn build_deny_index(rules: &[CompiledRule]) -> Option<(DenyIndex, usize)> {
    let prefix = &rules[..rules.len().min(4096)];
    if prefix.len() < 32 {
        return None;
    }
    if prefix.len() < rules.len() {
        let first = &prefix[0];
        if first.match_kind != MatchKind::Exact {
            return None;
        }
        let mut budget = DENY_INDEX_TEXT_BUDGET;
        for rule in &prefix[1..] {
            let CompiledMatcher::Exact(key) = &rule.inner else {
                return None;
            };
            if rule.case != first.case {
                return None;
            }
            budget = budget.checked_sub(key.len())?;
        }
    }
    let rules = prefix;
    // Select the longest representable prefix before building anything. Rule
    // zero is direct; short literals constrain only the four-byte index.
    let end = 1 + rules[1..]
        .iter()
        .take_while(|r| {
            r.case == rules[0].case
                && !matches!(
                    r.match_kind,
                    MatchKind::Contains | MatchKind::Segment | MatchKind::Wildcard
                )
        })
        .count();
    if end < 32 {
        return None;
    }
    let rules = &rules[..end];
    #[cfg(feature = "regex")]
    if rules[1..].iter().any(|r| r.match_kind == MatchKind::Regex) {
        return build_deny_set(rules).map(|set| (DenyIndex::Patterns(set), end));
    }
    let exact_end = rules
        .iter()
        .take_while(|r| r.match_kind == MatchKind::Exact)
        .count();
    let literal_end = if exact_end == end {
        end
    } else {
        1 + rules[1..]
            .iter()
            .take_while(|r| literal_key(&r.inner).is_some())
            .count()
    };
    if exact_end.max(literal_end) < 32 {
        return None;
    }
    if exact_end >= literal_end {
        let mut budget = DENY_INDEX_TEXT_BUDGET;
        let mut lookup = HashMap::with_capacity(exact_end - 1);
        let mut min_len = usize::MAX;
        let mut max_len = 0;
        for (i, rule) in rules[1..exact_end].iter().enumerate() {
            let CompiledMatcher::Exact(key) = &rule.inner else {
                return None;
            };
            budget = budget.checked_sub(key.len())?;
            min_len = min_len.min(key.len());
            max_len = max_len.max(key.len());
            lookup.entry(key.clone()).or_insert(i);
        }
        return Some((
            DenyIndex::Exact {
                lookup,
                min_len,
                max_len,
            },
            exact_end,
        ));
    }
    // Don't build an automaton just for literals (including a literal-only tail).
    #[cfg(feature = "regex")]
    {
        if !matches!(
            rules[0].match_kind,
            MatchKind::Exact | MatchKind::Prefix | MatchKind::Suffix
        ) {
            return None;
        }
    }
    let mut pairs = Vec::with_capacity(literal_end - 1);
    for (i, rule) in rules[1..literal_end].iter().enumerate() {
        pairs.push((*literal_key(&rule.inner)?, i));
    }
    pairs.sort_unstable(); // Equal keys are now in declaration order.
    Some((
        DenyIndex::LiteralCandidates(pairs.into_boxed_slice()),
        literal_end,
    ))
}

fn literal_key(matcher: &CompiledMatcher) -> Option<&[u8; 4]> {
    match matcher {
        CompiledMatcher::Exact(s) | CompiledMatcher::Prefix(s) => s.as_bytes().first_chunk(),
        CompiledMatcher::Suffix(s) => s.as_bytes().last_chunk(),
        _ => None,
    }
}

#[cfg(feature = "regex")]
fn build_deny_set(rules: &[CompiledRule]) -> Option<RegexSet> {
    let case = rules[0].case;
    let mut budget = DENY_INDEX_TEXT_BUDGET;
    let mut patterns = Vec::with_capacity(rules.len() - 1);
    for rule in &rules[1..] {
        use CompiledMatcher::*;
        let (start, text, end) = match &rule.inner {
            Exact(s) => (r"\A", s.as_str(), r"\z"),
            Prefix(s) => (r"\A", s.as_str(), ""),
            Suffix(s) => ("", s.as_str(), r"\z"),
            Regex(re) => ("", re.as_str(), ""),
            _ => return None,
        };
        budget = budget.checked_sub(text.len())?;
        patterns.push(if matches!(rule.inner, Regex(_)) {
            text.to_owned()
        } else {
            // Both sides of a literal comparison already have the right case.
            format!("(?-i){start}{}{end}", regex::escape(text))
        });
    }
    RegexSetBuilder::new(patterns)
        .case_insensitive(case == CaseSensitivity::Insensitive)
        .unicode(false)
        .size_limit(1 << 20)
        .build()
        .ok()
}

impl CompiledRuleSet {
    /// Decide allow/block for a path that has already been inspected.
    ///
    /// Evaluation order:
    /// 1. First matching **allow** → [`ShieldDecision::Allow`]
    /// 2. First matching **deny** → [`ShieldDecision::Block`]
    /// 3. No match → allow (fail open for unmatched application traffic)
    ///
    /// The request body and headers are never consulted; only
    /// [`InspectionPath`] forms participate.
    pub fn evaluate(&self, path: &InspectionPath<'_>) -> ShieldDecision {
        let tables = &self.0;
        // Pass 1 – allow rules are absolute exclusions.
        for rule in &tables.allow_rules {
            if rule.inner.matches(path.for_case(rule.case)) {
                return ShieldDecision::Allow;
            }
        }

        // Pass 2 – deny rules.
        let mut remaining = tables.deny_rules.as_slice();
        if let Some((index, len)) = &tables.deny_index {
            let first = &tables.deny_rules[0];
            let text = path.for_case(first.case);
            if first.inner.matches(text) {
                return first.block();
            }
            let hit = match index {
                DenyIndex::Exact {
                    lookup,
                    min_len,
                    max_len,
                } => {
                    if (*min_len..=*max_len).contains(&text.len()) {
                        lookup.get(text).copied()
                    } else {
                        None
                    }
                }
                DenyIndex::LiteralCandidates(pairs) => {
                    let bytes = text.as_bytes();
                    let first = |key: &[u8; 4]| {
                        let start = pairs.partition_point(|(k, _)| k < key);
                        pairs[start..]
                            .iter()
                            .take_while(|(k, _)| k == key)
                            .map(|&(_, i)| i)
                            .find(|&i| tables.deny_rules[i + 1].inner.matches(text))
                    };
                    let head = bytes.first_chunk();
                    let tail = bytes.last_chunk();
                    head.and_then(first)
                        .into_iter()
                        .chain(tail.filter(|k| Some(*k) != head).and_then(first))
                        .min()
                }
                // Set matches are ordered by pattern index, not position in the path.
                #[cfg(feature = "regex")]
                DenyIndex::Patterns(set) if set.is_match(text) => set.matches(text).iter().next(),
                #[cfg(feature = "regex")]
                DenyIndex::Patterns(_) => None,
            };
            if let Some(i) = hit {
                return tables.deny_rules[i + 1].block();
            }
            remaining = &remaining[*len..];
        }
        if let Some(case) = tables.remaining_case {
            let text = path.for_case(case);
            if tables
                .exact_tail_lengths
                .as_ref()
                .is_some_and(|lengths| lengths.binary_search(&text.len()).is_err())
            {
                return ShieldDecision::Allow;
            }
            for rule in remaining {
                if rule.inner.matches(text) {
                    return rule.block();
                }
            }
            return ShieldDecision::Allow;
        }
        for rule in remaining {
            if rule.inner.matches(path.for_case(rule.case)) {
                return rule.block();
            }
        }

        ShieldDecision::Allow
    }
}

/// True when `segment` equals a complete `/`-delimited component of `path`.
///
/// The segment value itself must not contain `/`.
fn segment_match(path: &str, segment: &str) -> bool {
    path.split('/').any(|s| s == segment)
}

// ── Wildcard pattern ────────────────────────────────────────────────────────

/// Compiled `*` / `**` pattern used by [`PathMatcher::Wildcard`].
///
/// Tokenised at compile time so evaluation only walks path slices:
/// - `*` – any run of characters that does not include `/`
/// - `**` – any run of characters including `/`
///
/// Not exported to Cloudflare with exact semantics (see the cloudflare
/// crate's parity module); keep wildcards Tower-side or rewrite for export.
#[derive(Debug, Clone)]
struct WildcardPattern {
    tokens: Vec<WildToken>,
}

#[derive(Debug, Clone)]
enum WildToken {
    Literal(String),
    /// `*` – non-slash run.
    Star,
    /// `**` – any run, may cross `/`.
    DoubleStar,
}

impl WildcardPattern {
    fn compile(pattern: String) -> Self {
        let mut tokens = Vec::new();
        let mut lit = String::new();
        let mut chars = pattern.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '*' {
                if !lit.is_empty() {
                    tokens.push(WildToken::Literal(std::mem::take(&mut lit)));
                }
                if chars.peek() == Some(&'*') {
                    chars.next();
                    tokens.push(WildToken::DoubleStar);
                } else {
                    tokens.push(WildToken::Star);
                }
            } else {
                lit.push(c);
            }
        }
        if !lit.is_empty() {
            tokens.push(WildToken::Literal(lit));
        }
        WildcardPattern { tokens }
    }

    fn matches(&self, path: &str) -> bool {
        wildcard_match(&self.tokens, path)
    }
}

/// Recursive backtracking matcher for [`WildcardPattern`] tokens.
fn wildcard_match(tokens: &[WildToken], path: &str) -> bool {
    if tokens.is_empty() {
        return path.is_empty();
    }
    match &tokens[0] {
        WildToken::Literal(lit) => {
            if path.starts_with(lit.as_str()) {
                wildcard_match(&tokens[1..], &path[lit.len()..])
            } else {
                false
            }
        }
        WildToken::Star => {
            // Grow a non-`/` prefix until the remaining tokens match the tail.
            for n in 0..=path.len() {
                let (head, tail) = path.split_at(n);
                if head.contains('/') {
                    break;
                }
                if wildcard_match(&tokens[1..], tail) {
                    return true;
                }
            }
            false
        }
        WildToken::DoubleStar => {
            if tokens.len() == 1 {
                return true;
            }
            if let [WildToken::Literal(lit)] = &tokens[1..] {
                return path.ends_with(lit.as_str());
            }
            // Same, but the prefix may include `/` (split only on char boundaries).
            for n in 0..=path.len() {
                if !path.is_char_boundary(n) {
                    continue;
                }
                if wildcard_match(&tokens[1..], &path[n..]) {
                    return true;
                }
            }
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::defaults::DEFAULT_RULES;
    use crate::inspection::InspectionPath;
    use crate::matcher::{CaseSensitivity, PathMatcher};
    use crate::rule::{Rule, RuleGroup};

    fn eval(rules: Vec<Rule>, path: &str) -> ShieldDecision {
        let rs = rules
            .into_iter()
            .fold(RuleSet::new(), |rs, r| rs.push(r))
            .compile()
            .unwrap();
        rs.evaluate(&InspectionPath::new(path))
    }

    fn deny_exact(path: &str) -> Rule {
        Rule::deny(
            "t.exact",
            RuleGroup::Secrets,
            "test",
            PathMatcher::Exact(path.into()),
        )
    }
    fn deny_prefix(path: &str) -> Rule {
        Rule::deny(
            "t.prefix",
            RuleGroup::Secrets,
            "test",
            PathMatcher::Prefix(path.into()),
        )
    }
    fn deny_suffix(s: &str) -> Rule {
        Rule::deny(
            "t.suffix",
            RuleGroup::Secrets,
            "test",
            PathMatcher::Suffix(s.into()),
        )
    }
    fn deny_segment(s: &str) -> Rule {
        Rule::deny(
            "t.segment",
            RuleGroup::Secrets,
            "test",
            PathMatcher::Segment(s.into()),
        )
    }
    fn deny_contains(s: &str) -> Rule {
        Rule::deny(
            "t.contains",
            RuleGroup::Secrets,
            "test",
            PathMatcher::Contains(s.into()),
        )
    }
    fn deny_wildcard(s: &str) -> Rule {
        Rule::deny(
            "t.wildcard",
            RuleGroup::Secrets,
            "test",
            PathMatcher::Wildcard(s.into()),
        )
    }

    #[test]
    fn exact_match() {
        assert_eq!(eval(vec![deny_exact("/.env")], "/.env"), block());
        assert_ne!(eval(vec![deny_exact("/.env")], "/.env.local"), block());
    }

    #[test]
    fn prefix_match() {
        assert!(matches!(
            eval(vec![deny_prefix("/wp-admin/")], "/wp-admin/options.php"),
            ShieldDecision::Block(_)
        ));
        assert_eq!(
            eval(vec![deny_prefix("/wp-admin/")], "/wp-admin"),
            ShieldDecision::Allow
        );
    }

    #[test]
    fn suffix_match() {
        assert!(matches!(
            eval(vec![deny_suffix(".php")], "/shell.php"),
            ShieldDecision::Block(_)
        ));
        assert_eq!(
            eval(vec![deny_suffix(".php")], "/shell.php.bak"),
            ShieldDecision::Allow
        );
    }

    #[test]
    fn segment_match_test() {
        assert!(matches!(
            eval(vec![deny_segment(".git")], "/.git/config"),
            ShieldDecision::Block(_)
        ));
        assert_eq!(
            eval(vec![deny_segment(".git")], "/.gitconfig"),
            ShieldDecision::Allow
        );
    }

    #[test]
    fn contains_match() {
        assert!(matches!(
            eval(vec![deny_contains(".env")], "/dir/.env.backup"),
            ShieldDecision::Block(_)
        ));
    }

    #[test]
    fn wildcard_match_test() {
        assert!(matches!(
            eval(vec![deny_wildcard("/wp-content/*")], "/wp-content/themes"),
            ShieldDecision::Block(_)
        ));
        // ** crosses slashes
        assert!(matches!(
            eval(
                vec![deny_wildcard("/wp-content/**")],
                "/wp-content/plugins/foo"
            ),
            ShieldDecision::Block(_)
        ));
    }

    #[test]
    fn allow_overrides_deny() {
        let rules = vec![
            Rule::allow(
                "a.metrics",
                RuleGroup::Custom("app".into()),
                "allow",
                PathMatcher::Exact("/metrics".into()),
            ),
            Rule::deny(
                "d.metrics",
                RuleGroup::Debug,
                "deny",
                PathMatcher::Exact("/metrics".into()),
            ),
        ];
        assert_eq!(eval(rules, "/metrics"), ShieldDecision::Allow);
    }

    #[test]
    fn query_string_not_matched() {
        // The engine receives only the path component; query strings should
        // not affect matching. (Tested via InspectionPath which is given
        // only the path.)
        let p = InspectionPath::new("/safe");
        let rs = RuleSet::new().push(deny_exact("/.env")).compile().unwrap();
        assert_eq!(rs.evaluate(&p), ShieldDecision::Allow);
    }

    #[test]
    fn case_insensitive_default() {
        // All compiled matchers lowercase both value and path.
        assert!(matches!(
            eval(vec![deny_exact("/.env")], "/.ENV"),
            ShieldDecision::Block(_)
        ));
    }

    #[test]
    fn case_sensitive_rule_preserves_case() {
        let rule = deny_exact("/Admin").with_case_sensitivity(CaseSensitivity::Sensitive);

        assert!(matches!(
            eval(vec![rule.clone()], "/Admin"),
            ShieldDecision::Block(_)
        ));
        assert_eq!(eval(vec![rule], "/admin"), ShieldDecision::Allow);
    }

    #[test]
    fn large_exact_list_preserves_winning_rule_and_allow_priority() {
        let mut rules = RuleSet::new().push(deny_exact("/first"));
        for i in 0..63 {
            rules = rules.push(deny_exact(&format!("/tenant/{i}")));
        }
        let late = Rule::deny(
            "tenant.last",
            RuleGroup::Debug,
            "",
            PathMatcher::Exact("/tenant/63".into()),
        )
        .builtin();
        let expected_late = eval(vec![late.clone()], "/tenant/63");
        rules = rules
            .push(deny_exact("/FIRST").builtin())
            .push(late)
            .push(deny_exact("/TENANT/63"))
            .push(Rule::allow(
                "a",
                RuleGroup::Debug,
                "",
                PathMatcher::Exact("/tenant/0".into()),
            ));
        let homogeneous = rules.clone().compile().unwrap();
        let mixed = rules
            .push(deny_exact("/Case").with_case_sensitivity(CaseSensitivity::Sensitive))
            .push(deny_prefix("/Case").with_case_sensitivity(CaseSensitivity::Sensitive))
            .push(deny_prefix("/TENANT/63"))
            .compile()
            .unwrap();
        for set in [&homogeneous, &mixed] {
            assert_eq!(set.evaluate(&InspectionPath::new("/FIRST")), block());
            assert_eq!(
                set.evaluate(&InspectionPath::new("/TENANT/63")),
                expected_late
            );
            for path in ["/TENANT/0", "/tenant/64", "/case"] {
                assert_eq!(
                    set.evaluate(&InspectionPath::new(path)),
                    ShieldDecision::Allow
                );
            }
        }
        assert_eq!(mixed.evaluate(&InspectionPath::new("/Case")), block());
    }

    #[test]
    fn tail_matchers_end_a_prefix_without_skipping_later_rules() {
        let compiled = DEFAULT_RULES
            .get()
            .push(deny_exact("/x"))
            .push(deny_segment("draft"))
            .push(deny_contains("draft"))
            .compile()
            .unwrap();
        for (raw, winning) in [
            ("/x", deny_exact("/x")),
            ("/art/draft", deny_segment("draft")),
            ("/art/drafts", deny_contains("draft")),
        ] {
            assert_eq!(
                compiled.evaluate(&InspectionPath::new(raw)),
                eval(vec![winning], raw)
            );
        }
    }

    #[test]
    fn an_exact_prefix_can_include_keys_too_short_for_literal_candidates() {
        for count in [32, 4096] {
            let mut rules = RuleSet::new();
            rules.rules.resize(count, deny_exact("/x"));
            let tail = deny_prefix("/Art").with_case_sensitivity(CaseSensitivity::Sensitive);
            let compiled = rules.push(tail.clone()).compile().unwrap();
            assert_eq!(
                compiled.evaluate(&InspectionPath::new("/Artist")),
                eval(vec![tail], "/Artist")
            );
            assert_eq!(
                compiled.evaluate(&InspectionPath::new("/artist")),
                ShieldDecision::Allow
            );
        }
    }

    #[test]
    fn large_exact_tail_checks_decoded_keys_and_later_non_exact_rules() {
        let mut rules = RuleSet::new();
        rules.rules.resize(4096, deny_exact("/first"));
        rules.rules.resize(4096 + 63, deny_exact("/second"));
        let rules = rules.push(deny_exact("/art"));
        let exact = rules.clone().compile().unwrap();
        assert_eq!(exact.evaluate(&InspectionPath::new("/%41rt")), block());
        assert_eq!(
            exact.evaluate(&InspectionPath::new("/arm")),
            ShieldDecision::Allow
        );

        let mixed = rules.push(deny_prefix("/art/")).compile().unwrap();
        let path = "/art/collection/spring";
        assert_eq!(
            mixed.evaluate(&InspectionPath::new(path)),
            eval(vec![deny_prefix("/art/")], path)
        );
    }

    #[cfg(feature = "regex")]
    #[test]
    fn large_deny_list_still_rejects_an_invalid_regex() {
        let mut rules = RuleSet::new();
        rules.rules.resize(64, deny_exact("/safe-to-compile"));
        let rules = rules.push(Rule::deny(
            "bad",
            RuleGroup::Debug,
            "",
            PathMatcher::Regex("(".into()),
        ));
        assert!(matches!(
            rules.compile(),
            Err(CompileError::InvalidRegex(_))
        ));
    }

    #[test]
    fn appending_duplicate_denies_preserves_mixed_matcher_results() {
        for case in [CaseSensitivity::Sensitive, CaseSensitivity::Insensitive] {
            let rules = [
                deny_exact("/first.php"),
                deny_suffix(".php"),
                deny_prefix("/a[b"),
                deny_exact("/É+"),
                #[cfg(feature = "regex")]
                Rule::deny(
                    "re",
                    RuleGroup::Debug,
                    "",
                    PathMatcher::Regex(r"^/A(?-i:b)$".into()),
                ),
            ];
            let mut authored = rules.into_iter().fold(RuleSet::new(), |rs, r| {
                rs.push(r.with_case_sensitivity(case))
            });
            let small = authored.clone().compile().unwrap();
            let duplicate = authored.rules[0].clone();
            authored.rules.resize(64, duplicate);
            let large = authored.compile().unwrap();
            for raw in [
                "/first.php",
                "/a[b.php",
                "/a[bx",
                "/xa[bx",
                "/x.php%0A",
                "/É+",
                "/é+",
                "/é",
                "/ab",
                "/AB",
                "/Ab",
                "/miss",
            ] {
                let path = InspectionPath::new(raw);
                assert_eq!(
                    large.evaluate(&path),
                    small.evaluate(&path),
                    "{case:?} {raw}"
                );
            }
        }
    }

    #[cfg(feature = "regex")]
    #[test]
    fn regex_uses_ascii_case_insensitivity() {
        let rule = Rule::deny(
            "t.regex",
            RuleGroup::Secrets,
            "test",
            PathMatcher::Regex(r"^/admin/[a-z]+$".into()),
        );
        assert!(matches!(
            eval(vec![rule], "/ADMIN/Users"),
            ShieldDecision::Block(_)
        ));
    }

    #[cfg(all(feature = "rayon", feature = "regex"))]
    #[test]
    fn parallel_regex_compile_preserves_rule_order() {
        let rules = (0..PARALLEL_REGEX_COMPILE_THRESHOLD).fold(RuleSet::new(), |rules, index| {
            rules.push(Rule::deny(
                crate::RuleId::new(format!("t.regex_{index}")),
                RuleGroup::Secrets,
                "test",
                PathMatcher::Regex(if index < 2 {
                    r"^/match$".into()
                } else {
                    format!(r"^/no-match/{index}$")
                }),
            ))
        });
        let decision = rules
            .compile()
            .unwrap()
            .evaluate(&InspectionPath::new("/match"));
        let ShieldDecision::Block(matched) = decision else {
            panic!("expected block")
        };
        assert_eq!(matched.rule_id, crate::RuleId::new("t.regex_0"));
    }

    #[test]
    fn encoded_bypass_dotenv() {
        // %2e decodes to '.', so /%2eenv -> /.env
        assert!(matches!(
            eval(vec![deny_exact("/.env")], "/%2eenv"),
            ShieldDecision::Block(_)
        ));
    }

    #[test]
    fn root_path_allowed() {
        assert_eq!(eval(vec![], "/"), ShieldDecision::Allow);
    }

    #[test]
    fn default_rules_compile() {
        let rs = DEFAULT_RULES.get().compile().unwrap();
        // Spot check a few known blocked paths.
        let blocked = [
            "/.env",
            "/.git/config",
            "/.aws/credentials",
            "/wp-login.php",
            "/actuator/env",
            "/.ssh/id_rsa",
        ];
        for p in &blocked {
            let ip = InspectionPath::new(p);
            assert!(
                matches!(rs.evaluate(&ip), ShieldDecision::Block(_)),
                "Expected {} to be blocked",
                p
            );
        }
    }

    #[test]
    fn default_rules_do_not_block_app_paths() {
        let rs = DEFAULT_RULES.get().compile().unwrap();
        let safe = ["/", "/admin", "/api", "/graphql", "/health", "/dashboard"];
        for p in &safe {
            let ip = InspectionPath::new(p);
            assert_eq!(
                rs.evaluate(&ip),
                ShieldDecision::Allow,
                "Expected {} to be allowed",
                p
            );
        }
    }

    fn block() -> ShieldDecision {
        ShieldDecision::Block(ShieldMatch {
            rule_id: "t.exact".into(),
            group: RuleGroup::Secrets,
            match_kind: MatchKind::Exact,
            is_builtin: false,
        })
    }
}
