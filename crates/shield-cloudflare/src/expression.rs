//! Lower portable [`PathMatcher`] values into Cloudflare expression fragments.
//!
//! Fragments are combined by [`combine_expressions`] and optionally prefixed
//! with a host-scope predicate from [`host_scope_expr`]. This module does not
//! enforce plan limits or filter dispositions; packing and deny-only selection
//! live in [`crate::exporter`].

use towershield_core::{
    matcher::{CaseSensitivity, PathMatcher},
    rule::Rule,
};

use crate::options::HostScope;

/// Translate one rule's matcher into a Cloudflare expression fragment.
///
/// Returns `None` when there is no semantics-preserving translation
/// (today: [`PathMatcher::Wildcard`]). Segment matchers are approximated as
/// `contains "/seg/"` and still return `Some`. Case-insensitive rules wrap
/// the path field in `lower(...)`.
pub fn compile_rule_expression(rule: &Rule) -> Option<String> {
    use std::borrow::Cow;

    fn literal(value: &str, insensitive: bool) -> Cow<'_, str> {
        if insensitive && value.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(value.to_ascii_lowercase())
        } else {
            Cow::Borrowed(value)
        }
    }

    let insensitive = rule.case_sensitivity == CaseSensitivity::Insensitive;
    let path = if insensitive {
        "lower(http.request.uri.path)"
    } else {
        "http.request.uri.path"
    };
    let contains = |value: &str| {
        if insensitive {
            format!("lower(http.request.uri.path) contains {value:?}")
        } else {
            format!("http.request.uri.path contains {value:?}")
        }
    };
    match &rule.matcher {
        PathMatcher::Exact(v) => {
            if insensitive {
                Some(format!(
                    "lower(http.request.uri.path) eq {:?}",
                    literal(v, true)
                ))
            } else {
                Some(format!("http.request.uri.path eq {v:?}"))
            }
        }
        PathMatcher::Prefix(v) => Some(format!(
            "starts_with({path}, {:?})",
            literal(v, insensitive)
        )),
        PathMatcher::Suffix(v) => Some(format!("ends_with({path}, {:?})", literal(v, insensitive))),
        PathMatcher::Contains(v) => Some(contains(&literal(v, insensitive))),
        // Core `*` stays in-segment; Cloudflare `*` crosses `/`. Core `**`
        // has no safe CF encoding (consecutive wildcards rejected). Skip so
        // the exporter never claims exact wildcard parity at the edge.
        PathMatcher::Wildcard(_) => None,
        PathMatcher::Segment(v) => {
            // No native segment op: approximate as contains "/seg/" (see
            // crate::parity). Callers still get a fragment plus a soft diagnostic.
            Some(contains(&format!("/{}/", literal(v, insensitive))))
        }
        #[cfg(feature = "regex")]
        PathMatcher::Regex(v) => {
            // Caller must enforce plan regex capability; we only lower syntax.
            if insensitive {
                Some(format!(
                    "http.request.uri.path matches {:?}",
                    format!("(?i:{v})")
                ))
            } else {
                Some(format!("http.request.uri.path matches {:?}", v))
            }
        }
    }
}

/// Optional `http.host in {…}` predicate for hostname-scoped exports.
///
/// [`HostScope::AllHosts`] and empty hostname lists yield `None` (no prefix).
pub fn host_scope_expr(scope: &HostScope) -> Option<String> {
    match scope {
        HostScope::AllHosts => None,
        HostScope::Hostnames(hosts) if hosts.is_empty() => None,
        HostScope::Hostnames(hosts) => {
            let quoted: Vec<String> = hosts.iter().map(|h| format!("{:?}", h)).collect();
            Some(format!("(http.host in {{{}}})", quoted.join(" ")))
        }
    }
}

const HOST_AND: &str = " and\n";
const GROUP_OPEN: &str = "(\n    ";
const GROUP_OR: &str = " or\n    ";
const GROUP_CLOSE: &str = "\n)";

/// Rendered byte length of a nonempty batch, given the sum of its fragment lengths.
pub(crate) fn combined_expression_len(
    count: usize,
    fragment_bytes: usize,
    host_prefix: Option<&str>,
) -> usize {
    let host_bytes = host_prefix.map_or(0, |host| host.len() + HOST_AND.len());
    let group_bytes = if count > 1 {
        GROUP_OPEN.len() + (count - 1) * GROUP_OR.len() + GROUP_CLOSE.len()
    } else {
        0
    };
    host_bytes + fragment_bytes + group_bytes
}

/// Join path fragments with `or`, optionally requiring a host-scope prefix.
///
/// # Panics
///
/// Panics if `fragments` is empty. Callers must only combine after at least
/// one rule compiled successfully.
pub fn combine_expressions(fragments: &[String], host_prefix: Option<&str>) -> String {
    assert!(
        !fragments.is_empty(),
        "cannot combine empty expression list"
    );
    let len = combined_expression_len(
        fragments.len(),
        fragments.iter().map(String::len).sum(),
        host_prefix,
    );
    let mut expression = String::with_capacity(len);
    if let Some(host) = host_prefix {
        expression.push_str(host);
        expression.push_str(HOST_AND);
    }
    if fragments.len() > 1 {
        expression.push_str(GROUP_OPEN);
    }
    expression.push_str(&fragments[0]);
    if fragments.len() > 1 {
        for fragment in &fragments[1..] {
            expression.push_str(GROUP_OR);
            expression.push_str(fragment);
        }
        expression.push_str(GROUP_CLOSE);
    }
    debug_assert_eq!(expression.len(), len);
    expression
}

#[cfg(test)]
mod tests {
    use super::*;
    use towershield_core::{
        matcher::{CaseSensitivity, PathMatcher},
        rule::{Rule, RuleGroup},
    };

    fn rule(m: PathMatcher) -> Rule {
        Rule::deny("test.r", RuleGroup::Secrets, "test", m)
    }

    #[test]
    fn exact_insensitive() {
        let expr = compile_rule_expression(&rule(PathMatcher::Exact("/.env".into())));
        assert_eq!(expr.unwrap(), r#"lower(http.request.uri.path) eq "/.env""#);
    }

    #[test]
    fn exact_sensitive() {
        let rule = rule(PathMatcher::Exact("/.env".into()))
            .with_case_sensitivity(CaseSensitivity::Sensitive);
        let expr = compile_rule_expression(&rule);
        assert_eq!(expr.unwrap(), r#"http.request.uri.path eq "/.env""#);
    }

    #[test]
    fn prefix_insensitive() {
        let expr = compile_rule_expression(&rule(PathMatcher::Prefix("/wp-admin/".into())));
        assert_eq!(
            expr.unwrap(),
            r#"starts_with(lower(http.request.uri.path), "/wp-admin/")"#
        );
    }

    #[test]
    fn suffix_sensitive() {
        let rule = rule(PathMatcher::Suffix(".php".into()))
            .with_case_sensitivity(CaseSensitivity::Sensitive);
        let expr = compile_rule_expression(&rule);
        assert_eq!(expr.unwrap(), r#"ends_with(http.request.uri.path, ".php")"#);
    }

    #[test]
    fn host_scope_two_hosts() {
        let scope = HostScope::Hostnames(vec!["example.com".into(), "www.example.com".into()]);
        let expr = host_scope_expr(&scope).unwrap();
        assert!(expr.contains("example.com"));
        assert!(expr.contains("www.example.com"));
    }

    #[test]
    fn host_scope_all_hosts_is_none() {
        assert!(host_scope_expr(&HostScope::AllHosts).is_none());
    }
}
