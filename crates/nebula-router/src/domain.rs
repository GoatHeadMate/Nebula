//! High-speed domain matcher combining exact HashSet, reversed-label Suffix Trie,
//! Aho-Corasick multi-keyword matching, and compiled RegexSet.

use std::collections::{HashMap, HashSet};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use nebula_core::{NebulaError, Result, normalize_domain, normalize_domain_cow};
use regex::RegexSet;

#[derive(Debug, Default)]
struct SuffixNode {
    terminal: bool,
    children: HashMap<String, SuffixNode>,
}

/// Immutable compiled domain matcher.
#[derive(Debug, Default)]
pub struct DomainMatcher {
    exact: HashSet<String>,
    suffix_root: SuffixNode,
    keywords: Option<AhoCorasick>,
    regexes: Option<RegexSet>,
}

impl DomainMatcher {
    /// Creates a new builder.
    pub fn builder() -> DomainMatcherBuilder {
        DomainMatcherBuilder::default()
    }

    /// Returns `true` if `domain` matches any exact, suffix, keyword, or regex pattern.
    pub fn matches(&self, domain: &str) -> bool {
        let norm = normalize_domain_cow(domain);
        if norm.is_empty() {
            return false;
        }
        if self.exact.contains(norm.as_ref()) {
            return true;
        }
        if self.matches_suffix(norm.as_ref()) {
            return true;
        }
        if let Some(ac) = &self.keywords
            && ac.is_match(norm.as_ref())
        {
            return true;
        }
        if let Some(re) = &self.regexes
            && re.is_match(norm.as_ref())
        {
            return true;
        }
        false
    }

    /// Returns `true` if `domain` matches a reversed-label suffix entry.
    pub fn matches_suffix(&self, normalized_domain: &str) -> bool {
        let mut node = &self.suffix_root;
        for label in normalized_domain.rsplit('.') {
            if node.terminal {
                return true;
            }
            match node.children.get(label) {
                Some(next) => node = next,
                None => return false,
            }
        }
        node.terminal
    }

    /// Returns `true` if this matcher has no rules.
    pub fn is_empty(&self) -> bool {
        self.exact.is_empty()
            && !self.suffix_root.terminal
            && self.suffix_root.children.is_empty()
            && self.keywords.is_none()
            && self.regexes.is_none()
    }
}

/// Builder for [`DomainMatcher`].
#[derive(Debug, Default)]
pub struct DomainMatcherBuilder {
    exact: HashSet<String>,
    suffix_root: SuffixNode,
    keywords: Vec<String>,
    regexes: Vec<String>,
}

impl DomainMatcherBuilder {
    /// Adds an exact domain match.
    pub fn add_exact(&mut self, domain: &str) -> &mut Self {
        let norm = normalize_domain(domain);
        if !norm.is_empty() {
            self.exact.insert(norm);
        }
        self
    }

    /// Adds a domain suffix match (matches the domain itself and all subdomains).
    pub fn add_suffix(&mut self, suffix: &str) -> &mut Self {
        let trimmed = suffix.trim();
        let stripped = trimmed
            .strip_prefix("+.")
            .or_else(|| trimmed.strip_prefix("*."))
            .or_else(|| trimmed.strip_prefix('.'))
            .unwrap_or(trimmed);
        let norm = normalize_domain(stripped);
        if norm.is_empty() {
            return self;
        }
        let mut node = &mut self.suffix_root;
        for label in norm.rsplit('.') {
            node = node.children.entry(label.to_string()).or_default();
        }
        node.terminal = true;
        self
    }

    /// Adds a case-insensitive substring keyword match.
    pub fn add_keyword(&mut self, keyword: &str) -> &mut Self {
        let kw = keyword.trim().to_ascii_lowercase();
        if !kw.is_empty() {
            self.keywords.push(kw);
        }
        self
    }

    /// Adds a regular expression pattern matched against the normalized domain.
    pub fn add_regex(&mut self, pattern: &str) -> &mut Self {
        let pat = pattern.trim();
        if !pat.is_empty() {
            self.regexes.push(pat.to_string());
        }
        self
    }

    /// Compiles all registered patterns into an immutable [`DomainMatcher`].
    pub fn build(self) -> Result<DomainMatcher> {
        let keywords = if self.keywords.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .ascii_case_insensitive(true)
                    .build(&self.keywords)
                    .map_err(|e| NebulaError::Route(format!("invalid keyword set: {e}")))?,
            )
        };
        let regexes = if self.regexes.is_empty() {
            None
        } else {
            Some(
                RegexSet::new(&self.regexes)
                    .map_err(|e| NebulaError::Route(format!("invalid domain regex set: {e}")))?,
            )
        };
        Ok(DomainMatcher {
            exact: self.exact,
            suffix_root: self.suffix_root,
            keywords,
            regexes,
        })
    }
}
