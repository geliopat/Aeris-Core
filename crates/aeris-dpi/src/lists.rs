//! Hostlist/ipset source references — parity with the registration
//! surface of `nfqws.c` (`RegisterHostlist`/`RegisterIpset` and the
//! inline list parsers `parse_domain_list`/`parse_ip_list`) @
//! `b2be05b5b98`.
//!
//! Slice 10a models the SOURCES only (file path vs inline items).
//! File accessibility checks, realpath dedup, gzip detection and
//! content parsing (domain/CIDR validation) are slice 10b.
//!
//! Reference facts modelled here:
//! - `--hostlist`/`--ipset` (+ `-exclude`): a FILE reference; the
//!   reference realpath-dedups globally and rejects a second
//!   registration of the same file within one profile.
//! - `--hostlist-domains`/`--ipset-ip` (+ `-exclude`): an anonymous
//!   INLINE reference per profile; repeated options append items to
//!   the same anonymous reference (reset on `--new`).
//! - `parse_domain_list`/`parse_ip_list`/`parse_strlist` splitting:
//!   comma-separated, EMPTY elements are silently skipped (parity
//!   `if (*p && !Append...)`).

/// A list source: a file reference or inline items.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ListSource {
    /// File reference (raw path as given; realpath resolution is a
    /// slice-10b runtime concern — lib.rs divergence note 6).
    File(String),
    /// Inline items (domains for hostlists, IPs/subnets for ipsets;
    /// item validation is slice 10b — here they are stored raw).
    Inline(Vec<String>),
}

/// Parity `parse_domain_list` / `parse_ip_list` / `parse_strlist`
/// comma splitting: elements separated by `,`, empty elements
/// skipped, items stored raw (no validation in 10a).
pub fn split_list_items(s: &str) -> Vec<String> {
    s.split(',')
        .filter(|item| !item.is_empty())
        .map(|item| item.to_owned())
        .collect()
}

/// Append semantics for the anonymous inline references: repeated
/// `--hostlist-domains`/`--ipset-ip` options accumulate items.
pub fn append_items(source: &mut ListSource, items: &[String]) {
    match source {
        ListSource::Inline(v) => v.extend(items.iter().cloned()),
        // Parity cannot happen: anonymous references are always
        // inline (RegisterHostlist/RegisterIpset with NULL filename).
        ListSource::File(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_skips_empty_elements_parity() {
        // parity: `if (*p && !Append...)` — empty elements skipped
        assert_eq!(split_list_items("a,b"), vec!["a", "b"]);
        assert_eq!(split_list_items("a,,b"), vec!["a", "b"]);
        assert_eq!(split_list_items("a,"), vec!["a"]);
        assert_eq!(split_list_items(","), Vec::<String>::new());
        assert_eq!(split_list_items(""), Vec::<String>::new());
        // items stored raw — validation is slice 10b
        assert_eq!(
            split_list_items("not a domain!,1.2.3.0/24"),
            vec!["not a domain!", "1.2.3.0/24"]
        );
    }

    #[test]
    fn append_items_accumulates() {
        let mut src = ListSource::Inline(vec!["a".to_owned()]);
        append_items(&mut src, &["b".to_owned(), "c".to_owned()]);
        assert_eq!(
            src,
            ListSource::Inline(vec!["a".to_owned(), "b".to_owned(), "c".to_owned()])
        );
    }
}
