//! Searching cve-bin-tool's database for the components of a premade SBOM.
//!
//! A premade SBOM names the packages the user chose to scan, and cve-bin-tool
//! only finds vulnerabilities for a component it can identify: by a CPE it
//! knows, or by a purl that `purl2cpe` maps to one. Writing those identifiers
//! by hand is error-prone, so this module turns a package name into the
//! identifiers the database already uses.
//!
//! Two tables answer different questions. `cve_range` says which
//! vendor/product pairs have vulnerability data, and how much. `purl2cpe`
//! says which purls map to a CPE, which is the only way a purl finds anything
//! at all. Both are read: the database is cve-bin-tool's, and nothing here
//! writes to it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags};
use thiserror::Error;

/// How many characters a search needs before it is worth running.
///
/// One-character substrings match a large part of the database and rank
/// almost arbitrarily.
pub const MIN_QUERY_CHARS: usize = 2;

/// How many grouped `cve_range` rows a query asks for. Ranking happens in
/// Rust, so the query takes more than it shows.
const CPE_ROWS: usize = 50;

/// How many `purl2cpe` rows a query asks for.
const PURL_ROWS: usize = 200;

/// How many candidates a listing shows before the rest are hidden.
pub const SHOWN: usize = 10;

/// Purl types that describe a distribution's own build of a package.
const DISTRO_TYPES: [&str; 3] = ["deb", "rpm", "apk"];

#[derive(Debug, Error)]
pub enum SearchError {
    #[error("a search needs at least {MIN_QUERY_CHARS} characters")]
    TooShort,

    #[error(
        "no vulnerability database at {path}; run a scan first so that \
         cve-bin-tool downloads one"
    )]
    MissingDatabase { path: PathBuf },

    #[error("failed to open {path}: {source}")]
    Open {
        path: PathBuf,
        #[source]
        source: rusqlite::Error,
    },

    #[error("failed to search {path}: {source}")]
    Query {
        path: PathBuf,
        #[source]
        source: rusqlite::Error,
    },
}

/// A vendor/product pair cve-bin-tool has vulnerability data for.
///
/// The pair becomes a CPE, which identifies the package without depending on
/// a registry mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpeCandidate {
    /// The vendor cve-bin-tool records, e.g. `nodejs`.
    pub vendor: String,
    /// The product cve-bin-tool records, e.g. `node.js`.
    pub product: String,
    /// The OSV ecosystem the rows belong to, empty when they have none.
    pub ecosystem: String,
    /// How many `cve_range` rows name this vendor, product and ecosystem.
    pub cves: usize,
}

impl CpeCandidate {
    /// How the candidate reads in a list.
    pub fn describe(&self) -> String {
        if self.ecosystem.is_empty() {
            format!("{}:{}", self.vendor, self.product)
        } else {
            format!("{}:{} [{}]", self.vendor, self.product, self.ecosystem)
        }
    }
}

/// A purl family that maps to at least one CPE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PurlCandidate {
    /// The purl without a version or qualifiers, e.g. `pkg:npm/node`.
    pub purl: String,
    /// A CPE the family maps to, as the mapping table records it.
    pub cpe: String,
    /// How many CPEs the family maps to.
    pub mappings: usize,
    /// The purl type, e.g. `npm` or `deb`.
    pub ecosystem: String,
}

impl PurlCandidate {
    /// Whether the purl names a distribution's build of a package.
    ///
    /// A `deb`, `rpm` or `apk` purl describes the version the distribution
    /// ships, which is not the upstream runtime a user installed by other
    /// means. It is still a valid component, but it is worth saying so before
    /// it is chosen.
    pub fn is_distro(&self) -> bool {
        DISTRO_TYPES.contains(&self.ecosystem.as_str())
    }

    /// Why a distro purl may not be what the user wants, if it is one.
    pub fn distro_warning(&self) -> Option<&'static str> {
        self.is_distro().then_some(
            "distro package: describes the distribution's build, not the \
             upstream project",
        )
    }

    /// How the candidate reads in a list.
    pub fn describe(&self) -> String {
        format!("{} [{}]", self.purl, self.ecosystem)
    }
}

/// What a search found, each list ranked best first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Candidates {
    /// CPE candidates from `cve_range`.
    pub cpes: Vec<CpeCandidate>,
    /// purl families from `purl2cpe`.
    pub purls: Vec<PurlCandidate>,
}

impl Candidates {
    /// Whether the search found nothing at all.
    pub fn is_empty(&self) -> bool {
        self.cpes.is_empty() && self.purls.is_empty()
    }
}

/// Search the database at `database` for candidates matching `query`.
///
/// The database is opened read-only: it is cve-bin-tool's, and a search must
/// not disturb a scan that may be running at the same time.
pub fn search(database: &Path, query: &str) -> Result<Candidates, SearchError> {
    let query = query.trim();
    if query.chars().count() < MIN_QUERY_CHARS {
        return Err(SearchError::TooShort);
    }

    if !database.is_file() {
        return Err(SearchError::MissingDatabase {
            path: database.to_path_buf(),
        });
    }

    let connection = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|source| SearchError::Open {
            path: database.to_path_buf(),
            source,
        })?;

    let pattern = like_pattern(query);
    let failed = |source| SearchError::Query {
        path: database.to_path_buf(),
        source,
    };

    let mut cpes = query_cpes(&connection, &pattern).map_err(failed)?;
    rank_cpes(&mut cpes, query);

    let mut purls = query_purls(&connection, query).map_err(failed)?;
    rank_purls(&mut purls, query);

    Ok(Candidates { cpes, purls })
}

/// Run the `cve_range` query and turn its rows into candidates.
fn query_cpes(connection: &Connection, pattern: &str) -> rusqlite::Result<Vec<CpeCandidate>> {
    let sql = format!(
        r#"
        SELECT COALESCE(vendor, ''), COALESCE(product, ''),
               COALESCE(ecosystem, ''), COUNT(*)
        FROM cve_range
        WHERE product LIKE ?1 ESCAPE '\' OR vendor LIKE ?1 ESCAPE '\'
        GROUP BY vendor, product, ecosystem
        ORDER BY COUNT(*) DESC
        LIMIT {CPE_ROWS}
        "#
    );
    let mut statement = connection.prepare(&sql)?;

    let rows = statement.query_map([pattern], |row| {
        Ok(CpeCandidate {
            vendor: row.get(0)?,
            product: row.get(1)?,
            ecosystem: row.get(2)?,
            cves: row.get::<_, i64>(3)? as usize,
        })
    })?;

    rows.collect()
}

/// Run the `purl2cpe` query and reduce its rows to purl families.
///
/// The table has millions of rows, so the query takes a bounded sample. The
/// ordering is only a fetch heuristic: it makes the rows that look most like
/// the query arrive first, so an exact name is not crowded out by hundreds of
/// longer names that happen to contain it. The final ranking is in Rust.
fn query_purls(connection: &Connection, query: &str) -> rusqlite::Result<Vec<PurlCandidate>> {
    let anywhere = like_pattern(query);
    let exact = like_name(query);
    let versioned = like_name_with_version(query);
    let prefix = like_name_prefix(query);

    let sql = format!(
        r#"
        SELECT purl, MIN(cpe), COUNT(*)
        FROM purl2cpe
        WHERE purl LIKE ?1 ESCAPE '\'
        GROUP BY purl
        ORDER BY
            CASE
                WHEN purl LIKE ?2 ESCAPE '\' OR purl LIKE ?3 ESCAPE '\' THEN 0
                WHEN purl LIKE ?4 ESCAPE '\' THEN 1
                ELSE 2
            END,
            length(purl),
            purl
        LIMIT {PURL_ROWS}
        "#
    );
    let mut statement = connection.prepare(&sql)?;

    let rows = statement.query_map(
        rusqlite::params![anywhere, exact, versioned, prefix],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)? as usize,
            ))
        },
    )?;

    // The mapping table has one row per CPE, and often one per version of
    // the same purl. A family is the purl with the version gone, and it is
    // shown once with a representative CPE.
    let mut families: BTreeMap<String, PurlCandidate> = BTreeMap::new();

    for row in rows {
        let (purl, cpe, mappings) = row?;
        let Some(family) = purl_family(&purl) else {
            continue;
        };

        match families.get_mut(&family) {
            Some(candidate) => candidate.mappings += mappings,
            None => {
                let ecosystem = purl_type(&family).unwrap_or_default();
                families.insert(
                    family.clone(),
                    PurlCandidate {
                        purl: family,
                        cpe,
                        mappings,
                        ecosystem,
                    },
                );
            }
        }
    }

    Ok(families.into_values().collect())
}

/// The SQL pattern matching `query` anywhere in a string.
///
/// `LIKE` treats `%` and `_` as wildcards and `\` as the escape character, so
/// a query containing them would otherwise match far more than asked.
fn like_pattern(query: &str) -> String {
    format!("%{}%", escape_like(query))
}

/// A pattern matching a purl whose name is exactly `query`.
fn like_name(query: &str) -> String {
    format!("%/{}", escape_like(query))
}

/// A pattern matching a purl whose name is exactly `query`, with a version.
fn like_name_with_version(query: &str) -> String {
    format!("%/{}@%", escape_like(query))
}

/// A pattern matching a purl whose name starts with `query`.
fn like_name_prefix(query: &str) -> String {
    format!("%/{}%", escape_like(query))
}

/// Escape the characters `LIKE` gives a meaning to.
fn escape_like(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());

    for character in text.chars() {
        if matches!(character, '\\' | '%' | '_') {
            escaped.push('\\');
        }
        escaped.push(character);
    }

    escaped
}

/// The purl with any version, qualifiers and subpath removed.
///
/// `pkg:npm/%40scope/name@1.2.3?arch=x64#src` becomes
/// `pkg:npm/%40scope/name`. The escaped `%40` in a scoped name is left alone
/// because it is part of the name, not a version delimiter.
fn purl_family(purl: &str) -> Option<String> {
    let without_subpath = purl.split('#').next().unwrap_or(purl);
    let without_qualifiers = without_subpath.split('?').next().unwrap_or(without_subpath);

    let slash = without_qualifiers.rfind('/')?;
    let family = match without_qualifiers.rfind('@') {
        // An `@` before the last slash belongs to a namespace, not a version.
        Some(at) if at > slash => &without_qualifiers[..at],
        _ => without_qualifiers,
    };

    if !family.starts_with("pkg:") || family[slash + 1..].is_empty() {
        return None;
    }

    Some(family.to_string())
}

/// The purl type, e.g. `npm` for `pkg:npm/node`.
fn purl_type(purl: &str) -> Option<String> {
    let rest = purl.strip_prefix("pkg:")?;
    let purl_type = rest.split('/').next()?.trim();

    (!purl_type.is_empty()).then(|| purl_type.to_ascii_lowercase())
}

/// The name part of a purl family, e.g. `node` for `pkg:npm/node`.
fn purl_name(purl: &str) -> Option<&str> {
    purl.rsplit('/').next().filter(|name| !name.is_empty())
}

/// How well a candidate matches the query, best first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Relevance {
    /// The product or purl name is the query.
    Exact,
    /// The product or purl name starts with the query.
    Prefix,
    /// The product or purl name contains the query.
    Substring,
    /// Only the vendor or namespace matched.
    Weakest,
}

/// Rank CPE candidates: best product match first, then the most data.
fn rank_cpes(cpes: &mut [CpeCandidate], query: &str) {
    cpes.sort_by(|a, b| {
        product_relevance(query, &a.product)
            .cmp(&product_relevance(query, &b.product))
            .then_with(|| b.cves.cmp(&a.cves))
            .then_with(|| a.product.cmp(&b.product))
            .then_with(|| a.vendor.cmp(&b.vendor))
            .then_with(|| a.ecosystem.cmp(&b.ecosystem))
    });
}

/// Rank purl candidates: best name match first, then the most mappings.
fn rank_purls(purls: &mut [PurlCandidate], query: &str) {
    purls.sort_by(|a, b| {
        name_relevance(query, purl_name(&a.purl))
            .cmp(&name_relevance(query, purl_name(&b.purl)))
            .then_with(|| b.mappings.cmp(&a.mappings))
            .then_with(|| a.purl.cmp(&b.purl))
    });
}

/// How a product matches the query.
///
/// The SQL also matches the vendor, so a row whose product does not match is
/// still a candidate; it ranks last.
fn product_relevance(query: &str, product: &str) -> Relevance {
    name_relevance(query, Some(product))
}

/// How a purl name matches the query.
fn name_relevance(query: &str, name: Option<&str>) -> Relevance {
    let Some(name) = name else {
        return Relevance::Weakest;
    };

    let query = query.to_ascii_lowercase();
    let name = name.to_ascii_lowercase();

    if name == query {
        Relevance::Exact
    } else if name.starts_with(&query) {
        Relevance::Prefix
    } else if name.contains(&query) {
        Relevance::Substring
    } else {
        Relevance::Weakest
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    /// A directory that is removed when the test ends.
    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);

            let path = std::env::temp_dir().join(format!(
                "security-scan-helper-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).unwrap();

            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    /// A database with the two tables the helper reads.
    fn database(cves: &[(&str, &str, &str, usize)], purls: &[(&str, &str)]) -> (TempDir, PathBuf) {
        let dir = TempDir::new();
        let path = dir.path().join("cve.db");
        let connection = Connection::open(&path).unwrap();

        connection
            .execute_batch(
                r#"
                CREATE TABLE cve_range (
                    cve_number TEXT, vendor TEXT, product TEXT, version TEXT,
                    versionStartIncluding TEXT, versionStartExcluding TEXT,
                    versionEndIncluding TEXT, versionEndExcluding TEXT,
                    data_source TEXT, ecosystem TEXT
                );
                CREATE TABLE purl2cpe (
                    purl TEXT COLLATE NOCASE, cpe TEXT,
                    PRIMARY KEY (purl, cpe)
                );
                "#,
            )
            .unwrap();

        for (vendor, product, ecosystem, count) in cves {
            for index in 0..*count {
                connection
                    .execute(
                        "INSERT INTO cve_range VALUES (?1, ?2, ?3, '', '', '', '', '', 'NVD', ?4)",
                        rusqlite::params![
                            format!("CVE-{vendor}-{product}-{index}"),
                            vendor,
                            product,
                            ecosystem
                        ],
                    )
                    .unwrap();
            }
        }

        for (purl, cpe) in purls {
            connection
                .execute(
                    "INSERT INTO purl2cpe VALUES (?1, ?2)",
                    rusqlite::params![purl, cpe],
                )
                .unwrap();
        }
        drop(connection);

        (dir, path)
    }

    #[test]
    fn ranks_an_exact_product_before_prefixes_and_substrings() {
        let (_dir, path) = database(
            &[
                ("unknown", "xnode", "", 10),
                ("nodejs", "node-fetch", "", 300),
                ("unknown", "node", "", 100),
                ("nodejs", "nodejs", "", 500),
            ],
            &[],
        );

        let found = search(&path, "node").unwrap();
        let products: Vec<&str> = found
            .cpes
            .iter()
            .map(|candidate| candidate.product.as_str())
            .collect();

        assert_eq!(products, vec!["node", "nodejs", "node-fetch", "xnode"]);
    }

    #[test]
    fn ranks_equal_matches_by_how_much_data_they_have() {
        let (_dir, path) = database(
            &[
                ("a", "node-one", "", 5),
                ("b", "node-two", "", 50),
                ("c", "node-three", "", 20),
            ],
            &[],
        );

        let found = search(&path, "node").unwrap();
        let products: Vec<&str> = found
            .cpes
            .iter()
            .map(|candidate| candidate.product.as_str())
            .collect();

        assert_eq!(products, vec!["node-two", "node-three", "node-one"]);
    }

    #[test]
    fn counts_rows_per_vendor_product_and_ecosystem() {
        let (_dir, path) = database(
            &[
                ("unknown", "nodejs", "deb", 3),
                ("unknown", "nodejs", "rpm", 2),
            ],
            &[],
        );

        let found = search(&path, "nodejs").unwrap();
        let counts: Vec<(&str, &str, usize)> = found
            .cpes
            .iter()
            .map(|candidate| {
                (
                    candidate.ecosystem.as_str(),
                    candidate.vendor.as_str(),
                    candidate.cves,
                )
            })
            .collect();

        assert_eq!(counts.len(), 2);
        assert!(counts.contains(&("deb", "unknown", 3)));
        assert!(counts.contains(&("rpm", "unknown", 2)));
    }

    #[test]
    fn a_vendor_match_ranks_below_a_product_match() {
        let (_dir, path) = database(
            &[("nodejs", "runtime", "", 900), ("other", "nodejs", "", 1)],
            &[],
        );

        let found = search(&path, "nodejs").unwrap();
        let products: Vec<&str> = found
            .cpes
            .iter()
            .map(|candidate| candidate.product.as_str())
            .collect();

        assert_eq!(products, vec!["nodejs", "runtime"]);
    }

    #[test]
    fn a_query_is_matched_case_insensitively() {
        let (_dir, path) = database(&[("nodejs", "Node.js", "", 1)], &[]);

        let found = search(&path, "NODE.JS").unwrap();
        assert_eq!(found.cpes[0].product, "Node.js");
    }

    #[test]
    fn omits_purls_versions_and_qualifiers_and_keeps_one_family() {
        let (_dir, path) = database(
            &[],
            &[
                (
                    "pkg:npm/node@1.0.0",
                    "cpe:2.3:a:node:node:1.0.0:*:*:*:*:*:*:*",
                ),
                (
                    "pkg:npm/node@2.0.0?arch=x64",
                    "cpe:2.3:a:node:node:2.0.0:*:*:*:*:*:*:*",
                ),
                ("pkg:npm/node", "cpe:2.3:a:node:node:*:*:*:*:*:*:*:*"),
            ],
        );

        let found = search(&path, "node").unwrap();

        assert_eq!(found.purls.len(), 1);
        assert_eq!(found.purls[0].purl, "pkg:npm/node");
        assert_eq!(found.purls[0].ecosystem, "npm");
        assert_eq!(found.purls[0].mappings, 3);
    }

    #[test]
    fn keeps_a_scoped_names_escape_and_drops_its_version() {
        let (_dir, path) = database(
            &[],
            &[(
                "pkg:npm/%40scope/node@1.0.0",
                "cpe:2.3:a:scope:node:1.0.0:*:*:*:*:*:*:*",
            )],
        );

        let found = search(&path, "node").unwrap();
        assert_eq!(found.purls[0].purl, "pkg:npm/%40scope/node");
    }

    #[test]
    fn ranks_purl_names_before_namespaces() {
        let (_dir, path) = database(
            &[],
            &[
                (
                    "pkg:npm/node-packages/other",
                    "cpe:2.3:a:other:other:*:*:*:*:*:*:*:*",
                ),
                (
                    "pkg:deb/debian/xnode",
                    "cpe:2.3:a:xnode:xnode:*:*:*:*:*:*:*:*",
                ),
                (
                    "pkg:npm/node-fetch",
                    "cpe:2.3:a:node-fetch:node-fetch:*:*:*:*:*:*:*:*",
                ),
                ("pkg:npm/node", "cpe:2.3:a:node:node:*:*:*:*:*:*:*:*"),
            ],
        );

        let found = search(&path, "node").unwrap();
        let purls: Vec<&str> = found
            .purls
            .iter()
            .map(|candidate| candidate.purl.as_str())
            .collect();

        assert_eq!(
            purls,
            vec![
                "pkg:npm/node",
                "pkg:npm/node-fetch",
                "pkg:deb/debian/xnode",
                "pkg:npm/node-packages/other"
            ]
        );
    }

    #[test]
    fn labels_distro_purls() {
        let distro = PurlCandidate {
            purl: "pkg:deb/debian/nodejs".to_string(),
            cpe: String::new(),
            mappings: 1,
            ecosystem: "deb".to_string(),
        };
        let upstream = PurlCandidate {
            purl: "pkg:npm/node".to_string(),
            cpe: String::new(),
            mappings: 1,
            ecosystem: "npm".to_string(),
        };

        assert!(distro.is_distro());
        assert!(
            distro
                .distro_warning()
                .unwrap()
                .contains("distribution's build")
        );
        assert!(!upstream.is_distro());
        assert!(upstream.distro_warning().is_none());

        for ecosystem in ["rpm", "apk"] {
            let candidate = PurlCandidate {
                ecosystem: ecosystem.to_string(),
                ..upstream.clone()
            };
            assert!(candidate.is_distro(), "{ecosystem}");
        }
    }

    #[test]
    fn escapes_wildcards_in_a_query() {
        assert_eq!(like_pattern("100%"), "%100\\%%");
        assert_eq!(like_pattern("a_b"), "%a\\_b%");
        assert_eq!(like_pattern("a\\b"), "%a\\\\b%");
    }

    #[test]
    fn reads_a_purls_type_and_name() {
        assert_eq!(purl_type("pkg:npm/node"), Some("npm".to_string()));
        assert_eq!(purl_type("pkg:deb/debian/nodejs"), Some("deb".to_string()));
        assert_eq!(purl_type("npm/node"), None);
        assert_eq!(purl_name("pkg:deb/debian/nodejs"), Some("nodejs"));
    }

    #[test]
    fn rejects_a_query_that_is_too_short() {
        let (_dir, path) = database(&[], &[]);

        for query in ["", " ", "n", "  x  "] {
            assert!(matches!(
                search(&path, query).unwrap_err(),
                SearchError::TooShort
            ));
        }
    }

    #[test]
    fn reports_a_missing_database() {
        let dir = TempDir::new();
        let path = dir.path().join("missing.db");

        let error = search(&path, "node").unwrap_err();
        assert!(matches!(error, SearchError::MissingDatabase { .. }));
        assert!(error.to_string().contains("missing.db"), "{error}");
    }

    #[test]
    fn a_search_with_no_matches_is_empty() {
        let (_dir, path) = database(&[("a", "alpha", "", 1)], &[]);

        let found = search(&path, "zzz").unwrap();
        assert!(found.is_empty());
    }
}
