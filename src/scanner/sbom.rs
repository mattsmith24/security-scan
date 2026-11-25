//! Reading and validation of CycloneDX SBOMs.
//!
//! Both the SBOMs cdxgen generates and the ones a user writes for a premade
//! project go through here, so that every scan counts the same things and
//! rejects the same malformed documents. The document is kept as a
//! `serde_json::Value` rather than a typed model, so that fields the scanner
//! does not know about survive a read unchanged.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::Value;

use super::ScanError;

/// A CycloneDX SBOM and the counts a scan reports about it.
pub struct Sbom {
    /// The parsed document.
    pub document: Value,
    /// Where the SBOM was read from.
    pub path: PathBuf,
    /// How many packages the SBOM describes.
    pub components: usize,
    /// How many of those are dev-only dependencies.
    pub dev_components: usize,
    /// Declared license -> number of packages under it, most common first.
    pub licenses: Vec<(String, usize)>,
    /// Package ecosystem (purl type) -> names of the packages that use it.
    pub ecosystems: BTreeMap<String, Vec<String>>,
}

impl Sbom {
    /// Work out the counts a scan reports for a parsed document.
    fn new(path: PathBuf, document: Value) -> Self {
        let stats = Stats::of(&document);

        Self {
            document,
            path,
            components: stats.components,
            dev_components: stats.dev_components,
            licenses: stats.licenses,
            ecosystems: stats.ecosystems,
        }
    }
}

/// Read, parse and validate a CycloneDX SBOM from `path`.
pub fn read(path: &Path) -> Result<Sbom, ScanError> {
    let document = read_json(path)?;
    validate(path, &document)?;

    Ok(Sbom::new(path.to_path_buf(), document))
}

/// Check that a document is a CycloneDX SBOM the scan can use.
///
/// cve-bin-tool quietly reports nothing for a document without a serial
/// number, and skips a component it cannot identify. Either would make a
/// broken SBOM look like a clean scan, so both are errors here.
pub fn validate(path: &Path, document: &Value) -> Result<(), ScanError> {
    let Some(object) = document.as_object() else {
        return Err(invalid(path, "the document is not a JSON object"));
    };

    match object.get("bomFormat").and_then(Value::as_str) {
        Some("CycloneDX") => {}
        Some(other) => {
            return Err(invalid(
                path,
                &format!("bomFormat is {other:?}, not \"CycloneDX\""),
            ));
        }
        None => return Err(invalid(path, "bomFormat is missing")),
    }

    match object.get("specVersion").and_then(Value::as_str) {
        Some(version) if !version.trim().is_empty() => {}
        Some(_) => return Err(invalid(path, "specVersion is empty")),
        None => return Err(invalid(path, "specVersion is missing")),
    }

    match object.get("serialNumber").and_then(Value::as_str) {
        Some(serial) if is_uuid_urn(serial) => {}
        Some(serial) => {
            return Err(invalid(
                path,
                &format!("serialNumber {serial:?} is not a urn:uuid identifier"),
            ));
        }
        None => return Err(invalid(path, "serialNumber is missing")),
    }

    let Some(components) = object.get("components").and_then(Value::as_array) else {
        return Err(invalid(path, "components is missing or is not an array"));
    };

    let mut unidentified = BTreeSet::new();
    for component in components {
        if !has_identifier(component) {
            unidentified.insert(component_name(component).to_string());
        }
    }

    if !unidentified.is_empty() {
        return Err(ScanError::UnidentifiedComponents {
            path: path.to_path_buf(),
            components: unidentified.into_iter().collect::<Vec<String>>().join(", "),
        });
    }

    Ok(())
}

/// Read a JSON document from `path`.
pub(crate) fn read_json(path: &Path) -> Result<Value, ScanError> {
    let text = std::fs::read_to_string(path).map_err(|source| ScanError::Read {
        path: path.to_path_buf(),
        source,
    })?;

    serde_json::from_str(&text).map_err(|source| ScanError::Parse {
        path: path.to_path_buf(),
        reason: source.to_string(),
    })
}

/// An error saying why a document cannot be scanned.
fn invalid(path: &Path, reason: &str) -> ScanError {
    ScanError::InvalidSbom {
        path: path.to_path_buf(),
        reason: reason.to_string(),
    }
}

/// Whether a serial number is a UUID in the `urn:uuid:` form CycloneDX uses.
fn is_uuid_urn(serial: &str) -> bool {
    let Some(uuid) = serial.strip_prefix("urn:uuid:") else {
        return false;
    };

    let bytes = uuid.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

/// Whether a component names a package in a way cve-bin-tool can match.
fn has_identifier(component: &Value) -> bool {
    component
        .get("purl")
        .and_then(Value::as_str)
        .is_some_and(is_valid_purl)
        || component
            .get("cpe")
            .and_then(Value::as_str)
            .is_some_and(is_valid_cpe)
}

/// Whether a string looks like a package URL, e.g. `pkg:npm/%40scope/name@1.0.0`.
pub(crate) fn is_valid_purl(purl: &str) -> bool {
    let Some(rest) = purl.strip_prefix("pkg:") else {
        return false;
    };

    let Some((kind, name)) = rest.split_once('/') else {
        return false;
    };

    !kind.trim().is_empty() && !name.trim().is_empty()
}

/// Whether a string looks like a CPE, either the 2.3 binding or the older URI
/// form.
pub(crate) fn is_valid_cpe(cpe: &str) -> bool {
    if let Some(rest) = cpe.strip_prefix("cpe:/") {
        return !rest.trim().is_empty();
    }

    let Some(rest) = cpe.strip_prefix("cpe:2.3:") else {
        return false;
    };

    // The prefix is the first two of a CPE 2.3's thirteen colon-separated
    // fields; colons within a field are escaped with a backslash.
    cpe_fields(rest).len() == 11
}

/// Split CPE fields on colons that are not escaped with a backslash.
pub(crate) fn cpe_fields(text: &str) -> Vec<&str> {
    let mut fields = Vec::new();
    let mut start = 0;
    let mut escaped = false;

    for (index, character) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }

        match character {
            '\\' => escaped = true,
            ':' => {
                fields.push(&text[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }

    fields.push(&text[start..]);
    fields
}

/// The name of a component, for an error message.
fn component_name(component: &Value) -> &str {
    component
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.trim().is_empty())
        .unwrap_or("<unnamed>")
}

/// The counts a scan reports about the SBOM it read.
struct Stats {
    /// How many packages the SBOM describes.
    components: usize,
    /// How many of those are dev-only dependencies.
    dev_components: usize,
    /// Declared license -> number of packages under it, most common first.
    licenses: Vec<(String, usize)>,
    /// Package ecosystem (purl type) -> names of the packages that use it.
    ecosystems: BTreeMap<String, Vec<String>>,
}

impl Stats {
    /// Count the components, dev-only components, licenses and ecosystems in
    /// an SBOM.
    fn of(document: &Value) -> Self {
        let components = document
            .get("components")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);

        let mut dev_components = 0;
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut ecosystems: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        if let Some(components) = document.get("components").and_then(Value::as_array) {
            for component in components {
                if is_dev_only(component) {
                    dev_components += 1;
                }

                for license in licenses_of(component) {
                    *counts.entry(license).or_insert(0) += 1;
                }

                if let Some(ecosystem) = purl_type(component) {
                    let name = component
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    ecosystems.entry(ecosystem).or_default().insert(name);
                }
            }
        }

        let mut licenses: Vec<(String, usize)> = counts.into_iter().collect();
        licenses.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        let ecosystems = ecosystems
            .into_iter()
            .map(|(ecosystem, packages)| (ecosystem, packages.into_iter().collect()))
            .collect();

        Self {
            components,
            dev_components,
            licenses,
            ecosystems,
        }
    }
}

/// The purl type a component records, e.g. `npm` for
/// `pkg:npm/%40scope/name@1.0.0`.
///
/// A component without a purl has no ecosystem of its own: cve-bin-tool
/// matches it by CPE or by name, so there is no OSV ecosystem data for it to
/// miss.
fn purl_type(component: &Value) -> Option<String> {
    let purl = component.get("purl").and_then(Value::as_str)?;
    let rest = purl.strip_prefix("pkg:")?;
    let purl_type = rest.split('/').next()?.trim();

    if purl_type.is_empty() {
        None
    } else {
        Some(purl_type.to_ascii_lowercase())
    }
}

/// Whether a component is marked as a development-only dependency.
///
/// cdxgen records this as a `cdx:<type>:package:development` property.
pub(crate) fn is_dev_only(component: &Value) -> bool {
    component
        .get("properties")
        .and_then(Value::as_array)
        .is_some_and(|properties| {
            properties.iter().any(|property| {
                property
                    .get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|name| name.ends_with(":package:development"))
                    && property.get("value").and_then(Value::as_str) == Some("true")
            })
        })
}

/// The licenses declared by a component.
fn licenses_of(component: &Value) -> Vec<String> {
    let Some(licenses) = component.get("licenses").and_then(Value::as_array) else {
        return Vec::new();
    };

    licenses
        .iter()
        .filter_map(|entry| {
            if let Some(expression) = entry.get("expression").and_then(Value::as_str) {
                return Some(expression.to_string());
            }

            let license = entry.get("license")?;
            license
                .get("id")
                .or_else(|| license.get("name"))
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A minimal valid document, which each test spoils in one way.
    fn document() -> Value {
        json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
            "components": [{"name": "node", "purl": "pkg:npm/node@24.15.0"}]
        })
    }

    fn validate_document(document: &Value) -> Result<(), ScanError> {
        validate(Path::new("sbom.cdx.json"), document)
    }

    #[test]
    fn accepts_a_valid_document() {
        assert!(validate_document(&document()).is_ok());
    }

    #[test]
    fn accepts_a_component_identified_by_a_cpe() {
        for cpe in [
            "cpe:2.3:a:nodejs:node.js:24.15.0:*:*:*:*:*:*:*",
            "cpe:/a:nodejs:node.js:24.15.0",
        ] {
            let mut document = document();
            document["components"] = json!([{"name": "node", "cpe": cpe}]);
            assert!(validate_document(&document).is_ok(), "{cpe}");
        }
    }

    #[test]
    fn accepts_a_component_with_an_escaped_cpe_field() {
        let mut document = document();
        document["components"] = json!([{
            "name": "node",
            "cpe": "cpe:2.3:a:acme:thing\\:name:1.0:*:*:*:*:*:*:*"
        }]);

        assert!(validate_document(&document).is_ok());
    }

    #[test]
    fn rejects_a_document_that_is_not_cyclonedx() {
        let mut document = document();
        document["bomFormat"] = json!("SPDX");

        let error = validate_document(&document).unwrap_err();
        assert!(error.to_string().contains("bomFormat"), "{error}");
    }

    #[test]
    fn rejects_a_missing_spec_version() {
        let mut document = document();
        document.as_object_mut().unwrap().remove("specVersion");

        let error = validate_document(&document).unwrap_err();
        assert!(error.to_string().contains("specVersion"), "{error}");
    }

    #[test]
    fn rejects_a_missing_serial_number() {
        let mut document = document();
        document.as_object_mut().unwrap().remove("serialNumber");

        let error = validate_document(&document).unwrap_err();
        assert!(error.to_string().contains("serialNumber"), "{error}");
    }

    #[test]
    fn rejects_a_malformed_serial_number() {
        for serial in [
            "3e671687-395b-41f5-a30f-a58921a69b79",
            "urn:uuid:not-a-uuid",
        ] {
            let mut document = document();
            document["serialNumber"] = json!(serial);

            let error = validate_document(&document).unwrap_err();
            assert!(error.to_string().contains("serialNumber"), "{error}");
        }
    }

    #[test]
    fn rejects_components_that_are_not_an_array() {
        let mut document = document();
        document.as_object_mut().unwrap().remove("components");

        let error = validate_document(&document).unwrap_err();
        assert!(error.to_string().contains("components"), "{error}");
    }

    #[test]
    fn names_components_without_a_purl_or_cpe() {
        let mut document = document();
        document["components"] = json!([
            {"name": "node", "purl": "pkg:npm/node@24.15.0"},
            {"name": "openssl"},
            {"name": "zlib", "purl": ""},
            {"name": "libxml2", "cpe": "not-a-cpe"}
        ]);

        let error = validate_document(&document).unwrap_err();
        let message = error.to_string();

        assert!(message.contains("openssl"), "{message}");
        assert!(message.contains("zlib"), "{message}");
        assert!(message.contains("libxml2"), "{message}");
        assert!(!message.contains("node"), "{message}");
    }

    #[test]
    fn names_an_unnamed_component() {
        let mut document = document();
        document["components"] = json!([{}]);

        let error = validate_document(&document).unwrap_err();
        assert!(error.to_string().contains("<unnamed>"), "{error}");
    }

    #[test]
    fn recognises_dev_only_components() {
        let dev = json!({
            "name": "vitest",
            "properties": [{"name": "cdx:npm:package:development", "value": "true"}]
        });
        let prod = json!({
            "name": "svelte",
            "properties": [{"name": "cdx:license:category", "value": "Permissive"}]
        });

        assert!(is_dev_only(&dev));
        assert!(!is_dev_only(&prod));
        assert!(!is_dev_only(&json!({})));
    }

    #[test]
    fn reads_licenses_by_id_name_and_expression() {
        let component = json!({
            "licenses": [
                {"license": {"id": "MIT"}},
                {"license": {"name": "Custom"}},
                {"expression": "MIT OR Apache-2.0"}
            ]
        });

        assert_eq!(
            licenses_of(&component),
            vec!["MIT", "Custom", "MIT OR Apache-2.0"]
        );
    }

    #[test]
    fn components_without_licenses_are_skipped() {
        assert!(licenses_of(&json!({})).is_empty());
        assert!(licenses_of(&json!({"licenses": []})).is_empty());
    }

    #[test]
    fn counts_components_and_licenses() {
        let document = json!({
            "components": [
                {"name": "a", "licenses": [{"license": {"id": "MIT"}}]},
                {
                    "name": "b",
                    "licenses": [{"license": {"id": "MIT"}}],
                    "properties": [{"name": "cdx:npm:package:development", "value": "true"}]
                },
                {"name": "c", "licenses": [{"license": {"id": "ISC"}}]}
            ]
        });

        let stats = Stats::of(&document);
        assert_eq!(stats.components, 3);
        assert_eq!(stats.dev_components, 1);
        assert_eq!(
            stats.licenses,
            vec![("MIT".to_string(), 2), ("ISC".to_string(), 1)]
        );
    }

    #[test]
    fn collects_the_ecosystems_and_packages_in_an_sbom() {
        let document = json!({
            "components": [
                {"name": "a", "purl": "pkg:npm/a@1.0.0"},
                {"name": "b", "purl": "pkg:npm/%40scope/b@2.0.0"},
                {"name": "c", "purl": "pkg:pypi/c@3.0.0"},
                {"name": "d", "purl": "pkg:deb/debian/d@4.0.0"}
            ]
        });

        let stats = Stats::of(&document);
        assert_eq!(
            stats.ecosystems,
            BTreeMap::from([
                ("deb".to_string(), vec!["d".to_string()]),
                ("npm".to_string(), vec!["a".to_string(), "b".to_string()]),
                ("pypi".to_string(), vec!["c".to_string()])
            ])
        );
    }

    #[test]
    fn components_without_a_purl_have_no_ecosystem() {
        let document = json!({
            "components": [
                {"name": "a"},
                {"name": "b", "purl": ""},
                {"name": "c", "purl": "not-a-purl"}
            ]
        });

        assert!(Stats::of(&document).ecosystems.is_empty());
    }

    #[test]
    fn reads_a_purls_ecosystem() {
        assert_eq!(
            purl_type(&json!({"purl": "pkg:npm/%40scope/name@1.0.0"})),
            Some("npm".to_string())
        );
        assert_eq!(
            purl_type(&json!({"purl": "pkg:golang/example.com/mod@v1.0.0"})),
            Some("golang".to_string())
        );
        assert_eq!(purl_type(&json!({"purl": "pkg:/name@1.0.0"})), None);
        assert_eq!(purl_type(&json!({})), None);
    }

    #[test]
    fn reads_and_validates_a_document_from_a_file() {
        let dir = std::env::temp_dir().join(format!("security-scan-sbom-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sbom.cdx.json");
        std::fs::write(&path, document().to_string()).unwrap();

        let sbom = read(&path).unwrap();
        assert_eq!(sbom.components, 1);
        assert_eq!(sbom.path, path);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
