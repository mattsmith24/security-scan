//! Interactive editing of premade SBOMs.
//!
//! A premade SBOM belongs to the user: the scanner reads it where it is and
//! never rewrites it. This module is the one thing that changes such a file,
//! and it is deliberately small. The document stays a `serde_json::Value` so
//! that fields the editor does not know about survive, and saves go through a
//! sibling temp file and a rename so that a crash cannot truncate the SBOM.

use std::fs::{self, File};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde_json::{Value, json};
use thiserror::Error;
use uuid::Uuid;

use crate::dates;
use crate::sbom_helper::{self, Candidates};
use crate::scanner::{ScanError, sbom};

/// The CycloneDX version a new document is written as.
const SPEC_VERSION: &str = "1.5";

/// The component type used when the user does not name one.
const DEFAULT_TYPE: &str = "application";

/// Where a new document starts before its first save.
///
/// CycloneDX numbers BOM versions from one, so the in-memory skeleton is
/// version zero and `save` bumps it to the first real version.
const NEW_DOCUMENT_VERSION: u64 = 0;

#[derive(Debug, Error)]
pub enum EditError {
    #[error(transparent)]
    Sbom(#[from] ScanError),

    #[error("invalid version {version:?}: {reason}")]
    InvalidVersion {
        version: String,
        reason: &'static str,
    },

    #[error("cannot add version {version:?} to {purl:?}: {reason}")]
    InvalidPurl {
        purl: String,
        version: String,
        reason: &'static str,
    },

    #[error("{identifier:?} is not a valid CPE or purl")]
    InvalidIdentifier { identifier: String },

    #[error("no component matches {selector:?}")]
    UnknownComponent { selector: String },

    #[error("several components are named {name:?}; use an index")]
    AmbiguousName { name: String },

    #[error("failed to serialise the SBOM: {0}")]
    Serialize(#[source] serde_json::Error),

    #[error("failed to write {path}: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

/// An edit session that failed for a reason the terminal cannot fix.
#[derive(Debug, Error)]
pub enum RunError {
    #[error("failed to read or write the terminal: {0}")]
    Terminal(#[source] io::Error),

    #[error(transparent)]
    Edit(#[from] EditError),
}

impl From<io::Error> for RunError {
    fn from(source: io::Error) -> Self {
        Self::Terminal(source)
    }
}

/// A component as `list` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentSummary {
    pub name: String,
    pub version: String,
    /// The component's CPE or purl.
    pub identifier: String,
}

/// A premade SBOM being edited.
#[derive(Debug)]
pub struct Editor {
    path: PathBuf,
    document: Value,
    dirty: bool,
}

impl Editor {
    /// Open the SBOM at `path`, or start a new one if it does not exist.
    ///
    /// An existing document is validated exactly as a scan would validate it,
    /// so the editor cannot make a scan fail by editing a document it has
    /// already accepted.
    pub fn open(path: &Path) -> Result<Self, EditError> {
        if path.exists() {
            let sbom = sbom::read(path)?;

            Ok(Self {
                path: path.to_path_buf(),
                document: sbom.document,
                dirty: false,
            })
        } else {
            Ok(Self {
                path: path.to_path_buf(),
                document: new_document(&project_name(path), &now()),
                dirty: false,
            })
        }
    }

    /// The file the editor reads and writes.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The components, in document order.
    pub fn components(&self) -> Vec<ComponentSummary> {
        self.array()
            .map(|components| components.iter().map(summary).collect())
            .unwrap_or_default()
    }

    /// Add a component and remember that the document changed.
    pub fn add(&mut self, component: Value) -> ComponentSummary {
        let summary = summary(&component);
        self.array_mut().push(component);
        self.dirty = true;
        summary
    }

    /// Remove the component at a one-based index or with an exact name.
    pub fn remove(&mut self, selector: &str) -> Result<ComponentSummary, EditError> {
        let index = self.locate(selector)?;
        let component = self.array_mut().remove(index);

        self.dirty = true;
        Ok(summary(&component))
    }

    /// What `remove` would remove, without changing the document.
    pub fn find(&self, selector: &str) -> Result<ComponentSummary, EditError> {
        let index = self.locate(selector)?;

        Ok(summary(
            &self.array().expect("opened documents have components")[index],
        ))
    }

    /// Write the document if it changed, bumping its version.
    ///
    /// Returns whether a file was written. A save goes through a sibling
    /// temporary file so that the SBOM is either the old document or the new
    /// one, never a truncated mix of the two.
    pub fn save(&mut self) -> Result<bool, EditError> {
        if !self.dirty {
            return Ok(false);
        }

        bump_version(&mut self.document);

        let mut bytes = serde_json::to_vec_pretty(&self.document).map_err(EditError::Serialize)?;
        bytes.push(b'\n');
        write_atomic(&self.path, &bytes)?;

        self.dirty = false;

        Ok(true)
    }

    /// The index of the component a selector names.
    fn locate(&self, selector: &str) -> Result<usize, EditError> {
        let components = self.array().expect("opened documents have components");
        let selector = selector.trim();

        if !selector.is_empty() && selector.chars().all(|c| c.is_ascii_digit()) {
            let index: usize = selector.parse().unwrap_or(0);
            if index == 0 || index > components.len() {
                return Err(EditError::UnknownComponent {
                    selector: selector.to_string(),
                });
            }

            return Ok(index - 1);
        }

        let mut matches = components
            .iter()
            .enumerate()
            .filter(|(_, component)| component_name(component) == selector)
            .map(|(index, _)| index);

        let Some(index) = matches.next() else {
            return Err(EditError::UnknownComponent {
                selector: selector.to_string(),
            });
        };

        if matches.next().is_some() {
            return Err(EditError::AmbiguousName {
                name: selector.to_string(),
            });
        }

        Ok(index)
    }

    fn array(&self) -> Option<&Vec<Value>> {
        self.document.get("components").and_then(Value::as_array)
    }

    fn array_mut(&mut self) -> &mut Vec<Value> {
        self.document
            .as_object_mut()
            .expect("a validated document is an object")
            .entry("components")
            .or_insert_with(|| Value::Array(Vec::new()))
            .as_array_mut()
            .expect("a validated document's components is an array")
    }
}

/// Run the transcript: `add`, `list`, `remove`, `quit`.
///
/// Commands that cannot do what was asked (no matches, an invalid version, an
/// unknown component) are reported and the session continues. A failure to
/// read the terminal or write the SBOM ends the session.
pub fn run<R: BufRead, W: Write>(
    editor: &mut Editor,
    database: &Path,
    input: &mut R,
    output: &mut W,
) -> Result<(), RunError> {
    while let Some(line) = ask(input, output, "> ")? {
        let (command, argument) = split_command(&line);
        match command {
            "" => {}
            "add" => add_command(editor, database, argument, input, output)?,
            "list" | "ls" => list_command(editor, output)?,
            "remove" | "rm" => remove_command(editor, argument, input, output)?,
            "quit" | "exit" | "q" => break,
            "help" | "?" => help(output)?,
            other => writeln!(
                output,
                "unknown command {other:?}; try add, list, remove or quit"
            )?,
        }
    }

    if editor.save()? {
        writeln!(output, "saved {}", editor.path().display())?;
    } else {
        writeln!(output, "no changes to {}", editor.path().display())?;
    }

    Ok(())
}

/// Add a searched or hand-written package to the document.
fn add_command<R: BufRead, W: Write>(
    editor: &mut Editor,
    database: &Path,
    argument: &str,
    input: &mut R,
    output: &mut W,
) -> Result<(), RunError> {
    let argument = match argument {
        "" => match ask(input, output, "package: ")? {
            Some(argument) if !argument.is_empty() => argument,
            _ => return Ok(()),
        },
        argument => argument.to_string(),
    };

    if is_identifier(&argument) {
        return add_manual(editor, &argument, input, output);
    }

    let (query, prefilled) = split_version(&argument);

    let candidates = match sbom_helper::search(database, query) {
        Ok(candidates) => candidates,
        Err(error) => {
            writeln!(output, "error: {error}")?;
            return Ok(());
        }
    };

    if candidates.is_empty() {
        writeln!(
            output,
            "  no matches; enter a cpe: or pkg: identifier to use one anyway"
        )?;

        let Some(identifier) = ask(input, output, "identifier: ")? else {
            return Ok(());
        };
        if identifier.is_empty() {
            return Ok(());
        }
        if !is_identifier(&identifier) {
            writeln!(
                output,
                "error: {identifier:?} is not a cpe: or pkg: identifier"
            )?;
            return Ok(());
        }

        return add_manual(editor, &identifier, input, output);
    }

    let Some(choice) = choose(&candidates, input, output)? else {
        return Ok(());
    };

    add_candidate(editor, choice, prefilled.as_deref(), input, output)
}

/// Ask for the version of a chosen candidate, then its name and type.
fn add_candidate<R: BufRead, W: Write>(
    editor: &mut Editor,
    choice: Choice<'_>,
    prefilled: Option<&str>,
    input: &mut R,
    output: &mut W,
) -> Result<(), RunError> {
    let Some(version) = resolve_version(prefilled, input, output)? else {
        return Ok(());
    };

    let (default_name, identifier) = match choice {
        Choice::Cpe(candidate) => {
            let name = candidate.product.clone();
            match cpe_identifier(&candidate.vendor, &candidate.product, &version) {
                Ok(identifier) => (name, identifier),
                Err(error) => {
                    writeln!(output, "error: {error}")?;
                    return Ok(());
                }
            }
        }
        Choice::Purl(candidate) => {
            let name = purl_name(&candidate.purl)
                .unwrap_or("component")
                .to_string();
            match purl_identifier(&candidate.purl, &version) {
                Ok(identifier) => (name, identifier),
                Err(error) => {
                    writeln!(output, "error: {error}")?;
                    return Ok(());
                }
            }
        }
    };

    add_component(editor, &default_name, &version, &identifier, input, output)
}

/// Ask for a name and type, then add a component for `identifier`.
fn add_component<R: BufRead, W: Write>(
    editor: &mut Editor,
    default_name: &str,
    version: &str,
    identifier: &str,
    input: &mut R,
    output: &mut W,
) -> Result<(), RunError> {
    let Some(name) = ask_default(
        input,
        output,
        &format!("name [{default_name}]: "),
        default_name,
    )?
    else {
        return Ok(());
    };
    let Some(component_type) = ask_default(
        input,
        output,
        &format!("type [{DEFAULT_TYPE}]: "),
        DEFAULT_TYPE,
    )?
    else {
        return Ok(());
    };

    let summary = editor.add(component(&name, &component_type, version, identifier));
    writeln!(
        output,
        "added {} {} as {}",
        summary.name, summary.version, summary.identifier
    )?;

    Ok(())
}

/// Add a CPE or purl that the user typed instead of choosing a candidate.
fn add_manual<R: BufRead, W: Write>(
    editor: &mut Editor,
    identifier: &str,
    input: &mut R,
    output: &mut W,
) -> Result<(), RunError> {
    if !is_valid_identifier(identifier) {
        writeln!(output, "error: {identifier:?} is not a valid CPE or purl")?;
        return Ok(());
    }

    let mut identifier = identifier.to_string();
    let version = match identifier_version(&identifier) {
        Some(version) => version,
        None => {
            let Some(version) = ask_version(input, output)? else {
                return Ok(());
            };
            match set_identifier_version(&identifier, &version) {
                Ok(updated) => identifier = updated,
                Err(error) => {
                    writeln!(output, "error: {error}")?;
                    return Ok(());
                }
            }
            version
        }
    };

    let default_name = identifier_name(&identifier).unwrap_or_else(|| "component".to_string());

    add_component(editor, &default_name, &version, &identifier, input, output)
}

/// List the document's components.
fn list_command<W: Write>(editor: &Editor, output: &mut W) -> Result<(), RunError> {
    let components = editor.components();
    if components.is_empty() {
        writeln!(output, "no components")?;
        return Ok(());
    }

    for (index, component) in components.iter().enumerate() {
        writeln!(
            output,
            "  {:>2}) {} {}  {}",
            index + 1,
            component.name,
            component.version,
            component.identifier
        )?;
    }

    Ok(())
}

/// Remove a component, asking once before changing the document.
fn remove_command<R: BufRead, W: Write>(
    editor: &mut Editor,
    argument: &str,
    input: &mut R,
    output: &mut W,
) -> Result<(), RunError> {
    let selector = match argument {
        "" => match ask(input, output, "component: ")? {
            Some(selector) if !selector.is_empty() => selector,
            _ => return Ok(()),
        },
        argument => argument.to_string(),
    };

    let summary = match editor.find(&selector) {
        Ok(summary) => summary,
        Err(error) => {
            writeln!(output, "error: {error}")?;
            return Ok(());
        }
    };

    let Some(answer) = ask(
        input,
        output,
        &format!("remove {} {}? [y/N]: ", summary.name, summary.version),
    )?
    else {
        return Ok(());
    };

    if !matches!(answer.to_ascii_lowercase().as_str(), "y" | "yes") {
        writeln!(output, "not removed")?;
        return Ok(());
    }

    if let Err(error) = editor.remove(&selector) {
        writeln!(output, "error: {error}")?;
        return Ok(());
    }

    writeln!(output, "removed {} {}", summary.name, summary.version)?;

    Ok(())
}

/// Print the transcript's commands.
fn help<W: Write>(output: &mut W) -> Result<(), RunError> {
    writeln!(
        output,
        "add <name>[@<version>]   search for a package and add it\n\
         list                    show the components\n\
         remove <index|name>     remove a component\n\
         quit                    save and exit"
    )?;

    Ok(())
}

/// One of the identifiers a search offered.
#[derive(Debug, Clone, Copy)]
enum Choice<'a> {
    Cpe(&'a sbom_helper::CpeCandidate),
    Purl(&'a sbom_helper::PurlCandidate),
}

/// Show the candidates and ask which one to add.
fn choose<'a, R: BufRead, W: Write>(
    candidates: &'a Candidates,
    input: &mut R,
    output: &mut W,
) -> Result<Option<Choice<'a>>, RunError> {
    let mut show_all = false;

    loop {
        let visible = visible_choices(candidates, show_all);
        print_choices(&visible, candidates, show_all, output)?;

        let Some(answer) = ask(input, output, "choose [1]: ")? else {
            return Ok(None);
        };

        if answer.eq_ignore_ascii_case("m") {
            show_all = true;
            continue;
        }

        let index = if answer.is_empty() {
            1
        } else {
            match answer.parse::<usize>() {
                Ok(index) if index > 0 && index <= visible.len() => index,
                _ => {
                    writeln!(
                        output,
                        "error: choose 1 to {}, or m for more",
                        visible.len()
                    )?;
                    continue;
                }
            }
        };

        return Ok(Some(visible[index - 1]));
    }
}

/// The candidates a listing shows, at most ten of each kind unless asked.
fn visible_choices(candidates: &Candidates, show_all: bool) -> Vec<Choice<'_>> {
    let cpe_limit = if show_all {
        candidates.cpes.len()
    } else {
        sbom_helper::SHOWN
    };
    let purl_limit = if show_all {
        candidates.purls.len()
    } else {
        sbom_helper::SHOWN
    };

    candidates
        .cpes
        .iter()
        .take(cpe_limit)
        .map(Choice::Cpe)
        .chain(candidates.purls.iter().take(purl_limit).map(Choice::Purl))
        .collect()
}

/// Print a numbered candidate list, with a hint when some are hidden.
fn print_choices<W: Write>(
    visible: &[Choice<'_>],
    candidates: &Candidates,
    show_all: bool,
    output: &mut W,
) -> Result<(), RunError> {
    for (index, choice) in visible.iter().enumerate() {
        match choice {
            Choice::Cpe(candidate) => writeln!(
                output,
                "  {:>2}) {:<36} {} CVEs",
                index + 1,
                candidate.describe(),
                candidate.cves
            )?,
            Choice::Purl(candidate) => {
                writeln!(
                    output,
                    "  {:>2}) {:<36} {} mappings",
                    index + 1,
                    candidate.describe(),
                    candidate.mappings
                )?;
                if let Some(warning) = candidate.distro_warning() {
                    writeln!(output, "      {warning}")?;
                }
            }
        }
    }

    let total = candidates.cpes.len() + candidates.purls.len();
    let hidden = total.saturating_sub(visible.len());
    if hidden > 0 && !show_all {
        writeln!(output, "      ... and {hidden} more (m to show)")?;
    }

    Ok(())
}

/// Ask a question and read one line of answer.
///
/// `None` means the input ended; the caller should abandon what it was doing.
fn ask<R: BufRead, W: Write>(
    input: &mut R,
    output: &mut W,
    prompt: &str,
) -> Result<Option<String>, RunError> {
    write!(output, "{prompt}")?;
    output.flush()?;

    let mut line = String::new();
    if input.read_line(&mut line)? == 0 {
        return Ok(None);
    }

    Ok(Some(line.trim().to_string()))
}

/// Ask a question whose answer has a default.
fn ask_default<R: BufRead, W: Write>(
    input: &mut R,
    output: &mut W,
    prompt: &str,
    default: &str,
) -> Result<Option<String>, RunError> {
    match ask(input, output, prompt)? {
        Some(answer) if !answer.is_empty() => Ok(Some(answer)),
        Some(_) => Ok(Some(default.to_string())),
        None => Ok(None),
    }
}

/// Ask for a version, repeating the question until it is valid.
fn ask_version<R: BufRead, W: Write>(
    input: &mut R,
    output: &mut W,
) -> Result<Option<String>, RunError> {
    loop {
        let Some(version) = ask(input, output, "version: ")? else {
            return Ok(None);
        };

        match validate_version(&version) {
            Ok(version) => return Ok(Some(version)),
            Err(error) => writeln!(output, "error: {error}")?,
        }
    }
}

/// Use a version that came with the command, or ask for one.
fn resolve_version<R: BufRead, W: Write>(
    prefilled: Option<&str>,
    input: &mut R,
    output: &mut W,
) -> Result<Option<String>, RunError> {
    if let Some(version) = prefilled {
        match validate_version(version) {
            Ok(version) => return Ok(Some(version)),
            Err(error) => writeln!(output, "error: {error}")?,
        }
    }

    ask_version(input, output)
}

/// Split a line into its command and the rest.
fn split_command(line: &str) -> (&str, &str) {
    let line = line.trim();

    match line.split_once(char::is_whitespace) {
        Some((command, rest)) => (command, rest.trim()),
        None => (line, ""),
    }
}

/// Split `name@version` into its name and version.
///
/// A leading `@` belongs to a scoped name, not a version, so `@scope/name`
/// stays whole. Manual `cpe:` and `pkg:` identifiers never reach this.
fn split_version(argument: &str) -> (&str, Option<String>) {
    match argument.rsplit_once('@') {
        Some((name, version)) if !name.is_empty() && !version.is_empty() => {
            (name, Some(version.to_string()))
        }
        _ => (argument, None),
    }
}

/// Whether a typed identifier names a CPE or purl directly.
fn is_identifier(text: &str) -> bool {
    text.starts_with("cpe:") || text.starts_with("pkg:")
}

/// Whether an identifier is a CPE or purl the scanner accepts.
fn is_valid_identifier(identifier: &str) -> bool {
    sbom::is_valid_cpe(identifier) || sbom::is_valid_purl(identifier)
}

/// Build a CPE 2.3 identifier with the version in place.
pub fn cpe_identifier(vendor: &str, product: &str, version: &str) -> Result<String, EditError> {
    let version = validate_version(version)?;
    let vendor = vendor.trim();
    let product = product.trim();

    if vendor.is_empty() || product.is_empty() {
        return Err(EditError::InvalidIdentifier {
            identifier: format!("cpe:2.3:a:{vendor}:{product}:{version}"),
        });
    }

    let cpe = format!(
        "cpe:2.3:a:{}:{}:{}:*:*:*:*:*:*:*",
        escape_cpe_field(vendor),
        escape_cpe_field(product),
        escape_cpe_field(&version)
    );

    if !sbom::is_valid_cpe(&cpe) {
        return Err(EditError::InvalidIdentifier { identifier: cpe });
    }

    Ok(cpe)
}

/// Append a version to a purl family.
pub fn purl_identifier(purl: &str, version: &str) -> Result<String, EditError> {
    let purl = purl.trim();
    let version = validate_version(version)?;

    if !sbom::is_valid_purl(purl) {
        return Err(EditError::InvalidIdentifier {
            identifier: purl.to_string(),
        });
    }

    if purl.contains('@') {
        return Err(EditError::InvalidPurl {
            purl: purl.to_string(),
            version,
            reason: "the purl already has a version",
        });
    }

    if version.chars().any(|c| matches!(c, '@' | '/' | '?' | '#')) {
        return Err(EditError::InvalidPurl {
            purl: purl.to_string(),
            version,
            reason: "a purl version cannot contain @, /, ? or #",
        });
    }

    Ok(format!("{purl}@{version}"))
}

/// A component with one identifier, in the shape cve-bin-tool expects.
///
/// cve-bin-tool prefers a CPE over a purl when both are present, so a
/// component carries exactly one of them.
pub fn component(name: &str, component_type: &str, version: &str, identifier: &str) -> Value {
    let field = if identifier.trim_start().starts_with("pkg:") {
        "purl"
    } else {
        "cpe"
    };

    let mut object = serde_json::Map::new();
    object.insert(
        "type".to_string(),
        Value::String(component_type.trim().to_string()),
    );
    object.insert("name".to_string(), Value::String(name.trim().to_string()));
    object.insert(
        "version".to_string(),
        Value::String(version.trim().to_string()),
    );
    object.insert(
        field.to_string(),
        Value::String(identifier.trim().to_string()),
    );

    Value::Object(object)
}

/// A version must be present and cannot contain whitespace.
pub fn validate_version(version: &str) -> Result<String, EditError> {
    let version = version.trim();

    if version.is_empty() {
        return Err(EditError::InvalidVersion {
            version: version.to_string(),
            reason: "a version is required",
        });
    }

    if version.chars().any(char::is_whitespace) {
        return Err(EditError::InvalidVersion {
            version: version.to_string(),
            reason: "a version cannot contain whitespace",
        });
    }

    Ok(version.to_string())
}

/// Escape the characters that separate CPE fields.
fn escape_cpe_field(field: &str) -> String {
    let mut escaped = String::with_capacity(field.len());

    for character in field.chars() {
        if matches!(character, '\\' | ':') {
            escaped.push('\\');
        }
        escaped.push(character);
    }

    escaped
}

/// The name a component should get by default from an identifier.
pub fn identifier_name(identifier: &str) -> Option<String> {
    if identifier.starts_with("pkg:") {
        return purl_name(identifier).map(str::to_string);
    }

    if let Some(rest) = identifier.strip_prefix("cpe:2.3:") {
        // The fields start with the `a` part, then vendor, product and
        // version.
        let fields = sbom::cpe_fields(rest);
        return fields.get(2).map(|field| (*field).to_string());
    }

    let rest = identifier.strip_prefix("cpe:/")?;
    rest.split(':').nth(2).map(str::to_string)
}

/// The version a CPE or purl already records, if it records a real one.
pub fn identifier_version(identifier: &str) -> Option<String> {
    if identifier.starts_with("pkg:") {
        let slash = identifier.rfind('/')?;
        let name_and_version = &identifier[slash + 1..];
        let (_, version) = name_and_version.split_once('@')?;
        let version = version.split(['?', '#']).next().unwrap_or(version);

        return (!version.is_empty()).then(|| version.to_string());
    }

    if let Some(rest) = identifier.strip_prefix("cpe:2.3:") {
        let fields = sbom::cpe_fields(rest);
        return fields.get(3).and_then(|field| real_version(field));
    }

    let rest = identifier.strip_prefix("cpe:/")?;
    rest.split(':').nth(3).and_then(real_version)
}

/// A CPE version field, unless it is the wildcard or not-applicable marker.
fn real_version(field: &str) -> Option<String> {
    if matches!(field, "" | "*" | "-") {
        None
    } else {
        Some(field.to_string())
    }
}

/// Put a version into an identifier that has only a wildcard or no version.
pub fn set_identifier_version(identifier: &str, version: &str) -> Result<String, EditError> {
    let version = validate_version(version)?;

    if identifier.starts_with("pkg:") {
        return purl_identifier(identifier, &version);
    }

    if let Some(rest) = identifier.strip_prefix("cpe:2.3:") {
        let mut fields: Vec<String> = sbom::cpe_fields(rest)
            .into_iter()
            .map(str::to_string)
            .collect();

        if fields.len() != 11 {
            return Err(EditError::InvalidIdentifier {
                identifier: identifier.to_string(),
            });
        }

        fields[3] = escape_cpe_field(&version);

        return Ok(format!("cpe:2.3:{}", fields.join(":")));
    }

    if let Some(rest) = identifier.strip_prefix("cpe:/") {
        let mut fields: Vec<String> = rest.split(':').map(str::to_string).collect();

        if fields.len() < 3 {
            return Err(EditError::InvalidIdentifier {
                identifier: identifier.to_string(),
            });
        }

        if fields.len() == 3 {
            fields.push(version);
        } else {
            fields[3] = version;
        }

        return Ok(format!("cpe:/{}", fields.join(":")));
    }

    Err(EditError::InvalidIdentifier {
        identifier: identifier.to_string(),
    })
}

/// The name part of a purl, e.g. `node` for `pkg:npm/node@1.0.0`.
fn purl_name(purl: &str) -> Option<&str> {
    let without_subpath = purl.split('#').next().unwrap_or(purl);
    let without_qualifiers = without_subpath.split('?').next().unwrap_or(without_subpath);
    let name_and_version = without_qualifiers.rsplit('/').next()?;
    let name = name_and_version.split('@').next()?;

    (!name.is_empty()).then_some(name)
}

/// What `list` shows for a component.
fn summary(component: &Value) -> ComponentSummary {
    let identifier = component
        .get("cpe")
        .and_then(Value::as_str)
        .or_else(|| component.get("purl").and_then(Value::as_str))
        .unwrap_or_default()
        .to_string();

    ComponentSummary {
        name: component_name(component).to_string(),
        version: component
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        identifier,
    }
}

/// The name of a component, for `list` and for a removal confirmation.
fn component_name(component: &Value) -> &str {
    component
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.trim().is_empty())
        .unwrap_or("<unnamed>")
}

/// A new CycloneDX document with no components.
fn new_document(name: &str, timestamp: &str) -> Value {
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": format!("urn:uuid:{}", Uuid::new_v4()),
        "version": NEW_DOCUMENT_VERSION,
        "metadata": {
            "timestamp": timestamp,
            "component": {
                "type": DEFAULT_TYPE,
                "name": name,
            }
        },
        "components": [],
    })
}

/// The project name to put in a new document, from its filename.
///
/// `host.cdx.json` names the project `host`, not `host.cdx`.
fn project_name(path: &Path) -> String {
    let stem = path
        .file_stem()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let name = stem.strip_suffix(".cdx").unwrap_or(&stem);

    if name.is_empty() {
        "project".to_string()
    } else {
        name.to_string()
    }
}

/// The current time, in the RFC 3339 form CycloneDX timestamps use.
fn now() -> String {
    let seconds = dates::unix_seconds(SystemTime::now()).unwrap_or(0);

    dates::format_rfc3339(seconds)
}

/// Raise the document's version, creating it if it was missing.
fn bump_version(document: &mut Value) {
    let Some(object) = document.as_object_mut() else {
        return;
    };

    let next = object.get("version").and_then(Value::as_u64).unwrap_or(0) + 1;
    object.insert("version".to_string(), Value::from(next));
}

/// Write `bytes` to a sibling temp file and rename it over `path`.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), EditError> {
    let failed = |source| EditError::Write {
        path: path.to_path_buf(),
        source,
    };

    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let Some(name) = path.file_name() else {
        return Err(failed(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path has no file name",
        )));
    };

    let temp = parent.join(format!(
        ".{}.tmp-{}",
        name.to_string_lossy(),
        std::process::id()
    ));

    let result = (|| -> io::Result<()> {
        let mut file = File::create(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);

        fs::rename(&temp, path)
    })();

    if result.is_err() {
        // A failed save must not leave a stray temp file behind.
        let _ = fs::remove_file(&temp);
    }

    result.map_err(failed)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::sync::atomic::{AtomicU64, Ordering};

    use rusqlite::Connection;

    use super::*;

    /// A directory that is removed when the test ends.
    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);

            let path = std::env::temp_dir().join(format!(
                "security-scan-editor-{}-{}",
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

    fn write(path: &Path, document: &Value) {
        std::fs::write(path, serde_json::to_string_pretty(document).unwrap()).unwrap();
    }

    fn read(path: &Path) -> Value {
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    /// An existing document with fields the editor does not know about.
    fn existing_document() -> Value {
        json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
            "version": 4,
            "metadata": {
                "timestamp": "2026-01-01T00:00:00Z",
                "component": {"type": "application", "name": "host"}
            },
            "components": [
                {
                    "type": "application",
                    "name": "first",
                    "version": "1.0.0",
                    "cpe": "cpe:2.3:a:first:first:1.0.0:*:*:*:*:*:*:*"
                },
                {
                    "type": "application",
                    "name": "second",
                    "version": "2.0.0",
                    "purl": "pkg:npm/second@2.0.0"
                }
            ],
            "custom": {"keep": true}
        })
    }

    /// A database with the two tables a search reads.
    fn database() -> (TempDir, PathBuf) {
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
                INSERT INTO cve_range VALUES
                    ('CVE-1', 'nodejs', 'node.js', '', '', '', '', '', 'NVD', '');
                "#,
            )
            .unwrap();
        drop(connection);

        (dir, path)
    }

    /// Run a transcript against an editor, returning its output.
    fn transcript(
        editor: &mut Editor,
        database: &Path,
        input: &str,
    ) -> (String, Result<(), RunError>) {
        let mut input = Cursor::new(input.as_bytes().to_vec());
        let mut output = Vec::new();
        let result = run(editor, database, &mut input, &mut output);

        (String::from_utf8(output).unwrap(), result)
    }

    #[test]
    fn a_new_document_is_a_valid_cyclonedx_skeleton() {
        let document = new_document("host", "2026-11-25T12:00:00Z");

        assert_eq!(document["bomFormat"], "CycloneDX");
        assert_eq!(document["specVersion"], SPEC_VERSION);
        assert_eq!(document["version"], NEW_DOCUMENT_VERSION);
        assert_eq!(document["metadata"]["timestamp"], "2026-11-25T12:00:00Z");
        assert_eq!(document["metadata"]["component"]["name"], "host");
        assert_eq!(document["metadata"]["component"]["type"], DEFAULT_TYPE);
        assert!(document["components"].as_array().unwrap().is_empty());

        let serial = document["serialNumber"].as_str().unwrap();
        let uuid = serial.strip_prefix("urn:uuid:").unwrap();
        assert!(Uuid::parse_str(uuid).is_ok(), "{serial}");
        assert_eq!(Uuid::parse_str(uuid).unwrap().get_version_num(), 4);
    }

    #[test]
    fn names_a_new_document_after_its_file() {
        assert_eq!(project_name(Path::new("premade/host.cdx.json")), "host");
        assert_eq!(project_name(Path::new("premade/host.json")), "host");
        assert_eq!(project_name(Path::new("")), "project");
    }

    #[test]
    fn adding_to_a_new_file_saves_a_version_one_document() {
        let dir = TempDir::new();
        let path = dir.path().join("host.cdx.json");
        let mut editor = Editor::open(&path).unwrap();

        let cpe = cpe_identifier("nodejs", "node.js", "24.15.0").unwrap();
        editor.add(component("node", DEFAULT_TYPE, "24.15.0", &cpe));
        assert!(editor.save().unwrap());

        let document = read(&path);
        assert_eq!(document["version"], 1);
        assert_eq!(document["components"][0]["name"], "node");
        assert_eq!(document["components"][0]["cpe"], cpe);
        assert!(document["components"][0].get("purl").is_none());
    }

    #[test]
    fn editing_an_existing_document_keeps_the_serial_unknown_fields_and_order() {
        let dir = TempDir::new();
        let path = dir.path().join("host.cdx.json");
        let original = existing_document();
        write(&path, &original);

        let mut editor = Editor::open(&path).unwrap();
        let purl = purl_identifier("pkg:npm/third", "3.0.0").unwrap();
        editor.add(component("third", "library", "3.0.0", &purl));
        editor.remove("first").unwrap();
        editor.save().unwrap();

        let document = read(&path);
        assert_eq!(document["serialNumber"], original["serialNumber"]);
        assert_eq!(
            document["metadata"]["timestamp"],
            original["metadata"]["timestamp"]
        );
        assert_eq!(document["custom"], json!({"keep": true}));
        assert_eq!(document["version"], 5);

        let names: Vec<&str> = document["components"]
            .as_array()
            .unwrap()
            .iter()
            .map(|component| component["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["second", "third"]);

        let keys: Vec<&String> = document.as_object().unwrap().keys().collect();
        assert_eq!(
            keys,
            vec![
                "bomFormat",
                "specVersion",
                "serialNumber",
                "version",
                "metadata",
                "components",
                "custom"
            ]
        );
    }

    #[test]
    fn an_unchanged_document_is_not_rewritten() {
        let dir = TempDir::new();
        let path = dir.path().join("host.cdx.json");
        write(&path, &existing_document());
        let before = std::fs::read_to_string(&path).unwrap();

        let mut editor = Editor::open(&path).unwrap();
        assert!(!editor.save().unwrap());

        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    }

    #[test]
    fn saving_renames_a_sibling_temporary_file() {
        let dir = TempDir::new();
        let path = dir.path().join("host.cdx.json");
        let mut editor = Editor::open(&path).unwrap();
        let cpe = cpe_identifier("nodejs", "node.js", "24.15.0").unwrap();
        editor.add(component("node", DEFAULT_TYPE, "24.15.0", &cpe));
        editor.save().unwrap();

        let entries: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();

        assert_eq!(entries, vec!["host.cdx.json"]);
    }

    #[test]
    fn a_bad_existing_document_is_rejected() {
        let dir = TempDir::new();
        let path = dir.path().join("broken.cdx.json");
        std::fs::write(&path, "{not json").unwrap();

        let error = Editor::open(&path).unwrap_err();
        assert!(matches!(error, EditError::Sbom(ScanError::Parse { .. })));
    }

    #[test]
    fn builds_a_thirteen_field_cpe() {
        let cpe = cpe_identifier("nodejs", "node.js", "24.15.0").unwrap();

        assert_eq!(cpe, "cpe:2.3:a:nodejs:node.js:24.15.0:*:*:*:*:*:*:*");
        assert_eq!(cpe.split(':').count(), 13);
        assert!(sbom::is_valid_cpe(&cpe));
    }

    #[test]
    fn escapes_colons_and_backslashes_in_a_cpe_field() {
        let cpe = cpe_identifier("acme", "thing:name", "1\\2").unwrap();

        assert_eq!(cpe, "cpe:2.3:a:acme:thing\\:name:1\\\\2:*:*:*:*:*:*:*");
        assert!(sbom::is_valid_cpe(&cpe));
        assert_eq!(
            sbom::cpe_fields(cpe.strip_prefix("cpe:2.3:").unwrap()).len(),
            11
        );
    }

    #[test]
    fn appends_a_version_to_a_purl_family() {
        assert_eq!(
            purl_identifier("pkg:npm/node", "24.15.0").unwrap(),
            "pkg:npm/node@24.15.0"
        );
    }

    #[test]
    fn rejects_a_purl_that_already_has_a_version() {
        let error = purl_identifier("pkg:npm/node@1.0.0", "2.0.0").unwrap_err();

        assert!(matches!(
            error,
            EditError::InvalidPurl {
                reason: "the purl already has a version",
                ..
            }
        ));
    }

    #[test]
    fn rejects_an_empty_or_whitespace_version() {
        for version in ["", "   ", "1 2"] {
            assert!(matches!(
                cpe_identifier("a", "b", version).unwrap_err(),
                EditError::InvalidVersion { .. }
            ));
            assert!(matches!(
                purl_identifier("pkg:npm/a", version).unwrap_err(),
                EditError::InvalidVersion { .. }
            ));
        }
    }

    #[test]
    fn a_component_carries_exactly_one_identifier() {
        let cpe = "cpe:2.3:a:nodejs:node.js:24.15.0:*:*:*:*:*:*:*";
        let with_cpe = component("node", "application", "24.15.0", cpe);

        assert_eq!(
            with_cpe,
            json!({
                "type": "application",
                "name": "node",
                "version": "24.15.0",
                "cpe": cpe
            })
        );

        let with_purl = component("other", "library", "1.0.0", "pkg:npm/other@1.0.0");
        assert_eq!(with_purl["purl"], "pkg:npm/other@1.0.0");
        assert!(with_purl.get("cpe").is_none());
    }

    #[test]
    fn removes_by_index_and_exact_name() {
        let dir = TempDir::new();
        let path = dir.path().join("host.cdx.json");
        write(&path, &existing_document());
        let mut editor = Editor::open(&path).unwrap();

        let removed = editor.remove("1").unwrap();
        assert_eq!(removed.name, "first");

        let removed = editor.remove("second").unwrap();
        assert_eq!(removed.name, "second");
        assert!(editor.components().is_empty());
    }

    #[test]
    fn reports_an_unknown_or_ambiguous_selector() {
        let dir = TempDir::new();
        let path = dir.path().join("host.cdx.json");
        let mut document = existing_document();
        document["components"] = json!([
            {"name": "same", "purl": "pkg:npm/same@1"},
            {"name": "same", "purl": "pkg:npm/same@2"}
        ]);
        write(&path, &document);
        let mut editor = Editor::open(&path).unwrap();

        assert!(matches!(
            editor.remove("missing").unwrap_err(),
            EditError::UnknownComponent { .. }
        ));
        assert!(matches!(
            editor.remove("3").unwrap_err(),
            EditError::UnknownComponent { .. }
        ));
        assert!(matches!(
            editor.remove("same").unwrap_err(),
            EditError::AmbiguousName { .. }
        ));
    }

    #[test]
    fn reads_a_version_and_name_from_an_identifier() {
        assert_eq!(
            identifier_version("pkg:npm/node@1.2.3"),
            Some("1.2.3".to_string())
        );
        assert_eq!(
            identifier_version("pkg:npm/node@1.2.3?arch=x64"),
            Some("1.2.3".to_string())
        );
        assert_eq!(identifier_version("pkg:npm/node"), None);
        assert_eq!(
            identifier_name("pkg:npm/node@1.2.3"),
            Some("node".to_string())
        );

        assert_eq!(
            identifier_version("cpe:2.3:a:nodejs:node.js:24.15.0:*:*:*:*:*:*:*"),
            Some("24.15.0".to_string())
        );
        assert_eq!(
            identifier_version("cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*"),
            None
        );
        assert_eq!(
            identifier_name("cpe:2.3:a:nodejs:node.js:24.15.0:*:*:*:*:*:*:*"),
            Some("node.js".to_string())
        );
    }

    #[test]
    fn puts_a_version_into_a_manual_identifier() {
        assert_eq!(
            set_identifier_version("pkg:npm/node", "1.2.3").unwrap(),
            "pkg:npm/node@1.2.3"
        );
        assert_eq!(
            set_identifier_version("cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", "24.15.0").unwrap(),
            "cpe:2.3:a:nodejs:node.js:24.15.0:*:*:*:*:*:*:*"
        );
        assert_eq!(
            set_identifier_version("cpe:/a:nodejs:node.js", "24.15.0").unwrap(),
            "cpe:/a:nodejs:node.js:24.15.0"
        );
    }

    #[test]
    fn splits_a_prefilled_version_and_keeps_scoped_names_whole() {
        assert_eq!(
            split_version("node@24.15.0"),
            ("node", Some("24.15.0".to_string()))
        );
        assert_eq!(split_version("@scope/name"), ("@scope/name", None));
        assert_eq!(split_version("node@"), ("node@", None));
    }

    #[test]
    fn adds_a_manual_identifier_and_saves_on_quit() {
        let dir = TempDir::new();
        let path = dir.path().join("host.cdx.json");
        let mut editor = Editor::open(&path).unwrap();

        let (output, result) = transcript(
            &mut editor,
            &dir.path().join("missing.db"),
            "add cpe:2.3:a:nodejs:node.js:24.15.0:*:*:*:*:*:*:*\n\n\nlist\nquit\n",
        );

        result.unwrap();
        assert!(
            output.contains(
                "added node.js 24.15.0 as cpe:2.3:a:nodejs:node.js:24.15.0:*:*:*:*:*:*:*"
            ),
            "{output}"
        );
        assert!(output.contains("1) node.js 24.15.0"), "{output}");
        assert!(output.contains("saved"), "{output}");

        let document = read(&path);
        assert_eq!(document["components"][0]["name"], "node.js");
        assert_eq!(document["components"][0]["version"], "24.15.0");
        assert_eq!(document["version"], 1);
    }

    #[test]
    fn quits_without_creating_an_unchanged_file() {
        let dir = TempDir::new();
        let path = dir.path().join("host.cdx.json");
        let mut editor = Editor::open(&path).unwrap();

        let (output, result) =
            transcript(&mut editor, &dir.path().join("missing.db"), "list\nquit\n");

        result.unwrap();
        assert!(!path.exists());
        assert!(output.contains("no components"), "{output}");
        assert!(output.contains("no changes"), "{output}");
    }

    #[test]
    fn searches_for_a_candidate_and_asks_for_its_version() {
        let (_database_dir, database) = database();
        let dir = TempDir::new();
        let path = dir.path().join("host.cdx.json");
        let mut editor = Editor::open(&path).unwrap();

        let (output, result) =
            transcript(&mut editor, &database, "add node\n1\n24.15.0\n\n\nquit\n");

        result.unwrap();
        assert!(output.contains("nodejs:node.js"), "{output}");
        assert!(
            output.contains(
                "added node.js 24.15.0 as cpe:2.3:a:nodejs:node.js:24.15.0:*:*:*:*:*:*:*"
            ),
            "{output}"
        );

        let document = read(&path);
        assert_eq!(document["components"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn a_prefilled_version_skips_the_version_question() {
        let (_database_dir, database) = database();
        let dir = TempDir::new();
        let path = dir.path().join("host.cdx.json");
        let mut editor = Editor::open(&path).unwrap();

        // Only name, type and quit: no version line is consumed.
        let (output, result) = transcript(&mut editor, &database, "add node@24.15.0\n\n\nquit\n");

        result.unwrap();
        assert!(
            output.contains(
                "added node.js 24.15.0 as cpe:2.3:a:nodejs:node.js:24.15.0:*:*:*:*:*:*:*"
            ),
            "{output}"
        );
    }

    #[test]
    fn removes_by_index_after_confirming() {
        let dir = TempDir::new();
        let path = dir.path().join("host.cdx.json");
        write(&path, &existing_document());
        let mut editor = Editor::open(&path).unwrap();

        let (output, result) = transcript(
            &mut editor,
            &dir.path().join("missing.db"),
            "remove 1\ny\nquit\n",
        );

        result.unwrap();
        assert!(output.contains("removed first 1.0.0"), "{output}");

        let names: Vec<String> = read(&path)["components"]
            .as_array()
            .unwrap()
            .iter()
            .map(|component| component["name"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(names, vec!["second"]);
    }

    #[test]
    fn a_removal_that_is_not_confirmed_keeps_the_component() {
        let dir = TempDir::new();
        let path = dir.path().join("host.cdx.json");
        write(&path, &existing_document());
        let mut editor = Editor::open(&path).unwrap();
        let before = std::fs::read_to_string(&path).unwrap();

        let (output, result) = transcript(
            &mut editor,
            &dir.path().join("missing.db"),
            "remove first\nn\nquit\n",
        );

        result.unwrap();
        assert!(output.contains("not removed"), "{output}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    }
}
