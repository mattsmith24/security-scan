//! Scanning of the directories listed in the config file.

pub mod cdxgen;
pub mod cve_bin_tool;
pub mod ecosystems;
pub mod identity;
pub mod sbom;

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

use serde_json::Value;
use thiserror::Error;

use crate::config::Directory;
use crate::progress::Step;

use cve_bin_tool::Cve;
use identity::Identity;

/// A scan that completed, and what it produced.
#[derive(Debug, Clone)]
pub struct ScanReport {
    /// The project's name, as recorded in its SBOM.
    pub name: String,
    /// The directory, or premade SBOM file, that was scanned.
    pub directory: PathBuf,
    /// The kind of project it was recognised as.
    pub kind: String,
    /// The files written: the SBOM and the CVE report.
    pub outputs: Vec<PathBuf>,
    /// The CVE report cve-bin-tool wrote.
    pub report: PathBuf,
    /// How many packages the SBOM describes.
    pub components: usize,
    /// How many of those are dev-only dependencies.
    pub dev_components: usize,
    /// Declared license -> number of packages under it, most common first.
    pub licenses: Vec<(String, usize)>,
    /// The vulnerabilities found in the project's packages, most severe
    /// first.
    pub cves: Vec<Cve>,
}

#[derive(Debug, Error)]
pub enum ScanError {
    #[error("no {file} found in {dir}")]
    MissingFile { dir: PathBuf, file: String },

    #[error("{dir} is not a directory")]
    MissingDirectory { dir: PathBuf },

    #[error("the SBOM {path} is missing or is not a file")]
    MissingSbom { path: PathBuf },

    #[error("failed to read {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse {path}: {reason}")]
    Parse { path: PathBuf, reason: String },

    #[error("{path} is not a CycloneDX SBOM the scanner can use: {reason}")]
    InvalidSbom { path: PathBuf, reason: String },

    #[error(
        "{path} has components with neither a purl nor a CPE: {components}\n    \
         cve-bin-tool skips a component it cannot identify, so their vulnerabilities would go unreported"
    )]
    UnidentifiedComponents { path: PathBuf, components: String },

    #[error("failed to write {path}: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to run {program}: {source}")]
    Command {
        program: String,
        #[source]
        source: std::io::Error,
    },

    #[error("{program} failed with {status}: {stderr}")]
    CommandFailed {
        program: String,
        status: String,
        stderr: String,
    },

    #[error("unsupported directory type {kind:?}")]
    UnsupportedType { kind: String },

    #[error(
        "the SBOM describes package ecosystems that osv_ecosystems filters out:\n    {ecosystems}\n\
         their OSV advisories would not be downloaded, so the scan could miss vulnerabilities that only OSV reports;\n\
         add them to osv_ecosystems, or remove osv_ecosystems to download every ecosystem"
    )]
    FilteredEcosystems { ecosystems: String },
}

/// The project type whose SBOM the user writes instead of cdxgen.
const PREMADE: &str = "premade";

/// Scan one configured directory, writing its CVE report into `output_dir`.
///
/// A generated project has cdxgen write an SBOM and is scanned from that. A
/// `premade` entry names an SBOM file instead, which is read where it is: the
/// scanner never copies or rewrites it.
///
/// `base_dir` is the directory the scanner itself lives in: cve-bin-tool is
/// run from there, so that it picks up the virtual environment holding it.
///
/// `osv_ecosystems` limits the OSV data cve-bin-tool downloads. The SBOM is
/// checked against it before the CVE scan, so that a package whose ecosystem
/// is filtered out fails the scan instead of being scanned without its OSV
/// advisories.
///
/// `vex_enabled` makes the CVE scan generate and use the project's VEX.
pub fn scan(
    directory: &Directory,
    output_dir: &Path,
    base_dir: &Path,
    osv_ecosystems: &[String],
    vex_enabled: bool,
) -> Result<ScanReport, ScanError> {
    if directory.kind.trim().is_empty() {
        return Err(ScanError::UnsupportedType {
            kind: directory.kind.clone(),
        });
    }

    let (identity, sbom, out_dir) = if directory.kind == PREMADE {
        if !directory.path.is_file() {
            return Err(ScanError::MissingSbom {
                path: directory.path.clone(),
            });
        }

        let sbom = sbom::read(&directory.path)?;
        let identity = premade_identity(directory, &sbom.document);
        // A premade project gets its own subtree so that it cannot collide
        // with a generated project whose source directory has the same name.
        let out_dir = output_dir.join(PREMADE).join(sanitize(&identity.name));

        Step::start("reading the premade SBOM")
            .finish(format!("SBOM: {} packages", sbom.components));

        (identity, sbom, out_dir)
    } else {
        let identity = Identity::of(&directory.path, directory.name.as_deref());

        let step = Step::start("generating SBOM with cdxgen");
        let sbom = cdxgen::scan(directory, output_dir, &identity)?;
        step.finish(format!("SBOM: {} packages", sbom.components));

        let out_dir = output_path(output_dir, &directory.path);

        (identity, sbom, out_dir)
    };

    let filtered = ecosystems::filtered(&sbom.ecosystems, osv_ecosystems);
    if !filtered.is_empty() {
        return Err(ScanError::FilteredEcosystems {
            ecosystems: filtered
                .iter()
                .map(ecosystems::Filtered::describe)
                .collect::<Vec<String>>()
                .join("\n    "),
        });
    }

    let step = Step::start("scanning the SBOM for vulnerabilities with cve-bin-tool");
    let cves = cve_bin_tool::scan(
        directory,
        &out_dir,
        &identity,
        &sbom.path,
        base_dir,
        osv_ecosystems,
        vex_enabled,
    )?;
    step.finish(match cves.cves.len() {
        0 => "no known vulnerabilities".to_string(),
        count => format!("{count} vulnerabilities found"),
    });

    // The source SBOM comes first so that a premade scan shows what it read;
    // it is not copied into the output directory.
    let mut outputs = vec![sbom.path.clone(), cves.report.clone()];
    if let Some(vex) = &cves.vex {
        outputs.push(vex.clone());
    }

    Ok(ScanReport {
        name: identity.name,
        directory: directory.path.clone(),
        kind: directory.kind.clone(),
        outputs,
        report: cves.report,
        components: sbom.components,
        dev_components: sbom.dev_components,
        licenses: sbom.licenses,
        cves: cves.cves,
    })
}

/// The identity of a premade project, taken from its SBOM rather than git.
///
/// The config's name wins, then the name in `metadata.component`, then the
/// SBOM file's stem. The version is the one in `metadata.component`, or
/// `unknown`: there is no revision to derive it from.
fn premade_identity(directory: &Directory, document: &Value) -> Identity {
    let component = document
        .get("metadata")
        .and_then(|metadata| metadata.get("component"));

    let name = directory
        .name
        .clone()
        .or_else(|| {
            component
                .and_then(|component| component.get("name"))
                .and_then(Value::as_str)
                .filter(|name| !name.trim().is_empty())
                .map(str::to_string)
        })
        .or_else(|| {
            directory
                .path
                .file_stem()
                .map(|name| name.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| "project".to_string());

    let version = component
        .and_then(|component| component.get("version"))
        .and_then(Value::as_str)
        .filter(|version| !version.trim().is_empty())
        .unwrap_or("unknown")
        .to_string();

    Identity {
        name,
        version,
        created_at: None,
    }
}

/// A command that ran, and the end of its error output.
pub(crate) struct Finished {
    pub status: ExitStatus,
    pub stderr: Vec<u8>,
}

/// Run a command, letting its output through as it is produced.
///
/// A step can take minutes: cve-bin-tool may download its vulnerability data,
/// and cdxgen may consult the package registry. Capturing their output until
/// they exit would leave the scanner silent for all of it. The command's
/// stdout goes straight to the scanner's own, and its stderr is copied
/// through while its last few kilobytes are kept for the error message if the
/// command fails.
pub(crate) fn run_streaming(command: &mut Command) -> io::Result<Finished> {
    let mut child = command
        .stdout(Stdio::inherit())
        .stderr(Stdio::piped())
        .spawn()?;

    let mut stderr = child.stderr.take().expect("stderr was piped");
    let mut tail = Tail::default();
    let mut buffer = [0u8; 4096];

    {
        let mut output = io::stderr().lock();
        loop {
            let read = match stderr.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => read,
                // A signal arriving mid-read is not the end of the output.
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            };

            let chunk = &buffer[..read];
            tail.push(chunk);

            // Failing to write progress must not fail the scan.
            let _ = output.write_all(chunk);
            let _ = output.flush();
        }
    }

    let status = child.wait()?;

    Ok(Finished {
        status,
        stderr: tail.into_bytes(),
    })
}

/// How much of a command's error output to keep for an error message.
const TAIL_BYTES: usize = 8 * 1024;

/// The last part of a command's error output.
#[derive(Default)]
struct Tail {
    bytes: VecDeque<u8>,
}

impl Tail {
    fn push(&mut self, chunk: &[u8]) {
        self.bytes.extend(chunk.iter().copied());

        while self.bytes.len() > TAIL_BYTES {
            self.bytes.pop_front();
        }
    }

    fn into_bytes(self) -> Vec<u8> {
        Vec::from(self.bytes)
    }
}

/// Build the directory that a scan's output goes into: `<output>/<parent>/<name>`.
///
/// The parent and name of the source directory are used so that two projects
/// with the same basename in different places do not collide.
pub(crate) fn output_path(output_dir: &Path, source: &Path) -> PathBuf {
    let name = source
        .file_name()
        .map(|n| sanitize(&n.to_string_lossy()))
        .unwrap_or_else(|| "project".to_string());
    let parent = source
        .parent()
        .and_then(|p| p.file_name())
        .map(|p| sanitize(&p.to_string_lossy()))
        .unwrap_or_default();

    if parent.is_empty() {
        output_dir.join(name)
    } else {
        output_dir.join(parent).join(name)
    }
}

/// Replace anything that is not safe in a path component.
fn sanitize(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};

    use serde_json::json;

    use super::*;

    /// Serialises the tests that point the scanner at stand-in programs.
    static PROGRAMS: Mutex<()> = Mutex::new(());

    /// A directory that is removed when the test ends.
    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);

            let path = std::env::temp_dir().join(format!(
                "security-scan-scanner-{}-{}",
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

    /// Removes a program override when the test ends, even if it panics.
    struct EnvGuard(&'static str);

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            // The tests that set these variables hold PROGRAMS, and nothing
            // else in this process reads or writes them.
            unsafe { std::env::remove_var(self.0) };
        }
    }

    fn set_program(name: &'static str, path: &Path) -> EnvGuard {
        unsafe { std::env::set_var(name, path) };
        EnvGuard(name)
    }

    #[cfg(unix)]
    fn executable(path: &Path, contents: &str) {
        use std::os::unix::fs::PermissionsExt;

        std::fs::write(path, contents).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// A minimal valid premade SBOM naming a Node.js runtime.
    fn valid_sbom() -> Value {
        json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
            "metadata": {
                "component": {"type": "application", "name": "host", "version": "24.15.0"}
            },
            "components": [{
                "type": "application",
                "name": "node",
                "version": "24.15.0",
                "cpe": "cpe:2.3:a:nodejs:node.js:24.15.0:*:*:*:*:*:*:*"
            }]
        })
    }

    /// Write an SBOM into `dir` and configure it as a premade project.
    fn premade(dir: &TempDir, file: &str, document: &Value) -> Directory {
        let path = dir.path().join(file);
        std::fs::write(&path, serde_json::to_string_pretty(document).unwrap()).unwrap();

        Directory {
            path,
            kind: "premade".to_string(),
            name: None,
            vendor: None,
        }
    }

    #[test]
    fn output_paths_include_parent_and_name() {
        let out = output_path(Path::new("/out"), Path::new("/home/matt/goalkeepr"));
        assert_eq!(out, Path::new("/out/matt/goalkeepr"));
    }

    #[test]
    fn output_paths_do_not_collide_across_parents() {
        let a = output_path(Path::new("/out"), Path::new("/home/matt/goalkeepr"));
        let b = output_path(Path::new("/out"), Path::new("/srv/goalkeepr"));
        assert_ne!(a, b);
    }

    #[test]
    fn unsafe_names_are_sanitized() {
        assert_eq!(sanitize("my project!"), "my-project-");
        assert_eq!(sanitize("ok-name_1.2"), "ok-name_1.2");
    }

    #[test]
    fn names_the_ecosystems_a_filter_excludes() {
        let error = ScanError::FilteredEcosystems {
            ecosystems: "deb (2 packages: bash, libssl3)".to_string(),
        };
        let text = error.to_string();

        assert!(text.contains("osv_ecosystems filters out"));
        assert!(text.contains("deb (2 packages: bash, libssl3)"));
    }

    #[test]
    fn streams_a_command_and_keeps_the_end_of_its_errors() {
        let mut command = Command::new("sh");
        command.args(["-c", "printf 'one\\ntwo\\n' >&2; exit 3"]);

        let finished = run_streaming(&mut command).unwrap();

        assert_eq!(finished.status.code(), Some(3));
        assert_eq!(String::from_utf8_lossy(&finished.stderr), "one\ntwo\n");
    }

    #[test]
    fn keeps_only_the_last_of_a_long_output() {
        let mut tail = Tail::default();
        tail.push(&vec![b'x'; TAIL_BYTES + 10]);
        tail.push(b"end");

        let bytes = tail.into_bytes();
        assert_eq!(bytes.len(), TAIL_BYTES);
        assert!(bytes.ends_with(b"end"));
    }

    #[test]
    fn premade_identity_comes_from_the_sbom() {
        let directory = Directory {
            path: PathBuf::from("/srv/premade/host.cdx.json"),
            kind: "premade".to_string(),
            name: None,
            vendor: None,
        };
        let document = valid_sbom();

        let identity = premade_identity(&directory, &document);

        assert_eq!(identity.name, "host");
        assert_eq!(identity.version, "24.15.0");
        assert_eq!(identity.created_at, None);
    }

    #[test]
    fn premade_identity_prefers_the_configured_name() {
        let directory = Directory {
            path: PathBuf::from("/srv/premade/host.cdx.json"),
            kind: "premade".to_string(),
            name: Some("keeper".to_string()),
            vendor: None,
        };

        assert_eq!(premade_identity(&directory, &valid_sbom()).name, "keeper");
    }

    #[test]
    fn premade_identity_falls_back_to_the_file_stem_and_unknown_version() {
        let directory = Directory {
            path: PathBuf::from("/srv/premade/host.cdx.json"),
            kind: "premade".to_string(),
            name: None,
            vendor: None,
        };

        let identity = premade_identity(&directory, &json!({}));

        assert_eq!(identity.name, "host.cdx");
        assert_eq!(identity.version, "unknown");
    }

    #[test]
    fn a_premade_scan_needs_a_file() {
        let dir = TempDir::new();
        let output = dir.path().join("out");

        let missing = Directory {
            path: dir.path().join("missing.cdx.json"),
            kind: "premade".to_string(),
            name: None,
            vendor: None,
        };
        let error = scan(&missing, &output, dir.path(), &[], false).unwrap_err();
        assert!(matches!(error, ScanError::MissingSbom { .. }));
        assert!(error.to_string().contains("missing.cdx.json"), "{error}");

        let directory = Directory {
            path: dir.path().to_path_buf(),
            kind: "premade".to_string(),
            name: None,
            vendor: None,
        };
        let error = scan(&directory, &output, dir.path(), &[], false).unwrap_err();
        assert!(matches!(error, ScanError::MissingSbom { .. }));
    }

    #[test]
    fn a_premade_scan_rejects_invalid_json() {
        let dir = TempDir::new();
        let path = dir.path().join("broken.cdx.json");
        std::fs::write(&path, "{not json").unwrap();
        let directory = Directory {
            path,
            kind: "premade".to_string(),
            name: None,
            vendor: None,
        };

        let error = scan(&directory, &dir.path().join("out"), dir.path(), &[], false).unwrap_err();

        assert!(matches!(error, ScanError::Parse { .. }));
    }

    #[test]
    fn a_premade_scan_rejects_an_sbom_without_a_serial_number() {
        let dir = TempDir::new();
        let mut document = valid_sbom();
        document.as_object_mut().unwrap().remove("serialNumber");
        let directory = premade(&dir, "host.cdx.json", &document);

        let error = scan(&directory, &dir.path().join("out"), dir.path(), &[], false).unwrap_err();

        assert!(matches!(error, ScanError::InvalidSbom { .. }));
        assert!(error.to_string().contains("serialNumber"), "{error}");
    }

    #[test]
    fn a_premade_scan_names_unidentified_components() {
        let dir = TempDir::new();
        let mut document = valid_sbom();
        document["components"] = json!([{"type": "application", "name": "openssl"}]);
        let directory = premade(&dir, "host.cdx.json", &document);

        let error = scan(&directory, &dir.path().join("out"), dir.path(), &[], false).unwrap_err();

        assert!(matches!(error, ScanError::UnidentifiedComponents { .. }));
        assert!(error.to_string().contains("openssl"), "{error}");
    }

    #[test]
    fn a_premade_scan_applies_the_osv_filter() {
        let dir = TempDir::new();
        let mut document = valid_sbom();
        document["components"] = json!([{
            "type": "application",
            "name": "nodejs",
            "purl": "pkg:deb/debian/nodejs@24.15.0"
        }]);
        let directory = premade(&dir, "host.cdx.json", &document);

        let error = scan(
            &directory,
            &dir.path().join("out"),
            dir.path(),
            &["npm".to_string()],
            false,
        )
        .unwrap_err();

        assert!(matches!(error, ScanError::FilteredEcosystems { .. }));
        assert!(error.to_string().contains("deb"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn scans_a_premade_sbom_without_cdxgen() {
        let _guard = PROGRAMS.lock().unwrap_or_else(|error| error.into_inner());

        let dir = TempDir::new();
        let source = dir.path().join("host.cdx.json");
        let original = serde_json::to_string_pretty(&valid_sbom()).unwrap();
        std::fs::write(&source, &original).unwrap();

        // cdxgen leaves a marker if it is ever run, so the test can prove
        // that a premade scan does not generate an SBOM.
        let marker = dir.path().join("cdxgen-ran");
        let cdxgen = dir.path().join("cdxgen");
        executable(
            &cdxgen,
            &format!("#!/bin/sh\ntouch '{}'\nexit 1\n", marker.display()),
        );

        let cve_bin_tool = dir.path().join("cve-bin-tool");
        executable(
            &cve_bin_tool,
            "#!/bin/sh\n\
             out=\"\"\n\
             vex=\"\"\n\
             while [ \"$#\" -gt 0 ]; do\n\
                 case \"$1\" in\n\
                     --output-file) shift; out=\"$1\" ;;\n\
                     --vex-output) shift; vex=\"$1\" ;;\n\
                 esac\n\
                 shift\n\
             done\n\
             printf '[]\\n' > \"$out\"\n\
             if [ -n \"$vex\" ]; then printf '{}\\n' > \"$vex\"; fi\n",
        );

        let _cdxgen = set_program("CDXGEN_PATH", &cdxgen);
        let _cve = set_program("CVE_BIN_TOOL_PATH", &cve_bin_tool);

        let directory = Directory {
            path: source.clone(),
            kind: "premade".to_string(),
            name: None,
            vendor: None,
        };
        let output = dir.path().join("out");

        let report = scan(&directory, &output, dir.path(), &[], true).unwrap();

        assert_eq!(report.name, "host");
        assert_eq!(report.components, 1);
        assert_eq!(report.outputs[0], source, "the source SBOM is an output");
        assert_eq!(report.report, output.join("premade/host/cve-report.json"));
        assert_eq!(
            report.outputs.last().unwrap(),
            &output.join("premade/host/vex.cdx.json")
        );
        assert!(report.report.is_file());
        assert!(report.outputs.last().unwrap().is_file());
        assert!(!output.join("premade/host/sbom.cdx.json").exists());
        assert!(!marker.exists(), "cdxgen must not run for a premade SBOM");
        assert_eq!(
            std::fs::read_to_string(&source).unwrap(),
            original,
            "the source SBOM must be read in place"
        );
    }
}
