use anyhow::Result;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::behavioral_analysis::BehavioralAnalysis;
use crate::binary_parser::BinaryInfo;
use crate::code_metrics::CodeQualityAnalysis;
use crate::control_flow::ControlFlowAnalysis;
use crate::dependency_analysis::DependencyAnalysisResult;
use crate::disassembly::DisassemblyResult;
use crate::entropy_analysis::EntropyAnalysis;
use crate::function_analysis::SymbolTable;
use crate::hash::Hashes;
use crate::hexdump::HexDump;
use crate::mcp_server::YaraIndicators;
use crate::signature::SignatureInfo;
use crate::strings::ExtractedStrings;
use crate::threat_detection::ThreatAnalysis;
use crate::vulnerability_detection::VulnerabilityDetectionResult;

/// Header bytes the MIME check looks at.
pub const MIME_HEADER_BYTES: usize = 512;

/// Every value [`mime_type_of`] returns.
pub const MIME_TYPES: [&str; 14] = [
    "application/vnd.debian.binary-package",
    "application/x-elf",
    "application/x-dosexec",
    "application/java-vm",
    "application/x-mach-binary",
    "text/x-shellscript",
    "image/png",
    "image/jpeg",
    "image/gif",
    "application/zip",
    "application/gzip",
    "application/x-bzip2",
    "application/pdf",
    "application/octet-stream",
];

/// The MIME type of a file from its first bytes (`head`, at most
/// [`MIME_HEADER_BYTES`] are used). A shorter head reads as if padded with
/// zero bytes, as the in-process check always did.
pub fn mime_type_of(head: &[u8]) -> &'static str {
    let mut buffer = [0_u8; MIME_HEADER_BYTES];
    let count = head.len().min(MIME_HEADER_BYTES);
    buffer[..count].copy_from_slice(&head[..count]);
    if crate::deb_analysis::is_deb(&buffer[..count]) {
        return "application/vnd.debian.binary-package";
    }
    // CAFEBABE is a universal Mach-O or a Java class file: the four bytes
    // after it are an architecture count or a class version.
    if crate::binary_parser::is_java_class_header(&buffer) {
        return "application/java-vm";
    }
    if crate::binary_parser::is_fat_macho(&buffer) {
        return "application/x-mach-binary";
    }
    MAGIC_PREFIXES
        .iter()
        .find(|(magic, _)| buffer.starts_with(magic))
        .map_or("application/octet-stream", |(_, mime)| *mime)
}

/// Leading bytes and the MIME type they mean. No two entries (nor CAFEBABE,
/// handled above) share a first byte, so the order cannot change a result.
const MAGIC_PREFIXES: [(&[u8], &str); 13] = [
    (b"\x7FELF", "application/x-elf"),
    (b"MZ", "application/x-dosexec"),
    (b"\xFE\xED\xFA", "application/x-mach-binary"),
    (b"\xCF\xFA\xED\xFE", "application/x-mach-binary"),
    (b"\xCE\xFA\xED\xFE", "application/x-mach-binary"),
    (b"#!/", "text/x-shellscript"),
    (b"\x89PNG", "image/png"),
    (b"\xFF\xD8\xFF", "image/jpeg"),
    (b"GIF8", "image/gif"),
    (b"PK\x03\x04", "application/zip"),
    (b"\x1F\x8B", "application/gzip"),
    (b"BZh", "application/x-bzip2"),
    (b"%PDF", "application/pdf"),
];

#[derive(Debug, Serialize, Deserialize)]
pub struct FileMetadata {
    pub file_path: PathBuf,
    pub file_name: String,
    pub file_size: u64,
    pub size: u64, // Alias for compatibility
    pub created: Option<Timestamp>,
    pub modified: Option<Timestamp>,
    pub accessed: Option<Timestamp>,
    pub permissions: String,
    pub is_executable: bool,
    pub mime_type: Option<String>,
    pub hashes: Option<Hashes>,
    pub binary_info: Option<BinaryInfo>,
    pub extracted_strings: Option<ExtractedStrings>,
    pub signature_info: Option<SignatureInfo>,
    pub hex_dump: Option<HexDump>,
    pub owner_uid: u32,
    pub group_gid: u32,
    // New analysis fields
    pub symbol_analysis: Option<SymbolTable>,
    pub control_flow_analysis: Option<ControlFlowAnalysis>,
    pub vulnerability_analysis: Option<VulnerabilityDetectionResult>,
    pub code_quality_analysis: Option<CodeQualityAnalysis>,
    pub dependency_analysis: Option<DependencyAnalysisResult>,
    pub entropy_analysis: Option<EntropyAnalysis>,
    pub disassembly: Option<DisassemblyResult>,
    pub threat_analysis: Option<ThreatAnalysis>,
    pub behavioral_analysis: Option<BehavioralAnalysis>,
    pub yara_indicators: Option<YaraIndicators>,
}

impl FileMetadata {
    pub fn new(path: &Path) -> Result<Self> {
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown")
            .to_string();

        Ok(Self {
            file_path: path.to_path_buf(),
            file_name,
            file_size: 0,
            size: 0,
            created: None,
            modified: None,
            accessed: None,
            permissions: String::new(),
            is_executable: false,
            mime_type: None,
            hashes: None,
            binary_info: None,
            extracted_strings: None,
            signature_info: None,
            hex_dump: None,
            owner_uid: 0,
            group_gid: 0,
            symbol_analysis: None,
            control_flow_analysis: None,
            vulnerability_analysis: None,
            code_quality_analysis: None,
            dependency_analysis: None,
            entropy_analysis: None,
            disassembly: None,
            threat_analysis: None,
            behavioral_analysis: None,
            yara_indicators: None,
        })
    }

    pub fn extract_basic_info(&mut self) -> Result<()> {
        let metadata = fs::metadata(&self.file_path)?;
        self.apply_stat(&metadata);
        self.detect_mime_type()?;
        Ok(())
    }

    /// Fill the size, ownership, permission and time fields from `metadata`
    /// (a `stat` of the path, or an `fstat` of a file the caller has open).
    pub fn apply_stat(&mut self, metadata: &fs::Metadata) {
        self.file_size = metadata.len();
        self.size = metadata.len(); // Keep both for compatibility

        #[cfg(unix)]
        {
            self.owner_uid = metadata.uid();
            self.group_gid = metadata.gid();

            let mode = metadata.mode();
            self.permissions = format!("{:o}", mode & 0o777);
            self.is_executable = mode & 0o111 != 0;
        }

        #[cfg(windows)]
        {
            // Windows doesn't have uid/gid, use default values
            self.owner_uid = 0;
            self.group_gid = 0;

            // Use file attributes to determine if executable
            self.is_executable = self
                .file_path
                .extension()
                .and_then(|ext| ext.to_str())
                .map(|ext| {
                    matches!(
                        ext.to_lowercase().as_str(),
                        "exe" | "bat" | "cmd" | "com" | "ps1"
                    )
                })
                .unwrap_or(false);

            // Windows permissions are more complex, use a simplified representation
            self.permissions = if metadata.permissions().readonly() {
                "r--".to_string()
            } else {
                "rw-".to_string()
            };
        }

        if let Ok(modified) = metadata.modified() {
            self.modified = Timestamp::try_from(modified).ok();
        }

        if let Ok(accessed) = metadata.accessed() {
            self.accessed = Timestamp::try_from(accessed).ok();
        }

        if let Ok(created) = metadata.created() {
            self.created = Timestamp::try_from(created).ok();
        }
    }

    pub(crate) fn detect_mime_type(&mut self) -> Result<()> {
        let mut buffer = vec![0u8; MIME_HEADER_BYTES];
        if let Ok(mut file) = fs::File::open(&self.file_path) {
            use std::io::Read;
            let count = file.read(&mut buffer)?;
            self.mime_type = Some(mime_type_of(&buffer[..count]).to_string());
        }

        Ok(())
    }

    pub async fn calculate_hashes(&mut self) -> Result<()> {
        self.hashes = Some(crate::hash::calculate_all_hashes(&self.file_path).await?);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;
    use test_case::test_case;

    fn create_test_file(content: &[u8]) -> Result<(TempDir, PathBuf)> {
        let temp_dir = TempDir::new()?;
        let file_path = temp_dir.path().join("test_file");
        let mut file = File::create(&file_path)?;
        file.write_all(content)?;
        Ok((temp_dir, file_path))
    }

    #[test]
    fn test_new_metadata() {
        let path = Path::new("/tmp/test.txt");
        let metadata = FileMetadata::new(path).unwrap();

        assert_eq!(metadata.file_path, PathBuf::from("/tmp/test.txt"));
        assert_eq!(metadata.file_name, "test.txt");
        assert_eq!(metadata.file_size, 0);
        assert!(metadata.created.is_none());
        assert!(metadata.modified.is_none());
        assert!(metadata.accessed.is_none());
        assert_eq!(metadata.permissions, "");
        assert!(!metadata.is_executable);
        assert!(metadata.mime_type.is_none());
        assert!(metadata.hashes.is_none());
        assert!(metadata.binary_info.is_none());
        assert!(metadata.extracted_strings.is_none());
        assert!(metadata.signature_info.is_none());
        assert!(metadata.hex_dump.is_none());
        assert_eq!(metadata.owner_uid, 0);
        assert_eq!(metadata.group_gid, 0);
    }

    #[test]
    fn test_new_metadata_no_filename() {
        let path = Path::new("/");
        let metadata = FileMetadata::new(path).unwrap();
        assert_eq!(metadata.file_name, "unknown");
    }

    #[test]
    fn test_extract_basic_info() {
        let (_temp_dir, file_path) = create_test_file(b"Hello, World!").unwrap();
        let mut metadata = FileMetadata::new(&file_path).unwrap();

        metadata.extract_basic_info().unwrap();

        assert_eq!(metadata.file_size, 13);
        #[cfg(unix)]
        {
            if unsafe { libc::geteuid() } != 0 {
                assert!(metadata.owner_uid > 0);
                assert!(metadata.group_gid > 0);
            }
        }
        #[cfg(windows)]
        {
            assert_eq!(metadata.owner_uid, 0);
            assert_eq!(metadata.group_gid, 0);
        }
        assert!(!metadata.permissions.is_empty());
        assert!(!metadata.is_executable);
        assert!(metadata.modified.is_some());
        assert!(metadata.accessed.is_some());
        // created might not be available on all filesystems
        assert_eq!(
            metadata.mime_type,
            Some("application/octet-stream".to_string())
        );
    }

    #[test]
    #[cfg(unix)]
    fn test_extract_basic_info_executable() {
        let (_temp_dir, file_path) = create_test_file(b"#!/bin/bash\necho hello").unwrap();

        // Set executable permissions
        let perms = fs::Permissions::from_mode(0o755);
        fs::set_permissions(&file_path, perms).unwrap();

        let mut metadata = FileMetadata::new(&file_path).unwrap();
        metadata.extract_basic_info().unwrap();

        assert!(metadata.is_executable);
        assert_eq!(metadata.permissions, "755");
        assert_eq!(metadata.mime_type, Some("text/x-shellscript".to_string()));
    }

    #[test]
    fn test_extract_basic_info_nonexistent_file() {
        let mut metadata = FileMetadata::new(Path::new("/nonexistent/file")).unwrap();
        let result = metadata.extract_basic_info();
        assert!(result.is_err());
    }

    #[test]
    fn test_detect_mime_type_nonexistent_file() {
        let mut metadata = FileMetadata::new(Path::new("/nonexistent/file")).unwrap();
        let result = metadata.detect_mime_type();
        assert!(result.is_ok());
        assert!(metadata.mime_type.is_none());
    }

    #[test_case(b"\x7FELF\x02\x01\x01\x00", "application/x-elf"; "ELF binary")]
    #[test_case(b"MZ\x90\x00\x03\x00\x00\x00", "application/x-dosexec"; "PE binary")]
    #[test_case(b"\xCA\xFE\xBA\xBE", "application/x-mach-binary"; "Mach-O binary BE")]
    #[test_case(b"\xFE\xED\xFA\xCE", "application/x-mach-binary"; "Mach-O 32-bit big-endian")]
    #[test_case(b"\xCF\xFA\xED\xFE", "application/x-mach-binary"; "Mach-O 64-bit little-endian")]
    #[test_case(b"\xCE\xFA\xED\xFE", "application/x-mach-binary"; "Mach-O 32-bit little-endian")]
    #[test_case(b"\xCA\xFE\xBA\xBE\x00\x00\x00\x03", "application/x-mach-binary"; "universal Mach-O with 3 slices")]
    #[test_case(b"\xCA\xFE\xBA\xBE\x00\x00\x00\x37", "application/java-vm"; "Java class file version 55")]
    #[test_case(b"#!/bin/sh\n", "text/x-shellscript"; "Shell script")]
    #[test_case(b"\x89PNG\r\n\x1A\n", "image/png"; "PNG image")]
    #[test_case(b"\xFF\xD8\xFF\xE0", "image/jpeg"; "JPEG image")]
    #[test_case(b"GIF87a", "image/gif"; "GIF image")]
    #[test_case(b"PK\x03\x04", "application/zip"; "ZIP archive")]
    #[test_case(b"\x1F\x8B\x08", "application/gzip"; "GZIP archive")]
    #[test_case(b"BZh91AY", "application/x-bzip2"; "BZIP2 archive")]
    #[test_case(b"%PDF-1.4", "application/pdf"; "PDF document")]
    #[test_case(b"Random data", "application/octet-stream"; "Unknown binary")]
    fn test_mime_type_detection(content: &[u8], expected_mime: &str) {
        let (_temp_dir, file_path) = create_test_file(content).unwrap();
        let mut metadata = FileMetadata::new(&file_path).unwrap();
        metadata.extract_basic_info().unwrap();

        assert_eq!(metadata.mime_type, Some(expected_mime.to_string()));
    }

    #[test]
    #[cfg(unix)]
    fn test_permissions_format() {
        let (_temp_dir, file_path) = create_test_file(b"test").unwrap();

        // Test different permission modes
        let test_modes = vec![
            (0o644, "644", false),
            (0o755, "755", true),
            (0o600, "600", false),
            (0o777, "777", true),
            (0o400, "400", false),
            (0o500, "500", true),
        ];

        for (mode, expected_perm, expected_exec) in test_modes {
            let perms = fs::Permissions::from_mode(mode);
            fs::set_permissions(&file_path, perms).unwrap();

            let mut metadata = FileMetadata::new(&file_path).unwrap();
            metadata.extract_basic_info().unwrap();

            assert_eq!(metadata.permissions, expected_perm, "Mode: {mode:#o}");
            assert_eq!(metadata.is_executable, expected_exec, "Mode: {mode:#o}");
        }
    }

    #[test]
    fn test_large_file_mime_detection() {
        // Test that MIME detection works with files larger than 512 bytes
        let mut content = vec![0u8; 1024];
        content[0..4].copy_from_slice(b"\x89PNG");

        let (_temp_dir, file_path) = create_test_file(&content).unwrap();
        let mut metadata = FileMetadata::new(&file_path).unwrap();
        metadata.extract_basic_info().unwrap();

        assert_eq!(metadata.mime_type, Some("image/png".to_string()));
    }

    #[test]
    fn test_empty_file() {
        let (_temp_dir, file_path) = create_test_file(b"").unwrap();
        let mut metadata = FileMetadata::new(&file_path).unwrap();
        metadata.extract_basic_info().unwrap();

        assert_eq!(metadata.file_size, 0);
        assert_eq!(
            metadata.mime_type,
            Some("application/octet-stream".to_string())
        );
    }

    #[tokio::test]
    async fn test_calculate_hashes() {
        let content = b"Hello, World!";
        let (_temp_dir, file_path) = create_test_file(content).unwrap();
        let mut metadata = FileMetadata::new(&file_path).unwrap();

        metadata.extract_basic_info().unwrap();
        metadata.calculate_hashes().await.unwrap();

        assert!(metadata.hashes.is_some());
        let hashes = metadata.hashes.unwrap();

        // Verify the hashes are calculated (exact values depend on hash implementation)
        assert!(!hashes.md5.is_empty());
        assert!(!hashes.sha256.is_empty());
        assert!(!hashes.sha512.is_empty());
        assert!(!hashes.blake3.is_empty());
    }

    #[test]
    fn test_file_timestamps() {
        let (_temp_dir, file_path) = create_test_file(b"test").unwrap();
        let mut metadata = FileMetadata::new(&file_path).unwrap();
        metadata.extract_basic_info().unwrap();

        // All files should have at least modified and accessed times
        assert!(metadata.modified.is_some());
        assert!(metadata.accessed.is_some());

        // Verify timestamps are recent (within last minute)
        let now = Timestamp::now();
        if let Some(modified) = metadata.modified {
            let diff = now.duration_since(modified);
            assert!(diff.as_secs() < 60 && diff.as_secs() >= 0);
        }
    }

    #[test]
    #[cfg(unix)]
    fn test_symlink_handling() {
        let temp_dir = TempDir::new().unwrap();
        let target_path = temp_dir.path().join("target");
        let symlink_path = temp_dir.path().join("symlink");

        // Create target file
        File::create(&target_path)
            .unwrap()
            .write_all(b"target content")
            .unwrap();

        // Create symlink
        std::os::unix::fs::symlink(&target_path, &symlink_path).unwrap();

        let mut metadata = FileMetadata::new(&symlink_path).unwrap();
        let result = metadata.extract_basic_info();

        // Should successfully read through the symlink
        assert!(result.is_ok());
        assert_eq!(metadata.file_size, 14); // "target content"
    }

    #[test]
    fn mime_type_of_returns_only_listed_types_and_matches_the_file_check() {
        let heads: [&[u8]; 8] = [
            b"",
            b"\x7FELF\x02\x01\x01",
            b"MZ",
            b"#!/bin/sh\n",
            b"%PDF-1.7",
            b"PK\x03\x04",
            b"\xCA\xFE\xBA\xBE\x00\x00\x00\x34",
            b"plain text",
        ];
        for head in heads {
            let mime = mime_type_of(head);
            assert!(MIME_TYPES.contains(&mime), "{mime}");
            let (_dir, path) = create_test_file(head).unwrap();
            let mut metadata = FileMetadata::new(&path).unwrap();
            metadata.extract_basic_info().unwrap();
            assert_eq!(metadata.mime_type.as_deref(), Some(mime), "{head:?}");
        }
        assert_eq!(mime_type_of(b"\x7FELF"), "application/x-elf");
        assert_eq!(mime_type_of(b""), "application/octet-stream");
    }

    /// Every branch of the legacy matcher, pinned to the type it returned.
    #[test]
    fn mime_type_of_keeps_every_legacy_answer() {
        let cases: [(&[u8], &str); 17] = [
            (b"\x7FELF", "application/x-elf"),
            (b"MZ\x90\x00", "application/x-dosexec"),
            // Java class (major version 52) versus universal Mach-O (2 slices).
            (b"\xCA\xFE\xBA\xBE\x00\x00\x00\x34", "application/java-vm"),
            (
                b"\xCA\xFE\xBA\xBE\x00\x00\x00\x02",
                "application/x-mach-binary",
            ),
            (
                b"\xCA\xFE\xBA\xBF\x00\x00\x00\x02",
                "application/x-mach-binary",
            ),
            (b"\xFE\xED\xFA\xCE", "application/x-mach-binary"),
            (b"\xCF\xFA\xED\xFE", "application/x-mach-binary"),
            (b"\xCE\xFA\xED\xFE", "application/x-mach-binary"),
            (b"#!/usr/bin/env python3", "text/x-shellscript"),
            (b"\x89PNG\r\n\x1a\n", "image/png"),
            (b"\xFF\xD8\xFF\xE0", "image/jpeg"),
            (b"GIF89a", "image/gif"),
            (b"PK\x03\x04", "application/zip"),
            (b"\x1F\x8B\x08", "application/gzip"),
            (b"BZh9", "application/x-bzip2"),
            (b"%PDF-1.4", "application/pdf"),
            (b"#!", "application/octet-stream"),
        ];
        for (head, expected) in cases {
            assert_eq!(mime_type_of(head), expected, "{head:?}");
        }
    }
}
