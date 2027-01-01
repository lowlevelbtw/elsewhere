package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestWritePrivateFile_CreateReplaceCleanupAndErrorHandling verifies native
// private report-file creation, negative-control rejection of genuinely
// permissive starting files, replacement hardening, temp-file cleanup, and
// error handling across Unix (0600) and Windows (protected owner-only DACL).
func TestWritePrivateFile_CreateReplaceCleanupAndErrorHandling(t *testing.T) {
	tmp := t.TempDir()

	// 1. Fresh creation enforces private permissions.
	p1 := filepath.Join(tmp, "fresh.json")
	if err := writePrivateFile(p1, []byte(`{"ok":true}`+"\n")); err != nil {
		t.Fatalf("writePrivateFile fresh failed: %v", err)
	}
	if err := VerifyPrivateFilePermissions(p1); err != nil {
		t.Fatalf("fresh file failed privacy check: %v", err)
	}

	// 2. Negative control: seed genuinely permissive starting permissions (0644 on Unix,
	//    Everyone/WD + owner DACL on Windows) and verify VerifyPrivateFilePermissions rejects it.
	p2 := filepath.Join(tmp, "replace.json")
	if err := seedPermissiveFileForTest(p2, []byte("old-public-content\n")); err != nil {
		t.Fatalf("seed permissive file: %v", err)
	}
	if err := VerifyPrivateFilePermissions(p2); err == nil {
		t.Fatalf("negative control failed: VerifyPrivateFilePermissions accepted genuinely permissive file %s", p2)
	}

	// 3. Replacement of the permissive file enforces private permissions and updates content.
	if err := writePrivateFile(p2, []byte("new-private-content\n")); err != nil {
		t.Fatalf("writePrivateFile replace failed: %v", err)
	}
	if err := VerifyPrivateFilePermissions(p2); err != nil {
		t.Fatalf("replaced file failed privacy check: %v", err)
	}
	got, err := os.ReadFile(p2)
	if err != nil || string(got) != "new-private-content\n" {
		t.Fatalf("replaced content mismatch: err=%v got=%q", err, string(got))
	}

	// 4. Negative control: non-existent file must fail verification (fail closed).
	if err := VerifyPrivateFilePermissions(filepath.Join(tmp, "nonexistent.json")); err == nil {
		t.Fatalf("VerifyPrivateFilePermissions must fail on missing file")
	}

	// 5. Error handling when target directory does not exist.
	missingDirTarget := filepath.Join(tmp, "does-not-exist", "report.json")
	if err := writePrivateFile(missingDirTarget, []byte("x")); err == nil {
		t.Fatalf("expected error writing to non-existent directory")
	}

	// 6. Error handling + temp-file cleanup when target path is an existing directory.
	targetDir := filepath.Join(tmp, "existing-dir")
	if err := os.Mkdir(targetDir, 0755); err != nil {
		t.Fatalf("mkdir targetDir: %v", err)
	}
	if err := writePrivateFile(targetDir, []byte("x")); err == nil {
		t.Fatalf("expected error replacing directory with file")
	}
	entries, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatalf("readdir tmp: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".elsewhere-tmp-") {
			t.Fatalf("stray temp file not cleaned up after error: %s", e.Name())
		}
	}
}

// TestParseAndVerifyOwnerOnlySDDL verifies semantic Windows SDDL validation
// (type, rights, identity, inheritance, and single-ACE enforcement) on all OSes.
func TestParseAndVerifyOwnerOnlySDDL(t *testing.T) {
	const sid = "S-1-5-21-3623811015-3361044348-30300820-1013"

	valid := []string{
		"D:P(A;;FA;;;" + sid + ")",
		"D:P(A;;0x1f01ff;;;" + sid + ")",
		"D:P(A;;0x1F01FF;;;" + sid + ")",
	}
	for _, s := range valid {
		if err := parseAndVerifyOwnerOnlySDDL(s, sid); err != nil {
			t.Fatalf("expected valid SDDL %q to pass, got: %v", s, err)
		}
	}

	invalid := []struct {
		name string
		sddl string
	}{
		{"missing_D_prefix", "O:SY"},
		{"unprotected_DACL_no_P", "D:(A;;FA;;;" + sid + ")"},
		{"inherited_ACE_ID_flag", "D:P(A;ID;FA;;;" + sid + ")"},
		{"extra_everyone_ACE", "D:P(A;;FA;;;" + sid + ")(A;;FR;;;WD)"},
		{"wrong_identity_everyone", "D:P(A;;FA;;;WD)"},
		{"wrong_identity_other_user", "D:P(A;;FA;;;S-1-5-21-999-999-999-1000)"},
		{"deny_ACE_type", "D:P(D;;FA;;;" + sid + ")"},
		{"weaker_rights_FR", "D:P(A;;FR;;;" + sid + ")"},
		{"object_guid_present", "D:P(A;;FA;1234;;" + sid + ")"},
		{"trailing_garbage", "D:P(A;;FA;;;" + sid + ")extra"},
		{"empty_DACL", "D:P"},
	}
	for _, tc := range invalid {
		if err := parseAndVerifyOwnerOnlySDDL(tc.sddl, sid); err == nil {
			t.Fatalf("negative control %s: expected SDDL %q to be rejected", tc.name, tc.sddl)
		}
	}
}
