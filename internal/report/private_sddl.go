package report

import (
	"fmt"
	"strings"
)

// parseOwnerOnlySDDL validates the structure of a Windows SDDL DACL string
// returned by ConvertSecurityDescriptorToStringSecurityDescriptorW.
// It requires:
//   - a protected DACL ("D:" prefix with "P" flag blocking parent inheritance)
//   - exactly one ACE with balanced parentheses and no trailing garbage
//   - ACE type "A" (ACCESS_ALLOWED)
//   - empty ACE flags (no "ID" inherited flag or propagation flags)
//   - exact FILE_ALL_ACCESS rights ("FA" or canonical hex "0x1f01ff")
//   - empty object_guid and inherit_object_guid
//   - a nonempty trustee; the caller verifies the actual SID identity
func parseOwnerOnlySDDL(sddl string) (string, error) {
	if !strings.HasPrefix(sddl, "D:") {
		return "", fmt.Errorf("Windows security descriptor %q missing DACL prefix D:", sddl)
	}
	rest := sddl[2:]
	openIdx := strings.IndexByte(rest, '(')
	if openIdx < 0 {
		return "", fmt.Errorf("Windows DACL %q has no ACE entries", sddl)
	}
	daclFlags := rest[:openIdx]
	if !strings.Contains(daclFlags, "P") {
		return "", fmt.Errorf("Windows DACL %q is not protected against inheritance (missing P flag)", sddl)
	}
	acePart := rest[openIdx:]
	if !strings.HasPrefix(acePart, "(") || !strings.HasSuffix(acePart, ")") {
		return "", fmt.Errorf("Windows DACL %q has malformed ACE syntax", sddl)
	}
	// Require strictly one ACE: no additional '(' or ')' inside the single ACE.
	inner := acePart[1 : len(acePart)-1]
	if strings.ContainsAny(inner, "()") {
		return "", fmt.Errorf("Windows DACL %q contains multiple or nested ACEs; expected strictly one owner ACE", sddl)
	}

	fields := strings.Split(inner, ";")
	if len(fields) != 6 {
		return "", fmt.Errorf("Windows ACE %q has %d fields, expected 6", acePart, len(fields))
	}
	aceType, aceFlags, rights, objGUID, inheritObjGUID, acctSID := fields[0], fields[1], fields[2], fields[3], fields[4], fields[5]
	if aceType != "A" {
		return "", fmt.Errorf("Windows ACE %q has type %q, expected A (allow)", acePart, aceType)
	}
	if aceFlags != "" {
		return "", fmt.Errorf("Windows ACE %q has non-empty flags %q (inherited or propagation flags forbidden)", acePart, aceFlags)
	}
	if rights != "FA" && !strings.EqualFold(rights, "0x1f01ff") {
		return "", fmt.Errorf("Windows ACE %q has rights %q, expected FA (FILE_ALL_ACCESS)", acePart, rights)
	}
	if objGUID != "" || inheritObjGUID != "" {
		return "", fmt.Errorf("Windows ACE %q has unexpected object GUIDs (%q, %q)", acePart, objGUID, inheritObjGUID)
	}
	if acctSID == "" {
		return "", fmt.Errorf("Windows ACE has empty trustee")
	}
	return acctSID, nil
}

func parseAndVerifyOwnerOnlySDDL(sddl, wantSID string) error {
	acct, err := parseOwnerOnlySDDL(sddl)
	if err != nil {
		return err
	}
	if wantSID == "" || acct != wantSID {
		return fmt.Errorf("Windows ACE grants access to %q, expected current user SID %q", acct, wantSID)
	}
	return nil
}
