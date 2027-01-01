//go:build windows

package report

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

const (
	sddlRevision1             = 1
	seFileObject              = 1
	daclSecurityInformation   = 0x00000004
	protectedDaclSecurityInfo = 0x80000000
	moveFileReplaceExisting   = 0x00000001
	moveFileWriteThrough      = 0x00000008
)

var (
	modAdvapi32 = syscall.NewLazyDLL("advapi32.dll")
	modKernel32 = syscall.NewLazyDLL("kernel32.dll")

	procConvertStringSDToSDW = modAdvapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procConvertSDToStringSDW = modAdvapi32.NewProc("ConvertSecurityDescriptorToStringSecurityDescriptorW")
	procGetSecurityDescDacl  = modAdvapi32.NewProc("GetSecurityDescriptorDacl")
	procGetAce               = modAdvapi32.NewProc("GetAce")
	procSetNamedSecurityInfo = modAdvapi32.NewProc("SetNamedSecurityInfoW")
	procGetNamedSecurityInfo = modAdvapi32.NewProc("GetNamedSecurityInfoW")
	procMoveFileExW          = modKernel32.NewProc("MoveFileExW")
)

func currentUserSIDString() (string, error) {
	proc, err := syscall.GetCurrentProcess()
	if err != nil {
		return "", fmt.Errorf("get current process: %w", err)
	}
	var tok syscall.Token
	if err := syscall.OpenProcessToken(proc, syscall.TOKEN_QUERY, &tok); err != nil {
		return "", fmt.Errorf("open process token: %w", err)
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("get token user: %w", err)
	}
	sidStr, err := tu.User.Sid.String()
	if err != nil {
		return "", fmt.Errorf("format user SID: %w", err)
	}
	return sidStr, nil
}

func applyProtectedSDDL(path, sddl string) error {
	sddlPtr, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return err
	}

	var sd uintptr
	r1, _, callErr := procConvertStringSDToSDW.Call(
		uintptr(unsafe.Pointer(sddlPtr)),
		uintptr(sddlRevision1),
		uintptr(unsafe.Pointer(&sd)),
		0,
	)
	if r1 == 0 || sd == 0 {
		return fmt.Errorf("ConvertStringSecurityDescriptorToSecurityDescriptorW: %w", callErr)
	}
	defer syscall.LocalFree(syscall.Handle(sd))

	var daclPresent int32
	var dacl uintptr
	var daclDefaulted int32
	r1, _, callErr = procGetSecurityDescDacl.Call(
		sd,
		uintptr(unsafe.Pointer(&daclPresent)),
		uintptr(unsafe.Pointer(&dacl)),
		uintptr(unsafe.Pointer(&daclDefaulted)),
	)
	if r1 == 0 || daclPresent == 0 || dacl == 0 {
		return fmt.Errorf("GetSecurityDescriptorDacl: %w", callErr)
	}

	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	secInfo := uintptr(daclSecurityInformation | protectedDaclSecurityInfo)
	ret, _, _ := procSetNamedSecurityInfo.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(seFileObject),
		secInfo,
		0,
		0,
		dacl,
		0,
	)
	if ret != 0 {
		return fmt.Errorf("SetNamedSecurityInfoW(%s): %w", path, syscall.Errno(ret))
	}
	return nil
}

// applyOwnerOnlyACL replaces the file's DACL with a protected DACL granting
// FILE_ALL_ACCESS (FA) exclusively to the current Windows user SID and blocking
// inherited ACEs from parent directories.
func applyOwnerOnlyACL(path string) error {
	sidStr, err := currentUserSIDString()
	if err != nil {
		return err
	}
	return applyProtectedSDDL(path, fmt.Sprintf("D:P(A;;FA;;;%s)", sidStr))
}

func moveFileReplace(src, dst string) error {
	srcPtr, err := syscall.UTF16PtrFromString(src)
	if err != nil {
		return err
	}
	dstPtr, err := syscall.UTF16PtrFromString(dst)
	if err != nil {
		return err
	}
	r1, _, callErr := procMoveFileExW.Call(
		uintptr(unsafe.Pointer(srcPtr)),
		uintptr(unsafe.Pointer(dstPtr)),
		uintptr(moveFileReplaceExisting|moveFileWriteThrough),
	)
	if r1 == 0 {
		return fmt.Errorf("MoveFileExW: %w", callErr)
	}
	return nil
}

// writePrivateFile atomically writes data to path on Windows with a protected
// owner-only DACL (D:P(A;;FA;;;<current-user-SID>)), applied to the temp file
// before writing data and re-enforced after atomic replacement.
func writePrivateFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".elsewhere-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	// Enforce owner-only protected DACL before writing report bytes to disk.
	if err := applyOwnerOnlyACL(tmpPath); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := moveFileReplace(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return applyOwnerOnlyACL(path)
}

// VerifyPrivateFilePermissions queries the native Windows DACL on path using
// the OS-reported SDDL buffer length and semantically validates that the DACL
// is protected and grants FILE_ALL_ACCESS exclusively to the current user SID.
// Any API error fails closed (never reports the file as verified private).
func VerifyPrivateFilePermissions(path string) error {
	if _, err := os.Stat(path); err != nil {
		return err
	}
	sidStr, err := currentUserSIDString()
	if err != nil {
		return err
	}
	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	var sd uintptr
	ret, _, _ := procGetNamedSecurityInfo.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(seFileObject),
		uintptr(daclSecurityInformation),
		0,
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&sd)),
	)
	if ret != 0 || sd == 0 {
		if ret != 0 {
			return fmt.Errorf("GetNamedSecurityInfoW(%s): %w", path, syscall.Errno(ret))
		}
		return fmt.Errorf("GetNamedSecurityInfoW(%s): returned nil security descriptor", path)
	}
	defer syscall.LocalFree(syscall.Handle(sd))

	var strPtr *uint16
	var strLen uint32
	r1, _, callErr := procConvertSDToStringSDW.Call(
		sd,
		uintptr(sddlRevision1),
		uintptr(daclSecurityInformation),
		uintptr(unsafe.Pointer(&strPtr)),
		uintptr(unsafe.Pointer(&strLen)),
	)
	if r1 == 0 || strPtr == nil || strLen == 0 {
		return fmt.Errorf("ConvertSecurityDescriptorToStringSecurityDescriptorW: %w", callErr)
	}
	defer syscall.LocalFree(syscall.Handle(uintptr(unsafe.Pointer(strPtr))))

	utf16Buf := unsafe.Slice(strPtr, int(strLen))
	sddl := syscall.UTF16ToString(utf16Buf)
	if _, err := parseOwnerOnlySDDL(sddl); err != nil {
		return err
	}
	// SDDL may serialize a real user SID as a well-known alias. Read the
	// actual trustee from the verified single ACE rather than guessing aliases.
	var daclPresent int32
	var dacl uintptr
	var daclDefaulted int32
	r1, _, callErr = procGetSecurityDescDacl.Call(sd,
		uintptr(unsafe.Pointer(&daclPresent)), uintptr(unsafe.Pointer(&dacl)),
		uintptr(unsafe.Pointer(&daclDefaulted)))
	if r1 == 0 || daclPresent == 0 || dacl == 0 {
		return fmt.Errorf("GetSecurityDescriptorDacl: %w", callErr)
	}
	var ace unsafe.Pointer
	r1, _, callErr = procGetAce.Call(dacl, 0, uintptr(unsafe.Pointer(&ace)))
	if r1 == 0 || ace == nil {
		return fmt.Errorf("GetAce: %w", callErr)
	}
	// ACCESS_ALLOWED_ACE header, access mask and the start of the inline SID.
	type allowedACE struct {
		Type     uint8
		Flags    uint8
		Size     uint16
		Mask     uint32
		SidStart uint32
	}
	a := (*allowedACE)(ace)
	if a.Type != 0 || a.Flags != 0 || a.Mask != 0x1f01ff || a.Size < 16 {
		return fmt.Errorf("unexpected native owner ACE")
	}
	actualSID, err := (*syscall.SID)(unsafe.Pointer(&a.SidStart)).String()
	if err != nil {
		return fmt.Errorf("read native owner SID: %w", err)
	}
	if actualSID != sidStr {
		return fmt.Errorf("Windows ACE grants access to %q, expected current user SID %q", actualSID, sidStr)
	}
	return nil
}

// seedPermissiveFileForTest creates a file on Windows with a genuinely permissive
// DACL granting Everyone (WD) full access alongside the owner, for negative-control
// and replacement-hardening privacy tests.
func seedPermissiveFileForTest(path string, data []byte) error {
	if err := os.WriteFile(path, data, 0644); err != nil {
		return err
	}
	sidStr, err := currentUserSIDString()
	if err != nil {
		return err
	}
	return applyProtectedSDDL(path, fmt.Sprintf("D:P(A;;FA;;;WD)(A;;FA;;;%s)", sidStr))
}
