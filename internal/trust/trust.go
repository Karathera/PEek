// Package trust asks Windows whether a file's signature is valid. It works
// offline, so it does not learn about certificates revoked since signing.
package trust

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode"
	"unsafe"
)

type Status string

const (
	Valid     Status = "valid"
	Unsigned  Status = "unsigned"
	Tampered  Status = "tampered"
	Untrusted Status = "untrusted"
	Unknown   Status = "unknown" // Windows could not complete the check
)

type Result struct {
	Status  Status `json:"status"`
	Signer  string `json:"signer,omitempty"`  // only a claim unless Status is Valid
	Catalog bool   `json:"catalog,omitempty"` // signed through a Windows catalog file
	Detail  string `json:"detail,omitempty"`
}

var (
	wintrust = systemDLL("wintrust.dll")
	crypt32  = systemDLL("crypt32.dll")

	winVerifyTrust     = wintrust.NewProc("WinVerifyTrust")
	provDataFromState  = wintrust.NewProc("WTHelperProvDataFromStateData")
	provSignerFrom     = wintrust.NewProc("WTHelperGetProvSignerFromChain")
	provCertFrom       = wintrust.NewProc("WTHelperGetProvCertFromChain")
	catAcquireContext  = wintrust.NewProc("CryptCATAdminAcquireContext2")
	catReleaseContext  = wintrust.NewProc("CryptCATAdminReleaseContext")
	catHashFile        = wintrust.NewProc("CryptCATAdminCalcHashFromFileHandle2")
	catFindByHash      = wintrust.NewProc("CryptCATAdminEnumCatalogFromHash")
	catReleaseCatalog  = wintrust.NewProc("CryptCATAdminReleaseCatalogContext")
	catInfoFromContext = wintrust.NewProc("CryptCATCatalogInfoFromContext")
	certGetNameString  = crypt32.NewProc("CertGetNameStringW")
)

// systemDLL loads only from System32. Without this, a DLL planted beside
// peek.exe, for example in a downloads folder, could be loaded instead.
func systemDLL(name string) *syscall.LazyDLL {
	kernel32 := syscall.NewLazyDLL("kernel32.dll") // always already loaded
	const searchSystem32 = 0x800
	kernel32.NewProc("SetDefaultDllDirectories").Call(searchSystem32)
	var buf [syscall.MAX_PATH]uint16
	n, _, _ := kernel32.NewProc("GetSystemDirectoryW").Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 || int(n) >= len(buf) {
		panic("cannot find the Windows system folder")
	}
	return syscall.NewLazyDLL(filepath.Join(syscall.UTF16ToString(buf[:n]), name))
}

// WINTRUST_ACTION_GENERIC_VERIFY_V2
var genericVerify = syscall.GUID{Data1: 0x00aac56b, Data2: 0xcd44, Data3: 0x11d0,
	Data4: [8]byte{0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee}}

type wintrustData struct { // WINTRUST_DATA
	size             uint32
	policyCallback   uintptr
	sipClient        uintptr
	uiChoice         uint32
	revocationChecks uint32
	unionChoice      uint32
	subject          unsafe.Pointer
	stateAction      uint32
	state            uintptr
	urlReference     *uint16
	provFlags        uint32
	uiContext        uint32
	signatureOptions uintptr
}

type fileInfo struct { // WINTRUST_FILE_INFO
	size         uint32
	path         *uint16
	file         uintptr
	knownSubject *syscall.GUID
}

type catalogInfo struct { // WINTRUST_CATALOG_INFO
	size           uint32
	catalogVersion uint32
	catalogPath    *uint16
	memberTag      *uint16
	memberPath     *uint16
	memberFile     uintptr
	hash           *byte
	hashSize       uint32
	catalogContext uintptr
	catalogAdmin   uintptr
}

const (
	uiNone                = 2
	subjectFile           = 1
	subjectCatalog        = 2
	stateVerify           = 1
	stateClose            = 2
	flagNoRevocation      = 0x10
	flagCacheOnly         = 0x1000 // never touch the network
	flagNoMD2MD4          = 0x2000
	errProviderUnknown    = 0x800B0001
	errSubjectFormUnknown = 0x800B0003
	errNoSignature        = 0x800B0100
	errBadDigest          = 0x80096010
)

var untrustedReasons = map[uint32]string{
	0x800B0004: "Windows does not trust this file",
	0x800B0101: "the certificate has expired",
	0x800B0109: "the certificate does not lead to a trusted authority",
	0x800B010A: "the certificate chain is incomplete",
	0x800B010C: "the certificate was revoked",
	0x800B0110: "the certificate is not meant for signing programs",
	0x800B0111: "the certificate is explicitly blocked on this PC",
	0x80092026: "the signature uses a method this PC does not allow",
	0x80096004: "the certificate's own signature is not valid",
	0x80096005: "the timestamp is not valid",
}

// Verify checks a file's own signature, then Windows' catalogs, which is how
// most files that ship with Windows are signed.
func Verify(f *os.File) Result {
	abs, err := filepath.Abs(f.Name())
	if err != nil {
		return Result{Status: Unknown, Detail: err.Error()}
	}
	path, err := syscall.UTF16PtrFromString(abs)
	if err != nil {
		return Result{Status: Unknown, Detail: err.Error()}
	}
	info := &fileInfo{path: path, file: f.Fd()}
	info.size = uint32(unsafe.Sizeof(*info))
	code, signer := check(subjectFile, unsafe.Pointer(info))
	switch code {
	case errNoSignature, errSubjectFormUnknown, errProviderUnknown:
		return verifyCatalog(f, path)
	}
	return result(code, signer)
}

func result(code uint32, signer string) Result {
	if code == 0 {
		return Result{Status: Valid, Signer: signer}
	}
	if code == errBadDigest {
		return Result{Status: Tampered, Signer: signer, Detail: "the contents do not match the signature"}
	}
	if why, ok := untrustedReasons[code]; ok {
		return Result{Status: Untrusted, Signer: signer, Detail: why}
	}
	return Result{Status: Unknown, Signer: signer, Detail: fmt.Sprintf("Windows error 0x%08X", code)}
}

func check(kind uint32, subject unsafe.Pointer) (code uint32, signer string) {
	d := &wintrustData{uiChoice: uiNone, unionChoice: kind, subject: subject, stateAction: stateVerify,
		provFlags: flagNoRevocation | flagCacheOnly | flagNoMD2MD4}
	d.size = uint32(unsafe.Sizeof(*d))
	const noWindow = ^uintptr(0)
	call := func() uint32 {
		r, _, _ := winVerifyTrust.Call(noWindow, uintptr(unsafe.Pointer(&genericVerify)), uintptr(unsafe.Pointer(d)))
		return uint32(r)
	}
	code = call()
	signer = signerName(d.state)
	d.stateAction = stateClose
	call()
	return code, signer
}

func signerName(state uintptr) string {
	if state == 0 {
		return ""
	}
	prov, _, _ := provDataFromState.Call(state)
	if prov == 0 {
		return ""
	}
	sgnr, _, _ := provSignerFrom.Call(prov, 0, 0, 0)
	if sgnr == 0 {
		return ""
	}
	cert, _, _ := provCertFrom.Call(sgnr, 0)
	if cert == 0 {
		return ""
	}
	// cert points to Windows' own memory, laid out as {size uint32; context *CERT_CONTEXT}.
	context := (*struct {
		size    uint32
		context uintptr
	})(*(*unsafe.Pointer)(unsafe.Pointer(&cert))).context
	const simpleDisplayName = 4
	var buf [256]uint16
	n, _, _ := certGetNameString.Call(context, simpleDisplayName, 0, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n <= 1 {
		return ""
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, syscall.UTF16ToString(buf[:]))
}

func verifyCatalog(f *os.File, path *uint16) Result {
	unsigned := Result{Status: Unsigned}
	algorithm, _ := syscall.UTF16PtrFromString("SHA256")
	var admin uintptr
	if ok, _, err := catAcquireContext.Call(uintptr(unsafe.Pointer(&admin)), 0, uintptr(unsafe.Pointer(algorithm)), 0, 0); ok == 0 {
		return Result{Status: Unknown, Detail: err.Error()}
	}
	defer catReleaseContext.Call(admin, 0)

	hash := make([]byte, 64)
	size := uint32(len(hash))
	if ok, _, _ := catHashFile.Call(admin, f.Fd(), uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&hash[0])), 0); ok == 0 {
		return unsigned // Windows cannot hash a badly damaged program this way
	}
	hash = hash[:size]
	catalog, _, _ := catFindByHash.Call(admin, uintptr(unsafe.Pointer(&hash[0])), uintptr(size), 0, 0)
	if catalog == 0 {
		return unsigned
	}
	defer catReleaseCatalog.Call(admin, catalog, 0)

	var found struct { // CATALOG_INFO
		size uint32
		path [syscall.MAX_PATH]uint16
	}
	found.size = uint32(unsafe.Sizeof(found))
	if ok, _, err := catInfoFromContext.Call(catalog, uintptr(unsafe.Pointer(&found)), 0); ok == 0 {
		return Result{Status: Unknown, Detail: err.Error()}
	}
	tag, _ := syscall.UTF16PtrFromString(strings.ToUpper(hex.EncodeToString(hash)))
	info := &catalogInfo{catalogPath: &found.path[0], memberTag: tag, memberPath: path, memberFile: f.Fd(),
		hash: &hash[0], hashSize: size, catalogAdmin: admin}
	info.size = uint32(unsafe.Sizeof(*info))
	r := result(check(subjectCatalog, unsafe.Pointer(info)))
	r.Catalog = true
	return r
}
