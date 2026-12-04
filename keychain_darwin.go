//go:build darwin

package main

// The passphrase in the macOS login keychain (the file-based keychain, not
// the data protection one). The plugin creates the item itself, so the
// item's access list trusts this binary alone: any other program reading it
// (security, a script, an agent running as the user) gets the "wants to
// access your keychain" dialog instead of the secret. That does not stop a
// program running as the user from running the plugin, which unwraps for
// any caller.

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>

static CFStringRef sym_str(const char *s) {
	return CFStringCreateWithCString(NULL, s, kCFStringEncodingUTF8);
}

static OSStatus sym_read(const char *service, const char *account, CFDataRef *out) {
	CFStringRef s = sym_str(service), a = sym_str(account);
	const void *keys[] = {kSecClass, kSecAttrService, kSecAttrAccount, kSecReturnData, kSecMatchLimit};
	const void *vals[] = {kSecClassGenericPassword, s, a, kCFBooleanTrue, kSecMatchLimitOne};
	CFDictionaryRef q = CFDictionaryCreate(NULL, keys, vals, 5,
		&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	OSStatus st = SecItemCopyMatching(q, (CFTypeRef *)out);
	CFRelease(q); CFRelease(s); CFRelease(a);
	return st;
}

static OSStatus sym_add(const char *service, const char *account, const char *label,
                        const UInt8 *data, CFIndex len) {
	CFStringRef s = sym_str(service), a = sym_str(account), l = sym_str(label);
	CFDataRef d = CFDataCreate(NULL, data, len);
	const void *keys[] = {kSecClass, kSecAttrService, kSecAttrAccount, kSecAttrLabel, kSecValueData};
	const void *vals[] = {kSecClassGenericPassword, s, a, l, d};
	CFDictionaryRef q = CFDictionaryCreate(NULL, keys, vals, 5,
		&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	OSStatus st = SecItemAdd(q, NULL);
	CFRelease(q); CFRelease(d); CFRelease(s); CFRelease(a); CFRelease(l);
	return st;
}

static OSStatus sym_delete(const char *service, const char *account) {
	CFStringRef s = sym_str(service), a = sym_str(account);
	const void *keys[] = {kSecClass, kSecAttrService, kSecAttrAccount};
	const void *vals[] = {kSecClassGenericPassword, s, a};
	CFDictionaryRef q = CFDictionaryCreate(NULL, keys, vals, 3,
		&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	OSStatus st = SecItemDelete(q);
	CFRelease(q); CFRelease(s); CFRelease(a);
	return st;
}
*/
import "C"

import (
	"fmt"
	"unsafe"
)

// keychainAccount and keychainLabel name the item within its service (the
// service comes from keychainServiceEnv); the label is what the keychain
// dialog and Keychain Access show.
const (
	keychainAccount = "passphrase"
	keychainLabel   = "age-plugin-sym passphrase (sops key group C)"
)

// OSStatus values the plugin distinguishes (Security/SecBase.h).
const (
	errSecItemNotFound  = -25300
	errSecDuplicateItem = -25299
)

func keychainError(op string, st C.OSStatus) error {
	switch st {
	case errSecItemNotFound:
		return fmt.Errorf("keychain %s: no such item", op)
	case errSecDuplicateItem:
		return fmt.Errorf("keychain %s: the item exists already", op)
	}
	msg := C.SecCopyErrorMessageString(st, nil)
	if msg == 0 {
		return fmt.Errorf("keychain %s: OSStatus %d", op, int(st))
	}
	defer C.CFRelease(C.CFTypeRef(msg))
	buf := make([]byte, 256)
	C.CFStringGetCString(msg, (*C.char)(unsafe.Pointer(&buf[0])), C.CFIndex(len(buf)), C.kCFStringEncodingUTF8)
	return fmt.Errorf("keychain %s: %s (OSStatus %d)", op, C.GoString((*C.char)(unsafe.Pointer(&buf[0]))), int(st))
}

// keychainRead returns the item's data (the passphrase line).
func keychainRead(service string) ([]byte, error) {
	cs, ca := C.CString(service), C.CString(keychainAccount)
	defer C.free(unsafe.Pointer(cs))
	defer C.free(unsafe.Pointer(ca))
	var data C.CFDataRef
	if st := C.sym_read(cs, ca, &data); st != C.errSecSuccess {
		return nil, keychainError("read", st)
	}
	if data == 0 {
		// no data: the empty passphrase
		return []byte{}, nil
	}
	defer C.CFRelease(C.CFTypeRef(data))
	n := int(C.CFDataGetLength(data))
	out := make([]byte, n)
	// for empty data the pointer may be NULL, and unsafe.Slice(nil, 0) is nil
	copy(out, unsafe.Slice((*byte)(unsafe.Pointer(C.CFDataGetBytePtr(data))), n))
	return out, nil
}

// keychainStore creates the item; it refuses to replace an existing one.
// The empty passphrase is an item with empty data.
func keychainStore(service string, secret []byte) error {
	cs, ca, cl := C.CString(service), C.CString(keychainAccount), C.CString(keychainLabel)
	defer C.free(unsafe.Pointer(cs))
	defer C.free(unsafe.Pointer(ca))
	defer C.free(unsafe.Pointer(cl))
	// unsafe.SliceData, not &secret[0], which panics on an empty secret;
	// CFDataCreate copies len(secret) bytes, none for an empty one (and
	// accepts NULL then)
	data := (*C.UInt8)(unsafe.Pointer(unsafe.SliceData(secret)))
	if st := C.sym_add(cs, ca, cl, data, C.CFIndex(len(secret))); st != C.errSecSuccess {
		return keychainError("store", st)
	}
	return nil
}

// keychainDelete removes the item (tests only).
func keychainDelete(service string) error {
	cs, ca := C.CString(service), C.CString(keychainAccount)
	defer C.free(unsafe.Pointer(cs))
	defer C.free(unsafe.Pointer(ca))
	if st := C.sym_delete(cs, ca); st != C.errSecSuccess {
		return keychainError("delete", st)
	}
	return nil
}
