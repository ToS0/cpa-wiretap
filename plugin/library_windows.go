package main

import (
	"syscall"
	"unsafe"
)

var (
	kernel32           = syscall.NewLazyDLL("kernel32.dll")
	getModuleHandleEx  = kernel32.NewProc("GetModuleHandleExW")
	getModuleFileNameW = kernel32.NewProc("GetModuleFileNameW")
)

// libraryPath is the file this library was loaded from, or "".
func libraryPath() string {
	// GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | …_UNCHANGED_REFCOUNT
	const byAddress = 0x4 | 0x2
	var module uintptr
	if ok, _, _ := getModuleHandleEx.Call(byAddress, uintptr(symbolInLibrary()), uintptr(unsafe.Pointer(&module))); ok == 0 {
		return ""
	}
	name := make([]uint16, 32768)
	n, _, _ := getModuleFileNameW.Call(module, uintptr(unsafe.Pointer(&name[0])), uintptr(len(name)))
	if n == 0 || int(n) >= len(name) {
		return ""
	}
	return syscall.UTF16ToString(name[:n])
}
