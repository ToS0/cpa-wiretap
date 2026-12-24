//go:build !windows

package main

/*
#cgo linux LDFLAGS: -ldl
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stddef.h>

static const char* wiretap_library(void* symbol) {
	Dl_info info;
	return dladdr(symbol, &info) != 0 ? info.dli_fname : NULL;
}
*/
import "C"

// libraryPath is the file this library was loaded from, or "".
func libraryPath() string {
	name := C.wiretap_library(symbolInLibrary())
	if name == nil {
		return ""
	}
	return C.GoString(name)
}
