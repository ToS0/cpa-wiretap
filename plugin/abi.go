// Command plugin is the wiretap plugin for CLIProxyAPI, built as a c-shared
// library. This file is the C ABI: the init export, the call dispatcher, the
// free and shutdown exports and the host.log callback. Everything else lives
// in internal/tap.
//
// The plugin never changes traffic and never returns an error from a hook:
// the host forwards the original body when a request hook fails, but a
// failing response hook would show up as a warning in every request. Every
// hook therefore answers with the empty result, and every export recovers
// from a panic, because the library runs inside the proxy process.
package main

/*
#include <stdint.h>
#include <stdlib.h>

typedef struct {
	void* ptr;
	size_t len;
} cliproxy_buffer;

typedef int (*cliproxy_host_call_fn)(void*, const char*, const uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_host_free_fn)(void*, size_t);

typedef struct {
	uint32_t abi_version;
	void* host_ctx;
	cliproxy_host_call_fn call;
	cliproxy_host_free_fn free_buffer;
} cliproxy_host_api;

typedef int (*cliproxy_plugin_call_fn)(char*, uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_plugin_free_fn)(void*, size_t);
typedef void (*cliproxy_plugin_shutdown_fn)(void);

typedef struct {
	uint32_t abi_version;
	cliproxy_plugin_call_fn call;
	cliproxy_plugin_free_fn free_buffer;
	cliproxy_plugin_shutdown_fn shutdown;
} cliproxy_plugin_api;

extern int WiretapPluginCall(char*, uint8_t*, size_t, cliproxy_buffer*);
extern void WiretapPluginFree(void*, size_t);
extern void WiretapPluginShutdown(void);

static int wiretap_call_host(cliproxy_host_api* api, const char* method, const uint8_t* request, size_t request_len, cliproxy_buffer* response) {
	return api->call(api->host_ctx, method, request, request_len, response);
}

static void wiretap_free_host_buffer(cliproxy_host_api* api, void* ptr, size_t len) {
	api->free_buffer(ptr, len);
}
*/
import "C"

import (
	"encoding/json"
	"sync"
	"unsafe"

	"github.com/ToS0/cpa-wiretap/internal/hostapi"
)

// pluginVersion is set at build time with -ldflags "-X main.pluginVersion=…".
var pluginVersion = "dev"

const maxCGoBytes = C.size_t(1<<31 - 1)

var host struct {
	sync.RWMutex
	api *C.cliproxy_host_api
}

// emptyOK answers every hook: an OK envelope with an empty result, which the
// host decodes into the zero response of any hook, meaning "no change".
var emptyOK = []byte(`{"ok":true,"result":{}}`)

func main() {}

// symbolInLibrary is an address inside this library, for libraryPath.
func symbolInLibrary() unsafe.Pointer { return unsafe.Pointer(C.WiretapPluginCall) }

//export cliproxy_plugin_init
func cliproxy_plugin_init(hostAPI *C.cliproxy_host_api, plugin *C.cliproxy_plugin_api) (rc C.int) {
	defer func() {
		if recover() != nil {
			rc = 1
		}
	}()
	if hostAPI == nil || plugin == nil {
		return 1
	}
	host.Lock()
	host.api = hostAPI
	host.Unlock()
	plugin.abi_version = C.uint32_t(hostapi.ABIVersion)
	plugin.call = C.cliproxy_plugin_call_fn(C.WiretapPluginCall)
	plugin.free_buffer = C.cliproxy_plugin_free_fn(C.WiretapPluginFree)
	plugin.shutdown = C.cliproxy_plugin_shutdown_fn(C.WiretapPluginShutdown)
	return 0
}

//export WiretapPluginCall
func WiretapPluginCall(method *C.char, request *C.uint8_t, requestLen C.size_t, response *C.cliproxy_buffer) (rc C.int) {
	if response != nil {
		response.ptr = nil
		response.len = 0
	}
	defer func() {
		if recover() != nil {
			writeResponse(response, emptyOK)
			rc = 0
		}
	}()
	if method == nil {
		writeResponse(response, errorEnvelope("invalid_method", "method is required"))
		return 0
	}
	name := C.GoString(method)
	var payload []byte
	if request != nil && requestLen > 0 && requestLen <= maxCGoBytes {
		payload = C.GoBytes(unsafe.Pointer(request), C.int(requestLen))
	}
	writeResponse(response, dispatch(name, payload))
	return 0
}

//export WiretapPluginFree
func WiretapPluginFree(ptr unsafe.Pointer, _ C.size_t) {
	if ptr != nil {
		C.free(ptr)
	}
}

//export WiretapPluginShutdown
func WiretapPluginShutdown() {
	defer func() { _ = recover() }()
	shutdown()
	host.Lock()
	host.api = nil
	host.Unlock()
}

// dispatch answers one call of the host. Registration and reconfiguration
// are answered synchronously; the hooks hand their payload to the handler
// and answer at once.
func dispatch(method string, payload []byte) []byte {
	switch method {
	case hostapi.MethodPluginRegister, hostapi.MethodPluginReconfigure:
		var req hostapi.LifecycleRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			return errorEnvelope("invalid_request", "register payload not readable")
		}
		reg, err := register(req.ConfigYAML)
		if err != nil {
			return errorEnvelope("invalid_config", err.Error())
		}
		return okEnvelope(reg)
	case hostapi.MethodPluginQuiesce, hostapi.MethodPluginShutdown:
		return emptyOK
	case hostapi.MethodRequestInterceptBefore,
		hostapi.MethodRequestInterceptAfter,
		hostapi.MethodResponseInterceptAfter,
		hostapi.MethodResponseInterceptStreamChunk,
		hostapi.MethodRequestComplete:
		accept(method, payload)
		return emptyOK
	default:
		return errorEnvelope("unknown_method", "unknown method: "+method)
	}
}

func okEnvelope(v any) []byte {
	raw, err := json.Marshal(v)
	if err != nil {
		return errorEnvelope("marshal", err.Error())
	}
	out, err := json.Marshal(hostapi.Envelope{OK: true, Result: raw})
	if err != nil {
		return errorEnvelope("marshal", err.Error())
	}
	return out
}

func errorEnvelope(code, message string) []byte {
	raw, _ := json.Marshal(hostapi.Envelope{Error: &hostapi.Error{Code: code, Message: message}})
	return raw
}

func writeResponse(response *C.cliproxy_buffer, raw []byte) {
	if response == nil || len(raw) == 0 {
		return
	}
	ptr := C.CBytes(raw)
	if ptr == nil {
		return
	}
	response.ptr = ptr
	response.len = C.size_t(len(raw))
}

// hostLog writes one line through the host's logger, so it carries the
// host's format and level. It reports whether the host took it.
func hostLog(level, message string, fields map[string]any) bool {
	host.RLock()
	api := host.api
	host.RUnlock()
	if api == nil || api.call == nil {
		return false
	}
	raw, err := json.Marshal(hostapi.HostLogRequest{Level: level, Message: message, Fields: fields})
	if err != nil {
		return false
	}
	method := C.CString(hostapi.MethodHostLog)
	defer C.free(unsafe.Pointer(method))
	request := C.CBytes(raw)
	defer C.free(request)
	var response C.cliproxy_buffer
	status := C.wiretap_call_host(api, method, (*C.uint8_t)(request), C.size_t(len(raw)), &response)
	if response.ptr != nil && api.free_buffer != nil {
		C.wiretap_free_host_buffer(api, response.ptr, response.len)
	}
	return status == 0
}
