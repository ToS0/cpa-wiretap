// Two Go runtimes in one process, on an Intel Mac.
//
// A Go runtime finds the goroutine it is running in a thread-local slot. On
// darwin/amd64 that slot has a fixed address, %gs:0x30, the same for every Go
// runtime (golang/go#23617). The proxy is one Go runtime and this library is
// another, so without help each would take the goroutine of the other for its own
// and crash at the first call. Every other platform gives each its own slot.
//
// This file stands on the border. It remembers, per thread, what each of the two
// left in the slot, and puts the right one there whenever a call crosses: from the
// host into the plugin, and from the plugin back into the host, for host.log and
// for freeing the host's buffers. A side that was never on a thread finds the slot
// empty there, which is what a Go runtime expects on a thread it does not know.

#include "_cgo_export.h"

typedef struct {
	void* host;
	void* plugin;
} slots;

static _Thread_local slots saved;

static inline void* slot_get(void) {
	void* g;
	__asm__ volatile("movq %%gs:0x30, %0" : "=r"(g) : : "memory");
	return g;
}

static inline void slot_set(void* g) {
	__asm__ volatile("movq %0, %%gs:0x30" : : "r"(g) : "memory");
}

// Host to plugin. to_plugin returns what from_plugin has to put back.
static void* to_plugin(void) {
	void* host = slot_get();
	saved.host = host;
	slot_set(saved.plugin);
	return host;
}

static void from_plugin(void* host) {
	saved.plugin = slot_get();
	slot_set(host);
}

// Plugin to host, the same with the sides exchanged. The thread may be one the
// plugin's runtime started, which the host has never seen.
static void* to_host(void) {
	void* plugin = slot_get();
	saved.plugin = plugin;
	slot_set(saved.host);
	return plugin;
}

static void from_host(void* plugin) {
	saved.host = slot_get();
	slot_set(plugin);
}

static int plugin_call(char* method, uint8_t* request, size_t len, cliproxy_buffer* response) {
	void* host = to_plugin();
	int rc = WiretapPluginCall(method, request, len, response);
	from_plugin(host);
	return rc;
}

static void plugin_free(void* ptr, size_t len) {
	void* host = to_plugin();
	WiretapPluginFree(ptr, len);
	from_plugin(host);
}

static void plugin_shutdown(void) {
	void* host = to_plugin();
	WiretapPluginShutdown();
	from_plugin(host);
}

// What the plugin gets in place of the host's own table. The host initialises a
// library once, before any other call.
static cliproxy_host_call_fn host_call_fn;
static cliproxy_host_free_fn host_free_fn;
static cliproxy_host_api host_api;

static int host_call(void* ctx, const char* method, const uint8_t* request, size_t len, cliproxy_buffer* response) {
	void* plugin = to_host();
	int rc = host_call_fn(ctx, method, request, len, response);
	from_host(plugin);
	return rc;
}

static void host_free(void* ptr, size_t len) {
	void* plugin = to_host();
	host_free_fn(ptr, len);
	from_host(plugin);
}

__attribute__((visibility("default")))
int cliproxy_plugin_init(cliproxy_host_api* host, cliproxy_plugin_api* plugin) {
	if (host == NULL || plugin == NULL) {
		return 1;
	}
	host_api = *host;
	host_call_fn = host->call;
	host_free_fn = host->free_buffer;
	if (host_call_fn != NULL) {
		host_api.call = host_call;
	}
	if (host_free_fn != NULL) {
		host_api.free_buffer = host_free;
	}

	void* g = to_plugin();
	int rc = WiretapPluginInit(&host_api, plugin);
	from_plugin(g);
	if (rc == 0) {
		plugin->call = plugin_call;
		plugin->free_buffer = plugin_free;
		plugin->shutdown = plugin_shutdown;
	}
	return rc;
}
