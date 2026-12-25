package main

/*
#include "plugin_abi.h"
*/
import "C"

// On darwin/amd64 the host enters through bridge_darwin_amd64.c, which calls
// this function in place of the entry point.
//
//export WiretapPluginInit
func WiretapPluginInit(host *C.cliproxy_host_api, plugin *C.cliproxy_plugin_api) C.int {
	return initPlugin(host, plugin)
}
