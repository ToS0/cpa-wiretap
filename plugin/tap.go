package main

import (
	"sync"
	"time"

	"github.com/ToS0/cpa-wiretap/internal/hostapi"
	"github.com/ToS0/cpa-wiretap/internal/tap"
)

var plug struct {
	sync.Mutex
	tap  *tap.Tap
	last *tap.Config
}

func capabilities() hostapi.Registration {
	return hostapi.Registration{
		SchemaVersion: hostapi.SchemaVersion,
		Metadata:      hostapi.WiretapMetadata(pluginVersion),
		Capabilities: hostapi.Capabilities{
			RequestInterceptor:     true,
			RequestLifecyclePlugin: true,
			ResponseInterceptor:    true,
			StreamChunkInterceptor: true,
		},
	}
}

// register serves plugin.register and plugin.reconfigure. The host
// registers again on every configuration reload; a block that does not
// parse keeps the previous configuration in force, because the host drops
// a plugin whose reconfigure fails, and logs why.
func register(configYAML []byte) (hostapi.Registration, error) {
	cfg, err := tap.ParseConfig(configYAML)
	cfg.Resolve(defaultFile())
	plug.Lock()
	defer plug.Unlock()
	if err != nil {
		if plug.last == nil {
			return hostapi.Registration{}, err
		}
		hostLog("error", "wiretap rejected its new configuration, keeping the previous one", map[string]any{"error": err.Error()})
		return capabilities(), nil
	}
	if plug.tap == nil {
		plug.tap = tap.New(pluginVersion, func(level, message string, fields map[string]any) {
			hostLog(level, message, fields)
		})
	}
	switch changed := plug.tap.Configure(cfg); {
	case changed && cfg.Paused():
		hostLog("warn", "wiretap registered but records nothing: set priority in its configuration to a number above 0 and above that of a privacy plugin, for example 200", map[string]any{"version": pluginVersion})
	case changed:
		hostLog("info", "wiretap registered", map[string]any{
			"version":     pluginVersion,
			"file":        cfg.File,
			"thinking":    cfg.Thinking,
			"formats":     cfg.Formats,
			"max_size_mb": cfg.MaxSize >> 20,
			"max_files":   cfg.MaxFiles,
			"max_age_h":   int(cfg.MaxAge / time.Hour),
			"run":         plug.tap.Run(),
		})
	}
	plug.last = &cfg
	return capabilities(), nil
}

func accept(method string, payload []byte) {
	plug.Lock()
	t := plug.tap
	plug.Unlock()
	if t != nil {
		t.Accept(method, payload)
	}
}

func shutdown() {
	plug.Lock()
	t := plug.tap
	plug.tap, plug.last = nil, nil
	plug.Unlock()
	if t != nil {
		t.Close(3 * time.Second)
	}
}
