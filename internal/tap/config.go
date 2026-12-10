// Package tap is the wiretap plugin without its C ABI: configuration,
// the bounded queue between the hooks and the writing goroutine, and the
// translation of hook payloads into wire events.
package tap

import (
	"fmt"
	"slices"
	"strconv"
	"time"
)

// Thinking modes.
const (
	ThinkingText   = "text"
	ThinkingLength = "length"
)

// Config is the plugin's block under plugins.configs.wiretap.
type Config struct {
	// File is the current wire log. A relative path resolves against the
	// host's working directory, not against the library, because the host
	// loads a shadow copy from a temporary directory.
	File string
	// MaxSize rotates the file before it grows beyond it.
	MaxSize int64
	// MaxFiles is the number of files kept, the current one included.
	MaxFiles int
	// MaxAge deletes rotated files whose last write is older.
	MaxAge time.Duration
	// Thinking is "text" (the thinking text as it went over the wire) or
	// "length" (only its length in characters).
	Thinking string
	// Formats lists the client formats recorded; the host's name for
	// Anthropic Messages is "claude".
	Formats []string
	// Buffer bounds the bytes waiting for the writer; beyond it, events are
	// dropped and counted instead of making a request wait.
	Buffer int64
}

// Defaults are the values of a block that sets nothing but enabled and
// priority.
func Defaults() Config {
	return Config{
		File:     "wiretap/wire.jsonl",
		MaxSize:  50 << 20,
		MaxFiles: 5,
		MaxAge:   7 * 24 * time.Hour,
		Thinking: ThinkingText,
		Formats:  []string{"claude"},
		Buffer:   64 << 20,
	}
}

// ParseConfig reads the block the host sends with plugin.register.
func ParseConfig(src []byte) (Config, error) {
	cfg := Defaults()
	raw, err := ParseFlatYAML(src)
	if err != nil {
		return cfg, err
	}
	str := func(key string) (string, bool) {
		v, ok := raw[key].(string)
		return v, ok && v != ""
	}
	num := func(key string, min int) (int, bool, error) {
		v, ok := str(key)
		if !ok {
			return 0, false, nil
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < min {
			return 0, false, fmt.Errorf("%s: want a whole number of at least %d, got %q", key, min, v)
		}
		return n, true, nil
	}
	if v, ok := str("file"); ok {
		cfg.File = v
	}
	if n, ok, err := num("max_size_mb", 1); err != nil {
		return cfg, err
	} else if ok {
		cfg.MaxSize = int64(n) << 20
	}
	if n, ok, err := num("max_files", 1); err != nil {
		return cfg, err
	} else if ok {
		cfg.MaxFiles = n
	}
	if n, ok, err := num("max_age_days", 1); err != nil {
		return cfg, err
	} else if ok {
		cfg.MaxAge = time.Duration(n) * 24 * time.Hour
	}
	if n, ok, err := num("buffer_mb", 1); err != nil {
		return cfg, err
	} else if ok {
		cfg.Buffer = int64(n) << 20
	}
	if v, ok := str("thinking"); ok {
		if v != ThinkingText && v != ThinkingLength {
			return cfg, fmt.Errorf("thinking: want %q or %q, got %q", ThinkingText, ThinkingLength, v)
		}
		cfg.Thinking = v
	}
	if v, ok := raw["formats"].([]string); ok && len(v) > 0 {
		cfg.Formats = v
	} else if s, ok := str("formats"); ok {
		cfg.Formats = []string{s}
	}
	return cfg, nil
}

// Equal reports whether two configurations write the same way.
func (c Config) Equal(o Config) bool {
	return c.File == o.File && c.MaxSize == o.MaxSize && c.MaxFiles == o.MaxFiles &&
		c.MaxAge == o.MaxAge && c.Thinking == o.Thinking && c.Buffer == o.Buffer &&
		slices.Equal(c.Formats, o.Formats)
}

func (c Config) records(format string) bool {
	return slices.Contains(c.Formats, format)
}
