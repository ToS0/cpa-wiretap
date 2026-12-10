// Package msg carries texts meant for the tab as a key into the language
// files in web/i18n plus named parameters. The tab renders a message in the
// language the user chose; Error gives the English text from en.json, for
// the terminal and for clients that read only the error field.
package msg

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/ToS0/cpa-wiretap/web"
)

// Args are the named parameters of a message, {name} in the text.
type Args = map[string]any

// Msg is a message for the tab. It is an error, so handlers can return it
// like any other and writeError can find it with errors.As.
type Msg struct {
	Key  string `json:"key"`
	Args Args   `json:"args,omitempty"`
}

// New returns the message key with args, which may be nil.
func New(key string, args Args) *Msg {
	return &Msg{Key: key, Args: args}
}

// Error is the English text.
func (m *Msg) Error() string { return English(m.Key, m.Args) }

// Of makes err something the tab can say: a *Msg as it is, any other
// error, say one from ssh or the file system, as its text under
// common.raw. A nil err gives nil. It looks at err itself, not into what
// it wraps, so the context a wrapper adds is not lost.
func Of(err error) *Msg {
	if err == nil {
		return nil
	}
	if m, ok := err.(*Msg); ok {
		return m
	}
	return New("common.raw", Args{"text": err.Error()})
}

var placeholder = regexp.MustCompile(`\{(\w+)\}`)

// english is en.json, read once from the embedded files of the tab.
var english = sync.OnceValues(func() (map[string]json.RawMessage, error) {
	raw, err := web.FS.ReadFile("i18n/en.json")
	if err != nil {
		return nil, err
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("i18n/en.json: %w", err)
	}
	return m, nil
})

// English renders key with args from en.json. A text that depends on a
// count is an object of plural forms; English needs one and other. A key
// that en.json lacks comes back as the key with its parameters, so that
// nothing is lost.
func English(key string, args Args) string {
	m, err := english()
	raw, ok := m[key]
	if err != nil || !ok {
		return fallback(key, args)
	}
	var text string
	if json.Unmarshal(raw, &text) != nil {
		var forms map[string]string
		if json.Unmarshal(raw, &forms) != nil {
			return fallback(key, args)
		}
		form := "other"
		if n, ok := args["count"]; ok && fmt.Sprint(n) == "1" && forms["one"] != "" {
			form = "one"
		}
		text = forms[form]
	}
	return placeholder.ReplaceAllStringFunc(text, func(p string) string {
		if v, ok := args[p[1:len(p)-1]]; ok {
			return fmt.Sprint(v)
		}
		return p
	})
}

func fallback(key string, args Args) string {
	if len(args) == 0 {
		return key
	}
	names := make([]string, 0, len(args))
	for name := range args {
		names = append(names, name)
	}
	sort.Strings(names)
	parts := make([]string, len(names))
	for i, name := range names {
		parts[i] = fmt.Sprintf("%s=%v", name, args[name])
	}
	return key + " (" + strings.Join(parts, ", ") + ")"
}
