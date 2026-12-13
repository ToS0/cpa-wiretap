// Package web holds the files of the browser tab, embedded into
// cpa-wiretap: index.html, app.js, i18n.js, pseudonym.js, style.css, the
// language files in i18n/ and the libraries in vendor/.
package web

import "embed"

// FS is the tab.
//
//go:embed index.html app.js i18n.js pseudonym.js style.css i18n vendor
var FS embed.FS
