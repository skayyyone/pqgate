package source

import (
	"fmt"
	"path/filepath"
	"strings"
)

// DetectLanguage maps a file name to a supported language, or "".
func DetectLanguage(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".py", ".pyw":
		return Python
	case ".js", ".mjs", ".cjs", ".jsx":
		return JavaScript
	case ".ts", ".mts", ".cts":
		if strings.HasSuffix(strings.ToLower(path), ".d.ts") {
			return "" // declarations carry no runtime crypto
		}
		return TypeScript
	case ".tsx":
		return TSX
	case ".cs":
		return CSharp
	}
	return ""
}

// Extract parses src and returns its facts. It never panics: a parser
// failure on hostile input is returned as an error.
func Extract(lang string, src []byte, proj *CSharpProject) (f *Facts, err error) {
	defer func() {
		if r := recover(); r != nil {
			f, err = nil, fmt.Errorf("parser panic: %v", r)
		}
	}()
	t, err := parse(lang, src)
	if err != nil {
		return nil, err
	}
	defer t.release()
	switch lang {
	case Python:
		return extractPython(t), nil
	case JavaScript, TypeScript, TSX:
		return extractJS(t, lang), nil
	case CSharp:
		return extractCSharp(t, proj), nil
	}
	return nil, fmt.Errorf("unsupported language %q", lang)
}
