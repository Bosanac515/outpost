package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"strings"
)

// origin is an address only this window understands. Nothing is ever served on the network.
const origin = "http://outpost.localhost"

// windowPolicy locks the window's page to files built into the app. It can't reach the
// network, and Trusted Types stops text from ever being treated as markup.
const windowPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'"

// answer runs one request from the window and returns the script that delivers the reply.
func answer(a *app, text string) string {
	var m struct {
		ID     int
		Method string
		Args   json.RawMessage
	}
	if len(text) > 32<<20 || json.Unmarshal([]byte(text), &m) != nil {
		return ""
	}
	out, err := a.handle(context.Background(), m.Method, m.Args)
	ok := err == nil
	if !ok {
		out = err.Error()
	}
	b, err := json.Marshal(out) // Go escapes <, > and & here, so text can't become code
	if err != nil {
		return ""
	}
	return fmt.Sprintf("outpostReply(%d,%v,%s)", m.ID, ok, b)
}

func asset(raw string) ([]byte, string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme+"://"+u.Host != origin {
		return nil, "", false
	}
	b, err := files.ReadFile("ui/" + path.Clean(strings.TrimPrefix(u.Path, "/")))
	return b, map[string]string{".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".woff2": "font/woff2"}[path.Ext(u.Path)], err == nil
}
