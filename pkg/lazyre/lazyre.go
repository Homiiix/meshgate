// Package lazyre compiles package-level regular expressions on first use.
// Every MeshGate process links most packages but uses few of their patterns,
// and a tunnel engine is one process per tunnel.
package lazyre

import (
	"regexp"
	"sync"
)

// RE is a regular expression compiled the first time it is used.
type RE struct {
	expr string
	once sync.Once
	re   *regexp.Regexp
}

func New(expr string) *RE { return &RE{expr: expr} }

// Get returns the compiled expression; an invalid one panics, as MustCompile does.
func (r *RE) Get() *regexp.Regexp {
	r.once.Do(func() { r.re = regexp.MustCompile(r.expr) })
	return r.re
}

func (r *RE) MatchString(s string) bool              { return r.Get().MatchString(s) }
func (r *RE) FindString(s string) string             { return r.Get().FindString(s) }
func (r *RE) FindStringSubmatch(s string) []string   { return r.Get().FindStringSubmatch(s) }
func (r *RE) FindStringIndex(s string) []int         { return r.Get().FindStringIndex(s) }
func (r *RE) ReplaceAllString(s, repl string) string { return r.Get().ReplaceAllString(s, repl) }
func (r *RE) ReplaceAllStringFunc(s string, f func(string) string) string {
	return r.Get().ReplaceAllStringFunc(s, f)
}
func (r *RE) FindAllStringSubmatch(s string, n int) [][]string {
	return r.Get().FindAllStringSubmatch(s, n)
}
func (r *RE) FindAllStringSubmatchIndex(s string, n int) [][]int {
	return r.Get().FindAllStringSubmatchIndex(s, n)
}
func (r *RE) ReplaceAll(b, repl []byte) []byte       { return r.Get().ReplaceAll(b, repl) }
func (r *RE) Match(b []byte) bool                    { return r.Get().Match(b) }
func (r *RE) FindSubmatch(b []byte) [][]byte         { return r.Get().FindSubmatch(b) }
func (r *RE) FindAllString(s string, n int) []string { return r.Get().FindAllString(s, n) }
