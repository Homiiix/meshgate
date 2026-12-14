package catalog

// MarkLegacyForTest flags a method Legacy until restore is called. Tests use it
// to keep exercising the deprecation gate while no shipped method is legacy.
// Not safe for parallel tests.
func MarkLegacyForTest(name string) (restore func()) {
	for i := range Methods {
		if Methods[i].Name == name {
			old := Methods[i].Legacy
			Methods[i].Legacy = true
			return func() { Methods[i].Legacy = old }
		}
	}
	panic("MarkLegacyForTest: unknown method " + name)
}
