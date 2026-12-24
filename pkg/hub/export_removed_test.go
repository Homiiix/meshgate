package hub

// SetMethodForTest makes a pair look like one saved by an older version, on
// servers that now run the given version.
func (h *Hub) SetMethodForTest(pair, method, software string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.st.Pairs[pair]
	p.Method = method
	h.st.Nodes[p.Iran].Software, h.st.Nodes[p.Kharej].Software = software, software
}

func (h *Hub) MethodGoneForTest(pair string) bool {
	p, _ := h.Pair(pair)
	return h.methodGone(p)
}
