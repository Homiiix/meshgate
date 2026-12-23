package hub

import (
	"testing"

	"meshgate/pkg/control"
)

// An edit asks for the addresses after the old tunnel is gone. Behind another
// tunnel's slow setup that question would run out of time, and so would the
// restore: the working tunnel would be lost.
func TestAskingForAddressesDoesNotWaitForAChange(t *testing.T) {
	if takesTurn(control.ActAddresses) {
		t.Error("the addresses are asked for only when it is this tunnel's turn")
	}
}
