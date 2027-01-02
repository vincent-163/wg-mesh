//go:build darwin

package wg

import "testing"

func TestValidateInterfaceNameDarwinAcceptsLinuxStyle(t *testing.T) {
	if err := ValidateInterfaceName("wg-mesh0"); err != nil {
		t.Fatalf("wg-mesh0 should pass IFNAMSIZ validation on darwin: %v", err)
	}
}