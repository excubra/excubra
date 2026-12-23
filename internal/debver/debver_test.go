package debver

import "testing"

func TestDebianVersionOrder(t *testing.T) {
	inOrder := []string{"1.0~rc1-1", "1.0-1~bpo12+1", "1.0-1", "1.0-1+deb12u2", "1.0-1+deb12u10", "1.0-1.1", "1.0a-1", "1.0+dfsg-1", "1.2-1", "1.10-1", "1:0.9-1", "1:9.2p1-2+deb12u9", "1:9.2p1-2+deb12u10", "1:9.10p1-1"}
	for i, a := range inOrder {
		for j, b := range inOrder {
			if got := Newer(a, b); got != (i > j) {
				t.Errorf("Newer(%s, %s) = %v", a, b, got)
			}
		}
	}
}
