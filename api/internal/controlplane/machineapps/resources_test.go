package machineapps

import "testing"

func TestShortageMessagesMatchTheUI(t *testing.T) {
	for _, test := range []struct {
		s    Shortage
		want string
	}{
		{Shortage{"cpu", 2000, 1500}, "CPU: the assignments need 2 CPU and the machine has 1.5 CPU for apps."},
		{Shortage{"cpu", 125, 0}, "CPU: the assignments need 0.13 CPU and the machine has 0 CPU for apps."},
		{Shortage{"cpu", 3004, 3000}, "CPU: the assignments need 3004m CPU and the machine has 3000m CPU for apps."},
		{Shortage{"memory", 6 << 30, 4<<30 + 1<<29}, "Memory: the assignments need 6 GiB and the machine has 4.5 GiB for apps."},
		{Shortage{"ephemeral_storage", 1<<30 + 1, 1 << 30}, "Ephemeral storage: the assignments need 1073741825 bytes and the machine has 1073741824 bytes for apps."},
	} {
		if got := test.s.String(); got != test.want {
			t.Errorf("%+v: got %q", test.s, got)
		}
	}
}
