package cli

import (
	"reflect"
	"testing"
)

func TestNatCheckLegacyArgs(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want []string
	}{
		{"bare", nil, []string{"-nat-checker"}},
		{"stun list", []string{"--stun", "a,b"}, []string{"-nat-checker", "-stunsrv", "a,b"}},
		{"udp", []string{"--udp"}, []string{"-nat-checker", "-u"}},
		{"ipv4", []string{"--ipv4"}, []string{"-nat-checker", "-4"}},
		{"ipv6", []string{"--ipv6"}, []string{"-nat-checker", "-6"}},
		{"interface bind", []string{"--local", "192.168.1.5:0"}, []string{"-nat-checker", "-local", "192.168.1.5:0"}},
		{"combo", []string{"--stun", "a,b", "--udp", "--ipv4"},
			[]string{"-nat-checker", "-stunsrv", "a,b", "-u", "-4"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NatCheckLegacyArgs(tt.args)
			if err != nil {
				t.Fatalf("NatCheckLegacyArgs(%v): %v", tt.args, err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("NatCheckLegacyArgs(%v) = %v, want %v", tt.args, got, tt.want)
			}
		})
	}
}
