//go:build linux

package host

import "testing"

func TestProcStatFieldsHandlesSpacesInComm(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		// 期望解析出的 utime/stime/starttime/rss（字段 14/15/22/24）
		utime, stime, starttime, rss uint64
	}{
		{
			name:      "plain command name",
			raw:       "123 (bash) S 1 123 123 0 -1 4194304 100 0 0 0 11 22 0 0 20 0 1 0 33 0 44 0",
			utime:     11,
			stime:     22,
			starttime: 33,
			rss:       44,
		},
		{
			name:      "command name with spaces",
			raw:       "456 (qemu-system x86 64) S 1 456 456 0 -1 4194304 100 0 0 0 7 9 0 0 20 0 1 0 55 0 66 0",
			utime:     7,
			stime:     9,
			starttime: 55,
			rss:       66,
		},
		{
			name:      "command name with nested parentheses",
			raw:       "789 (worker (pool 2)) S 1 789 789 0 -1 4194304 100 0 0 0 3 4 0 0 20 0 1 0 77 0 88 0",
			utime:     3,
			stime:     4,
			starttime: 77,
			rss:       88,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fields, err := procStatFields(tc.raw)
			if err != nil {
				t.Fatalf("procStatFields: %v", err)
			}
			got := func(i int) uint64 {
				var v uint64
				for _, c := range fields[i] {
					if c < '0' || c > '9' {
						return 0
					}
					v = v*10 + uint64(c-'0')
				}
				return v
			}
			if got(11) != tc.utime || got(12) != tc.stime || got(19) != tc.starttime || got(21) != tc.rss {
				t.Fatalf("fields = utime %d stime %d start %d rss %d, want %d %d %d %d",
					got(11), got(12), got(19), got(21), tc.utime, tc.stime, tc.starttime, tc.rss)
			}
		})
	}
}

func TestProcStatFieldsRejectsTruncatedInput(t *testing.T) {
	if _, err := procStatFields("123 (bash) S 1 2 3"); err == nil {
		t.Fatal("expected an error for a truncated stat line")
	}
	if _, err := procStatFields("123 bash S 1 2 3"); err == nil {
		t.Fatal("expected an error when the command name terminator is missing")
	}
}

func TestPathWithin(t *testing.T) {
	cases := []struct {
		path, root string
		want       bool
	}{
		{"/home/fra", "/", true},
		{"/home/fra", "/home", true},
		{"/home/fra", "/home/fra", true},
		{"/homework/fra", "/home", false},
		{"/mnt/sandisk/x", "/mnt/sandisk", true},
		{"/mnt/sandiskx", "/mnt/sandisk", false},
		{"/home/fra", "/mnt/sandisk", false},
		{"/home/fra", "", false},
	}
	for _, tc := range cases {
		if got := pathWithin(tc.path, tc.root); got != tc.want {
			t.Fatalf("pathWithin(%q, %q) = %v, want %v", tc.path, tc.root, got, tc.want)
		}
	}
}
