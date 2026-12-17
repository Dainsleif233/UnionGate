package update

import (
	"testing"
	"time"
)

func TestScheduleNext(t *testing.T) {
	base := time.Date(2026, 12, 17, 16, 46, 30, 0, time.UTC) // a Thursday
	cases := []struct {
		expr string
		want time.Time
	}{
		{"0 4 * * *", time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC)},
		{"*/15 * * * *", time.Date(2026, 12, 17, 17, 0, 0, 0, time.UTC)},
		{"30 5 1 * *", time.Date(2027, 1, 1, 5, 30, 0, 0, time.UTC)},
		{"0 0 * * 0", time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)},   // Sunday
		{"0 0 * * 7", time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)},   // 7 is Sunday too
		{"0 4 * * 1-5", time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC)}, // Friday
		{"0 0 29 2 *", time.Date(2028, 2, 29, 0, 0, 0, 0, time.UTC)},
		{"59 23 31 12 *", time.Date(2026, 12, 31, 23, 59, 0, 0, time.UTC)},
	}
	for _, tc := range cases {
		s, err := ParseSchedule(tc.expr)
		if err != nil {
			t.Fatalf("%q: %v", tc.expr, err)
		}
		if got := s.Next(base); !got.Equal(tc.want) {
			t.Errorf("%q: Next(%s) = %s, want %s", tc.expr, base, got, tc.want)
		}
	}
}

func TestParseScheduleErrors(t *testing.T) {
	for _, expr := range []string{
		"", "0 4 * *", "0 4 * * * *", "60 * * * *", "* 24 * * *",
		"x * * * *", "*/0 * * * *", "0 4 32 * *", "0 4 * 13 *", "0 4 * * 8",
		"0 4 5-1 * *", "1,,2 * * * *",
	} {
		if _, err := ParseSchedule(expr); err == nil {
			t.Errorf("%q: expected an error", expr)
		}
	}
}

func TestScheduleString(t *testing.T) {
	s, err := ParseSchedule("  0   4 * * * ")
	if err != nil {
		t.Fatal(err)
	}
	if got := s.String(); got != "  0   4 * * * " {
		t.Errorf("String() = %q", got)
	}
}
