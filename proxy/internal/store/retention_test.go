package store

import (
	"testing"
	"time"
)

// The bound text below is what PostgreSQL actually returns from pg_get_expr
// for a partition of a timestamptz-ranged table. The parser used to accept
// only the bare-date form, so every real partition was skipped and retention
// never dropped anything.
func TestParsePartitionUpperBoundTO_PostgresTimestamptzFormats(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		bound string
		want  time.Time
	}{
		{"utc server", `FOR VALUES FROM ('2020-01-01 00:00:00+00') TO ('2020-02-01 00:00:00+00')`,
			time.Date(2020, 2, 1, 0, 0, 0, 0, time.UTC)},
		{"istanbul server", `FOR VALUES FROM ('2020-01-01 03:00:00+03') TO ('2020-02-01 03:00:00+03')`,
			time.Date(2020, 2, 1, 0, 0, 0, 0, time.UTC)},
		{"half-hour offset", `FOR VALUES FROM ('2020-01-01 05:30:00+05:30') TO ('2020-02-01 05:30:00+05:30')`,
			time.Date(2020, 2, 1, 0, 0, 0, 0, time.UTC)},
		{"timestamp without zone", `FOR VALUES FROM ('2020-01-01 00:00:00') TO ('2020-02-01 00:00:00')`,
			time.Date(2020, 2, 1, 0, 0, 0, 0, time.UTC)},
	}
	for _, tc := range cases {
		got, ok := parsePartitionUpperBoundTO(tc.bound)
		if !ok {
			t.Errorf("%s: bound not parsed: %s", tc.name, tc.bound)
			continue
		}
		if !got.Equal(tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestUpcomingPartitionBounds_LateMonthDays(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		now  time.Time
		n    int
		want []string
	}{
		{
			name: "29 nov, non-leap following february",
			now:  time.Date(2026, 11, 29, 4, 25, 54, 0, time.UTC),
			n:    6,
			want: []string{
				"request_logs_2026_11", "request_logs_2026_12",
				"request_logs_2027_01", "request_logs_2027_02",
				"request_logs_2027_03", "request_logs_2027_04",
			},
		},
		{
			name: "30 nov",
			now:  time.Date(2026, 11, 30, 23, 0, 0, 0, time.UTC),
			n:    4,
			want: []string{
				"request_logs_2026_11", "request_logs_2026_12",
				"request_logs_2027_01", "request_logs_2027_02",
			},
		},
		{
			name: "31 dec",
			now:  time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC),
			n:    3,
			want: []string{"request_logs_2026_12", "request_logs_2027_01", "request_logs_2027_02"},
		},
		{
			name: "29 jan, non-leap",
			now:  time.Date(2026, 1, 29, 12, 0, 0, 0, time.UTC),
			n:    3,
			want: []string{"request_logs_2026_01", "request_logs_2026_02", "request_logs_2026_03"},
		},
		{
			name: "30 jan, non-leap",
			now:  time.Date(2026, 1, 30, 12, 0, 0, 0, time.UTC),
			n:    3,
			want: []string{"request_logs_2026_01", "request_logs_2026_02", "request_logs_2026_03"},
		},
		{
			name: "31 jan, non-leap",
			now:  time.Date(2026, 1, 31, 12, 0, 0, 0, time.UTC),
			n:    3,
			want: []string{"request_logs_2026_01", "request_logs_2026_02", "request_logs_2026_03"},
		},
		{
			name: "31 jan, leap year",
			now:  time.Date(2024, 1, 31, 12, 0, 0, 0, time.UTC),
			n:    3,
			want: []string{"request_logs_2024_01", "request_logs_2024_02", "request_logs_2024_03"},
		},
		{
			name: "29 feb, leap day",
			now:  time.Date(2024, 2, 29, 12, 0, 0, 0, time.UTC),
			n:    3,
			want: []string{"request_logs_2024_02", "request_logs_2024_03", "request_logs_2024_04"},
		},
		{
			name: "29 feb 2028",
			now:  time.Date(2028, 2, 29, 0, 0, 0, 0, time.UTC),
			n:    2,
			want: []string{"request_logs_2028_02", "request_logs_2028_03"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := upcomingPartitionBounds(tc.now, tc.n)
			if len(got) != len(tc.want) {
				t.Fatalf("len %d, want %d: %+v", len(got), len(tc.want), got)
			}
			for i, b := range got {
				if b.name != tc.want[i] {
					t.Errorf("partition[%d] = %s, want %s", i, b.name, tc.want[i])
				}
				from, err := time.Parse("2006-01-02", b.from)
				if err != nil {
					t.Fatalf("from %q: %v", b.from, err)
				}
				to, err := time.Parse("2006-01-02", b.to)
				if err != nil {
					t.Fatalf("to %q: %v", b.to, err)
				}
				if from.Day() != 1 || to.Day() != 1 {
					t.Errorf("bounds %s .. %s are not month starts", b.from, b.to)
				}
				if !to.Equal(from.AddDate(0, 1, 0)) {
					t.Errorf("range %s .. %s is not one month", b.from, b.to)
				}
				if i > 0 && b.from != got[i-1].to {
					t.Errorf("gap or overlap before %s: previous ends %s", b.from, got[i-1].to)
				}
			}
		})
	}

	// 29 Nov 2026 plus three months normalises to 1 Mar 2027. The list above
	// must still contain February, which that normalisation drops.
	nov29 := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	if nov29.AddDate(0, 3, 0).Month() == time.February {
		t.Fatal("test setup no longer demonstrates the short-month overflow")
	}
	var sawFeb bool
	for _, b := range upcomingPartitionBounds(nov29, 6) {
		if b.name == "request_logs_2027_02" && b.from == "2027-02-01" && b.to == "2027-03-01" {
			sawFeb = true
		}
	}
	if !sawFeb {
		t.Fatal("February 2027 partition missing when counting from 29 Nov")
	}

	// A leap-year February keeps a 29-day span and the following month.
	leap := upcomingPartitionBounds(time.Date(2024, 1, 31, 0, 0, 0, 0, time.UTC), 2)
	if len(leap) != 2 || leap[1].from != "2024-02-01" || leap[1].to != "2024-03-01" {
		t.Fatalf("leap February bounds: %+v", leap)
	}
}

func TestParsePartitionUpperBoundTO(t *testing.T) {
	t.Parallel()
	bound := `FOR VALUES FROM ('2026-04-01') TO ('2026-05-01')`
	ts, ok := parsePartitionUpperBoundTO(bound)
	if !ok {
		t.Fatal("expected ok")
	}
	if ts.Year() != 2026 || ts.Month() != 5 || ts.Day() != 1 {
		t.Fatalf("got %v", ts)
	}
}
