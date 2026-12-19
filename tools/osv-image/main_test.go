package main

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestFixedVersion(t *testing.T) {
	goPackage := packageVersion{Ecosystem: "Go", Version: "1.25.3"}
	tests := []struct {
		name   string
		pkg    packageVersion
		events []rangeEvent
		want   string
	}{
		{"Go toolchain", goPackage, []rangeEvent{{Introduced: "1.25.0"}, {Fixed: "1.25.4"}}, "1.25.4"},
		{"APK revision", packageVersion{Ecosystem: "Alpine:v3.25", Version: "3.0.7-r9"},
			[]rangeEvent{{Introduced: "0"}, {Fixed: "3.0.7-r10"}}, "3.0.7-r10"},
		{"Installed fix", goPackage, []rangeEvent{{Introduced: "0"}, {Fixed: "1.25.3"}}, ""},
		{"Unpatched reintroduction", goPackage,
			[]rangeEvent{{Introduced: "0"}, {Fixed: "1.24.3"}, {Introduced: "1.25.0"}}, ""},
		{"Applicable reintroduction fix", goPackage,
			[]rangeEvent{{Fixed: "1.25.4"}, {Introduced: "0"}, {Fixed: "1.24.3"}, {Introduced: "1.25.0"}}, "1.25.4"},
		{"Later release tracks only", goPackage,
			[]rangeEvent{{Introduced: "1.26.0"}, {Fixed: "1.26.1"}}, ""},
		{"Last affected is not a fix", goPackage, []rangeEvent{{Introduced: "0"}, {LastAffected: "1.25.3"}}, ""},
		{"Limit is not a fix", goPackage, []rangeEvent{{Introduced: "0"}, {Limit: "1.25.4"}}, ""},
		{"Unbounded limit", goPackage, []rangeEvent{{Introduced: "0"}, {Fixed: "1.25.4"}, {Limit: "*"}}, "1.25.4"},
		{"One limit includes the installed version", goPackage,
			[]rangeEvent{{Introduced: "0"}, {Limit: "1.25.2"}, {Limit: "1.25.5"}, {Fixed: "1.25.4"}}, "1.25.4"},
		{"All limits exclude the installed version", goPackage,
			[]rangeEvent{{Introduced: "0"}, {Limit: "1.25.1"}, {Limit: "1.25.3"}, {Fixed: "1.25.4"}}, ""},
		{"Invalid version", goPackage, []rangeEvent{{Introduced: "0"}, {Fixed: "patch-pending"}}, ""},
		{"Consecutive introductions", goPackage,
			[]rangeEvent{{Introduced: "0"}, {Introduced: "1.25.4"}, {Fixed: "1.25.5"}}, "1.25.5"},
		{"Fix and reintroduction at the same version", goPackage,
			[]rangeEvent{{Introduced: "0"}, {Introduced: "1.25.4"}, {Fixed: "1.25.4"}, {Fixed: "1.25.5"}}, "1.25.5"},
		{"No fix after a reintroduction at the fixed version", goPackage,
			[]rangeEvent{{Introduced: "0"}, {Fixed: "1.25.4"}, {Introduced: "1.25.4"}}, ""},
		{"APK suffix and revision", packageVersion{Ecosystem: "Alpine:v3.25", Version: "3.0.7_rc1-r9"},
			[]rangeEvent{{Introduced: "0"}, {Fixed: "3.0.7_rc1-r10"}}, "3.0.7_rc1-r10"},
		{"Malformed APK placeholder", packageVersion{Ecosystem: "Alpine:v3.25", Version: "3.0.7-r9"},
			[]rangeEvent{{Introduced: "0"}, {Fixed: "3.0.8-pending"}}, ""},
		{"Empty APK endpoint", packageVersion{Ecosystem: "Alpine:v3.25", Version: "3.0.7-r9"},
			[]rangeEvent{{Introduced: "0"}, {}, {Fixed: "3.0.7-r10"}}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, got := affectedVersion(tc.pkg, tc.events); got != tc.want {
				t.Errorf("affectedVersion() fix = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestInclusiveVersionBoundary(t *testing.T) {
	pkg := packageVersion{Ecosystem: "Go", Version: "1.25.3"}
	events := []rangeEvent{{LastAffected: "1.25.3"}, {Introduced: "1.25.3"}}
	if affected, fix := affectedVersion(pkg, events); !affected || fix != "" {
		t.Fatalf("affectedVersion() = (%t, %q), want (true, empty)", affected, fix)
	}
}

func TestReport(t *testing.T) {
	const scan = `{"results":[
		{"source":{"type":"os","path":"/lib/apk/db/installed"},"packages":[
			{"package":{"name":"ca-certificates","ecosystem":"Alpine:v3.25","version":"1-r0"}},
			{"package":{"name":"busybox","ecosystem":"Alpine:v3.25","version":"1.37.0-r0"}},
			{"package":{"name":"openssl","os_package_name":"libssl3","ecosystem":"Alpine:v3.25","version":"3.0.7-r9"}%s}
		]},
		{"source":{"type":"artifact","path":"/usr/local/bin/controlcenter"},"packages":[
			{"package":{"name":"example.org/dependency","ecosystem":"Go","version":"v1.0.0"}},
			{"package":{"name":"stdlib","ecosystem":"Go","version":"1.25.3"}%s}
		]}
	]}`
	finding := func(score, packageScore, name, ecosystem, events string) string {
		return fmt.Sprintf(`,
			"groups":[{"ids":["TEST-1"]}],
			"vulnerabilities":[{"id":"TEST-1","severity":[{"type":"CVSS_V3","score":%q}],"affected":[
				{"package":{"name":%q,"ecosystem":%q},"severity":[{"type":"CVSS_V3","score":%q}],
				 "ranges":[{"type":"ECOSYSTEM","events":%s}]}
			]}]`, score, name, ecosystem, packageScore, events)
	}
	const threshold = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:L"
	const belowThreshold = "CVSS:3.1/AV:N/AC:L/PR:H/UI:R/S:C/C:H/I:L/A:N"
	const high = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
	const critical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	const moderate = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
	const alpineFix = `[{"introduced":"0"},{"fixed":"3.0.7-r10"}]`
	const goFix = `[{"introduced":"1.25.0"},{"fixed":"1.25.4"}]`
	tests := []struct {
		name              string
		alpine, goFinding string
		blocked           bool
		want              string
	}{
		{name: "clean", want: "Total findings **0**. High or critical with an applicable fix **0**."},
		{"high with fix", "", finding(high, "", "stdlib", "Go", goFix), true, "Total findings **1**. High or critical with an applicable fix **1**."},
		{"score at threshold", "", finding(threshold, "", "stdlib", "Go", goFix), true, "CVSS 7.0"},
		{"score below threshold", "", finding(belowThreshold, "", "stdlib", "Go", goFix), false, "CVSS 6.9"},
		{"critical Alpine with fix", finding(critical, "", "openssl", "Alpine:v3.25", alpineFix), "", true, "libssl3"},
		{"Alpine fix only for a different release", finding(critical, "", "openssl", "Alpine:v3.24", alpineFix), "", false, "no applicable fix reported"},
		{"fix only for a different package", "", finding(high, "", "example.org/other", "Go", goFix), false, "no applicable fix reported"},
		{"high without a fix", "", finding(high, "", "stdlib", "Go", `[{"introduced":"1.25.0"}]`), false, "no applicable fix reported"},
		{"moderate with a fix", "", finding(moderate, "", "stdlib", "Go", goFix), false, "fixed in <code>1.25.4</code>"},
		{"high package severity without advisory score", "", finding("", high, "stdlib", "Go", goFix), true, "CVSS 7.5"},
		{"package severity overrides advisory score", "", finding(high, moderate, "stdlib", "Go", goFix), false, "CVSS 5.3"},
		{"package severity for another Alpine release", finding("", high, "openssl", "Alpine:v3.24", alpineFix), "", false, "CVSS unknown"},
		{"unknown severity", "", finding("", "", "stdlib", "Go", goFix), false, "CVSS unknown"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var output strings.Builder
			blocked, err := report([]byte(fmt.Sprintf(scan, tc.alpine, tc.goFinding)), &output)
			if err != nil || blocked != tc.blocked {
				t.Fatalf("report() = (%t, %v), want (%t, nil)", blocked, err, tc.blocked)
			}
			if !strings.Contains(output.String(), tc.want) {
				t.Errorf("report output %q does not contain %q", output.String(), tc.want)
			}
		})
	}
}

func TestReportRejectsIncompleteResults(t *testing.T) {
	for _, data := range []string{
		"{",
		`{"results":[]}`,
		`{"results":[{"source":{"type":"os","path":"/lib/apk/db/installed"},"packages":[
			{"package":{"name":"ca-certificates","ecosystem":"Alpine:v3.25","version":"1-r0"}}
		]}]}`,
		`{"results":[{"source":{"type":"artifact","path":"/usr/local/bin/controlcenter"},"packages":[
			{"package":{"name":"stdlib","ecosystem":"Go","version":"1.25.3"}}
		]}]}`,
		`{"results":[
			{"source":{"type":"os"},"packages":[
				{"package":{"name":"ca-certificates","ecosystem":"Alpine:v3.25","version":"1-r0"}},
				{"package":{"name":"busybox","ecosystem":"Alpine:v3.25","version":"1.37.0-r0"}}
			]},
			{"source":{"type":"artifact","path":"/usr/local/bin/controlcenter"},"packages":[
				{"package":{"name":"stdlib","ecosystem":"Go","version":"1.25.3"}}
			]}
		]}`,
	} {
		var output strings.Builder
		if _, err := report([]byte(data), &output); err == nil || output.Len() != 0 {
			t.Errorf("report(%q) = %q, %v, want an error and no findings summary", data, output.String(), err)
		}
	}
}

func TestAvailableFixes(t *testing.T) {
	const originalFix = `{"package":{"name":"stdlib","ecosystem":"Go"},
		"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.25.4"}]}]}`
	tests := []struct {
		name       string
		additional string
		alias      bool
		want       []string
	}{
		{"reintroduced in another range", `{"package":{"name":"stdlib","ecosystem":"Go"},
			"ranges":[{"type":"SEMVER","events":[{"introduced":"1.25.4"}]}]}`, false, nil},
		{"later applicable fix", `{"package":{"name":"stdlib","ecosystem":"Go"},
			"ranges":[{"type":"SEMVER","events":[{"introduced":"1.25.4"},{"fixed":"1.25.5"}]}]}`, false, []string{"1.25.5"}},
		{"alias explicitly includes candidate", `{"package":{"name":"stdlib","ecosystem":"Go"},
			"versions":["v1.25.4"]}`, true, nil},
		{"unrelated package", `{"package":{"name":"example.org/unrelated","ecosystem":"Go"},
			"versions":["1.25.4"]}`, false, []string{"1.25.4"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pkg := packageVersion{Name: "stdlib", Ecosystem: "Go", Version: "1.25.3"}
			data := fmt.Sprintf(`[{"affected":[%s,%s]}]`, originalFix, tc.additional)
			if tc.alias {
				data = fmt.Sprintf(`[{"affected":[%s]},{"affected":[%s]}]`, originalFix, tc.additional)
			}
			var advisories []vulnerability
			if err := json.Unmarshal([]byte(data), &advisories); err != nil {
				t.Fatal(err)
			}
			candidates, _, _ := evaluate(pkg, advisories[0])
			got := availableFixes(pkg, advisories, candidates)
			if !slices.Equal(got, tc.want) {
				t.Errorf("availableFixes() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestMaxScore(t *testing.T) {
	v2 := severity{Type: "CVSS_V2", Score: "AV:N/AC:L/Au:N/C:N/I:N/A:C"}
	v30 := severity{Type: "CVSS_V3", Score: "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N"}
	v31 := severity{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}
	v4 := severity{Type: "CVSS_V4", Score: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}
	invalid := severity{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N"}
	tests := []struct {
		name       string
		severities []severity
		want       float64
	}{
		{"CVSS 2.0", []severity{v2}, 7.8},
		{"CVSS 3.0", []severity{v30}, 6.5},
		{"CVSS 3.1", []severity{v31}, 7.5},
		{"CVSS 4.0", []severity{v4}, 9.3},
		{"unknown", nil, -1},
		{"malformed", []severity{invalid}, -1},
		{"mixed versions", []severity{invalid, v4, v30, v31, v2}, 9.3},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := maxScore(tc.severities); got != tc.want {
				t.Errorf("maxScore() = %v, want %v", got, tc.want)
			}
		})
	}
}
