package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/google/osv-scalibr/semantic"
	cvss20 "github.com/pandatix/go-cvss/20"
	cvss30 "github.com/pandatix/go-cvss/30"
	cvss31 "github.com/pandatix/go-cvss/31"
	cvss40 "github.com/pandatix/go-cvss/40"
	"golang.org/x/mod/semver"
)

type scanResults struct {
	Results []struct {
		Source struct {
			Path string `json:"path"`
			Type string `json:"type"`
		} `json:"source"`
		Packages []packageFindings `json:"packages"`
	} `json:"results"`
}

type packageFindings struct {
	Package         packageVersion  `json:"package"`
	Vulnerabilities []vulnerability `json:"vulnerabilities"`
	Groups          []struct {
		IDs []string `json:"ids"`
	} `json:"groups"`
}

type packageVersion struct {
	Name      string `json:"name"`
	OSName    string `json:"os_package_name"`
	Ecosystem string `json:"ecosystem"`
	Version   string `json:"version"`
}

type vulnerability struct {
	ID       string     `json:"id"`
	Severity []severity `json:"severity"`
	Affected []struct {
		Package  packageVersion `json:"package"`
		Severity []severity     `json:"severity"`
		Versions []string       `json:"versions"`
		Ranges   []struct {
			Type   string       `json:"type"`
			Events []rangeEvent `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

type severity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type rangeEvent struct {
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed"`
	LastAffected string `json:"last_affected"`
	Limit        string `json:"limit"`
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: check-osv-image RESULTS.json")
		os.Exit(2)
	}
	data, err := os.ReadFile(os.Args[1])
	if err == nil {
		var blocked bool
		blocked, err = report(data, os.Stdout)
		if err == nil {
			if blocked {
				os.Exit(1)
			}
			return
		}
	}
	fmt.Fprintln(os.Stderr, "OSV-Scanner report:", err)
	os.Exit(2)
}

func report(data []byte, output io.Writer) (bool, error) {
	var scan scanResults
	if err := json.Unmarshal(data, &scan); err != nil {
		return false, err
	}
	missing := map[string]struct{}{
		"ca-certificates": {}, "busybox": {}, "Go standard library": {}, "Go dependencies": {},
	}
	var findings strings.Builder
	var total, blocking int
	for _, source := range scan.Results {
		for _, pkg := range source.Packages {
			p := pkg.Package
			switch {
			case source.Source.Type == "os" && strings.HasPrefix(p.Ecosystem, "Alpine:v") && p.Version != "":
				delete(missing, p.displayName())
			case source.Source.Type == "artifact" && strings.TrimPrefix(path.Clean(source.Source.Path), "/") == "usr/local/bin/controlcenter" && p.Ecosystem == "Go":
				if _, err := parseVersion(p, p.Version); err == nil {
					switch p.Name {
					case "stdlib":
						delete(missing, "Go standard library")
					case "", "toolchain", "github.com/livepeer/control-center":
					default:
						delete(missing, "Go dependencies")
					}
				}
			}
			count, blocked, err := reportPackage(&findings, pkg)
			if err != nil {
				return false, err
			}
			total += count
			blocking += blocked
		}
	}
	if len(missing) > 0 {
		return false, fmt.Errorf("incomplete API image inventory: missing %s", strings.Join(slices.Sorted(maps.Keys(missing)), ", "))
	}
	_, err := fmt.Fprintf(output,
		"### API image vulnerabilities\n\nTotal findings **%d**. High or critical with an applicable fix **%d**.\n\n%s",
		total, blocking, findings.String())
	return blocking > 0, err
}

func reportPackage(output *strings.Builder, pkg packageFindings) (int, int, error) {
	byID := make(map[string]vulnerability, len(pkg.Vulnerabilities))
	for _, vuln := range pkg.Vulnerabilities {
		if vuln.ID == "" {
			return 0, 0, fmt.Errorf("missing advisory ID for %q", pkg.Package.Name)
		}
		byID[vuln.ID] = vuln
	}
	blocking := 0
	for _, group := range pkg.Groups {
		if len(group.IDs) == 0 {
			return 0, 0, fmt.Errorf("empty advisory group for %q", pkg.Package.Name)
		}
		var fixes []string
		advisories := make([]vulnerability, 0, len(group.IDs))
		score := -1.0
		for _, id := range group.IDs {
			vuln, ok := byID[id]
			if !ok {
				return 0, 0, fmt.Errorf("advisory %q missing or duplicated for %q", id, pkg.Package.Name)
			}
			delete(byID, id)
			advisories = append(advisories, vuln)
			matchedFixes, matchedScore, _ := evaluate(pkg.Package, vuln)
			fixes = append(fixes, matchedFixes...)
			score = max(score, matchedScore)
		}

		severity := "CVSS unknown"
		if score >= 0 {
			severity = fmt.Sprintf("CVSS %.1f", score)
		}
		fix := "no applicable fix reported"
		fixes = availableFixes(pkg.Package, advisories, fixes)
		if len(fixes) > 0 {
			slices.Sort(fixes)
			fix = "fixed in " + code(strings.Join(slices.Compact(fixes), ", "))
			if score >= 7 {
				blocking++
				fix += " **(blocks publishing)**"
			}
		}
		fmt.Fprintf(output, "- %s %s (%s): %s, %s. %s\n", code(pkg.Package.displayName()), code(pkg.Package.Version),
			code(pkg.Package.Ecosystem), severity, fix, code(strings.Join(group.IDs, ", ")))
	}
	if len(byID) != 0 {
		return 0, 0, fmt.Errorf("ungrouped advisories for %q", pkg.Package.Name)
	}
	return len(pkg.Groups), blocking, nil
}

func (pkg packageVersion) displayName() string {
	return cmp.Or(pkg.OSName, pkg.Name)
}

var controlCharacters = regexp.MustCompile(`\p{Cc}`)

func code(value string) string {
	// Encode advisory text before putting it in a workflow summary.
	return "<code>" + html.EscapeString(controlCharacters.ReplaceAllString(value, " ")) + "</code>"
}

// Follow fixed endpoints until none of the matching advisories still affects
// the candidate, including reintroductions in a different range.
func availableFixes(pkg packageVersion, advisories []vulnerability, candidates []string) []string {
	var fixes []string
	checked := make(map[string]bool)
	for i := 0; i < len(candidates); i++ {
		pkg.Version = candidates[i]
		if checked[pkg.Version] {
			continue
		}
		checked[pkg.Version] = true
		vulnerable := false
		for _, advisory := range advisories {
			laterFixes, _, affected := evaluate(pkg, advisory)
			vulnerable = vulnerable || affected
			candidates = append(candidates, laterFixes...)
		}
		if !vulnerable {
			fixes = append(fixes, pkg.Version)
		}
	}
	return fixes
}

func evaluate(pkg packageVersion, vuln vulnerability) ([]string, float64, bool) {
	var fixes []string
	vulnerable := false
	baseScore, score := maxScore(vuln.Severity), -1.0
	for _, affected := range vuln.Affected {
		// For APKs OSV reports the source package in Name and the installed
		// binary package in OSName. The Alpine release is part of Ecosystem.
		if affected.Package.Name != pkg.Name || affected.Package.Ecosystem != pkg.Ecosystem {
			continue
		}
		applies := slices.Contains(affected.Versions, pkg.Version)
		if pkg.Ecosystem == "Go" && !applies {
			applies = slices.ContainsFunc(affected.Versions, func(version string) bool {
				return strings.TrimPrefix(version, "v") == strings.TrimPrefix(pkg.Version, "v")
			})
		}
		for _, affectedRange := range affected.Ranges {
			if affectedRange.Type != "ECOSYSTEM" && affectedRange.Type != "SEMVER" {
				continue
			}
			inRange, fix := affectedVersion(pkg, affectedRange.Events)
			applies = applies || inRange
			if fix != "" {
				fixes = append(fixes, fix)
			}
		}
		if applies {
			vulnerable = true
			packageScore := maxScore(affected.Severity)
			if packageScore < 0 {
				packageScore = baseScore
			}
			score = max(score, packageScore)
		}
	}
	if score < 0 {
		score = baseScore
	}
	return fixes, score, vulnerable
}

func maxScore(severities []severity) float64 {
	best := -1.0
	for _, entry := range severities {
		score := -1.0
		switch {
		case entry.Type == "CVSS_V2":
			if vector, err := cvss20.ParseVector(entry.Score); err == nil {
				score = vector.BaseScore()
			}
		case entry.Type == "CVSS_V3" && strings.HasPrefix(entry.Score, "CVSS:3.0/"):
			if vector, err := cvss30.ParseVector(entry.Score); err == nil {
				score = vector.BaseScore()
			}
		case entry.Type == "CVSS_V3":
			if vector, err := cvss31.ParseVector(entry.Score); err == nil {
				score = vector.BaseScore()
			}
		case entry.Type == "CVSS_V4":
			if vector, err := cvss40.ParseVector(entry.Score); err == nil {
				score = vector.Score()
			}
		}
		best = max(best, score)
	}
	return best
}

// Validate APK syntax before using Scalibr's permissive comparator.
// https://github.com/alpinelinux/apk-tools/blob/master/doc/apk-package.5.scd#package-info-metadata
var apkVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*[a-z]?(_(alpha|beta|pre|rc|cvs|svn|git|hg|p)[0-9]*)*(~[0-9a-f]+)?(-r[0-9]+)?$`)

func parseVersion(pkg packageVersion, version string) (semantic.Version, error) {
	// Scalibr's Go comparator accepts non-semver text. Check that an
	// advisory endpoint is a version before using it in the release gate.
	if pkg.Ecosystem == "Go" && !semver.IsValid("v"+strings.TrimPrefix(version, "v")) {
		return nil, fmt.Errorf("invalid Go version %q", version)
	}
	if (pkg.Ecosystem == "Alpine" || strings.HasPrefix(pkg.Ecosystem, "Alpine:")) && !apkVersion.MatchString(version) {
		return nil, fmt.Errorf("invalid APK version %q", version)
	}
	return semantic.Parse(version, pkg.Ecosystem)
}

// affectedVersion finds whether the installed version is in the range and
// returns its fixed endpoint when one is available.
func affectedVersion(pkg packageVersion, events []rangeEvent) (bool, string) {
	installed, err := parseVersion(pkg, pkg.Version)
	if err != nil {
		return false, ""
	}
	type boundary struct {
		event   rangeEvent
		version semantic.Version
	}
	bounds := make([]boundary, 0, len(events))
	var affected, hasLimit, beforeLimit bool
	for _, event := range events {
		var version string
		for _, value := range []string{event.Introduced, event.Fixed, event.LastAffected, event.Limit} {
			if value == "" {
				continue
			}
			if version != "" {
				return false, ""
			}
			version = value
		}
		switch {
		case version == "":
			return false, ""
		case event.Introduced == "0":
			affected = true
			continue
		case event.Limit == "*":
			hasLimit, beforeLimit = true, true
			continue
		}
		parsed, err := parseVersion(pkg, version)
		if err != nil {
			return false, ""
		}
		if event.Limit != "" {
			hasLimit = true
			order, _ := installed.Compare(parsed)
			beforeLimit = beforeLimit || order < 0
			continue
		}
		bounds = append(bounds, boundary{event, parsed})
	}
	// OSV limits bound a range collectively. They are separate from the
	// introduction and remediation events.
	if hasLimit && !beforeLimit {
		return false, ""
	}
	slices.SortFunc(bounds, func(a, b boundary) int {
		order, _ := a.version.Compare(b.version)
		return order
	})

	for i := 0; i < len(bounds); {
		bound := bounds[i]
		i++
		for i < len(bounds) {
			next := bounds[i]
			order, _ := bound.version.Compare(next.version)
			if order != 0 {
				break
			}
			bound.event.Introduced = cmp.Or(bound.event.Introduced, next.event.Introduced)
			bound.event.Fixed = cmp.Or(bound.event.Fixed, next.event.Fixed)
			bound.event.LastAffected = cmp.Or(bound.event.LastAffected, next.event.LastAffected)
			i++
		}

		order, _ := installed.Compare(bound.version)
		if order < 0 {
			if !affected || bound.event.LastAffected != "" {
				return affected, ""
			}
			if bound.event.Fixed != "" && bound.event.Introduced == "" {
				return true, bound.event.Fixed
			}
			// Further introductions do not close this interval. A fix at the
			// version that reintroduces the vulnerability is not a remedy.
			continue
		}
		affected = (affected && bound.event.Fixed == "") || bound.event.Introduced != ""
		if bound.event.LastAffected != "" {
			if order == 0 {
				return affected, ""
			}
			affected = false
		}
	}
	return affected, ""
}
