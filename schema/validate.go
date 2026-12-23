package schema

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/distribution/reference"
	"github.com/j0sh/boa/pkg/boa"
	"github.com/livepeer/node/destination"
)

var namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
var envPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
var digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
var dotSegment = regexp.MustCompile(`(^|/)\.{1,2}(/|$)`)
var appNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$`)
var secretNamePattern = regexp.MustCompile(`^lp-app-[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
var secretKeyPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,253}$`)

func cleanText(s string, max int) bool {
	return utf8.ValidString(s) && len(s) <= max && !strings.ContainsFunc(s, unicode.IsControl)
}
func absolute(s string) bool {
	return cleanText(s, 4096) && strings.HasPrefix(s, "/") && path.Clean(s) == s
}
func ValidName(name string) bool { return namePattern.MatchString(name) }

func ValidateReplicaCount(n int) error {
	if n < 1 || n > MaxReplicas {
		return fmt.Errorf("replicas must be between 1 and %d", MaxReplicas)
	}
	return nil
}

// Validate checks the entire normalized v1 contract, including cross-field
// invariants. It applies neither defaults nor deployment/onchain policy.
func Validate(d DefinitionV1) error {
	if err := boa.Validate(d); err != nil {
		return schemaError(err)
	}
	return validateSemantics(d)
}

func validateSemantics(d DefinitionV1) error {
	e := new(ValidationError)
	check := func(ok bool, p, msg string) {
		if !ok {
			e.add(p, msg)
		}
	}
	number := func(s, suffix, p string, min, max int64) int64 {
		n, err := strconv.ParseInt(strings.TrimSuffix(s, suffix), 10, 64)
		check(err == nil && n >= min && n <= max, p, "Quantity is outside the supported range.")
		return n
	}
	check(cleanText(d.AppVersion, 128) && strings.TrimSpace(d.AppVersion) == d.AppVersion, "app_version", "Use an opaque string of at most 128 bytes, without surrounding whitespace or controls.")
	if d.OpenAPIURL != "" {
		_, err := destination.ParseURL(d.OpenAPIURL)
		encoded, _ := json.Marshal(d.OpenAPIURL)
		check(utf8.ValidString(d.OpenAPIURL) && err == nil && len(encoded)-2 <= 1024, "openapi_url", "Use an absolute HTTP or HTTPS URL in UTF-8, up to 1024 bytes after JSON escaping.")
	}
	ref, err := reference.Parse(d.Container.Image)
	_, pinned := ref.(reference.Digested)
	check(err == nil && pinned && digestPattern.MatchString(refDigest(ref)), "container.image", "Use a valid OCI image reference pinned by sha256 digest.")
	for _, a := range []struct {
		p string
		v *[]string
	}{{"container.entrypoint", d.Container.Entrypoint}, {"container.command", d.Container.Command}} {
		if a.v != nil {
			for i, s := range *a.v {
				check(utf8.ValidString(s) && len(s) <= 4096 && !strings.ContainsRune(s, 0), fmt.Sprintf("%s[%d]", a.p, i), "Arguments must be UTF-8, at most 4 KiB, and contain no NUL.")
			}
		}
	}
	if d.Container.WorkingDir != nil {
		check(absolute(*d.Container.WorkingDir), "container.working_dir", "Use a canonical absolute path.")
	}
	if d.Container.User != nil {
		parts := strings.Split(*d.Container.User, ":")
		valid := len(parts) == 2
		for _, s := range parts {
			n, err := strconv.ParseUint(s, 10, 31)
			valid = valid && err == nil && n > 0 && strconv.FormatUint(n, 10) == s
		}
		check(valid, "container.user", "Use nonzero numeric UID:GID, each at most 2147483647.")
	}
	reservedEnv := func(s string) bool { return strings.HasPrefix(s, "LIVEPEER_RUNTIME_") }
	names := map[string]bool{}
	for n, secret := range d.Container.Secrets {
		p := fmt.Sprintf("container.secrets[%d]", n)
		check(envPattern.MatchString(secret.Name) && !reservedEnv(secret.Name) && !names[secret.Name], p+".name", "Use a unique, nonreserved environment name.")
		names[secret.Name] = true
		check(secretNamePattern.MatchString(secret.Secret) && len(secret.Secret) <= 63, p+".secret", "Use an operator-provisioned lp-app-* Secret in livepeer-apps.")
		check(secretKeyPattern.MatchString(secret.Key), p+".key", "Invalid Secret key.")
	}
	envBytes := 0
	for k, v := range d.Container.Environment {
		check(envPattern.MatchString(k) && !reservedEnv(k) && !names[k], "container.environment", "Invalid, duplicate or reserved environment name.")
		check(utf8.ValidString(v) && !strings.ContainsRune(v, 0), "container.environment."+k, "Environment values must be UTF-8 without NUL.")
		envBytes += len(k) + len(v)
	}
	check(envBytes <= 16<<10, "container.environment", "Environment exceeds 16 KiB.")
	quantities := func(q Quantities, kind string) [3]int64 {
		p := "resources." + kind + "."
		return [3]int64{
			number(q.CPU, "m", p+"cpu", 1, 1024000),
			number(q.Memory, "B", p+"memory", 1<<20, 1<<40),
			number(q.EphemeralStorage, "B", p+"ephemeral_storage", 1<<20, 1<<40),
		}
	}
	if gpu := d.Resources.GPU; gpu != nil {
		check(gpu.Count >= 1 && gpu.Count <= 64, "resources.gpu.count", "Use a whole number of GPUs between 1 and 64.")
		_, set := d.Container.Environment[GPUVisibleDevices]
		check(!set, "container.environment", GPUVisibleDevices+" is reserved in apps that use GPUs.")
		check(!names[GPUVisibleDevices], "container.secrets", GPUVisibleDevices+" is reserved in apps that use GPUs.")
	}
	limits, requests := quantities(d.Resources.Limits, "limits"), quantities(d.Resources.Requests, "requests")
	for i, key := range []string{"cpu", "memory", "ephemeral_storage"} {
		check(requests[i] <= limits[i], "resources.requests."+key, "Request exceeds its limit.")
	}
	r := d.Health.Readiness
	if r.Type == "http" {
		valid := r.Path != nil
		if valid {
			u, err := url.Parse(*r.Path)
			valid = err == nil && strings.HasPrefix(*r.Path, "/") && !strings.HasPrefix(*r.Path, "//") && !strings.ContainsRune(*r.Path, '#') && cleanText(*r.Path, 4096) && u.Scheme == "" && u.Host == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && !dotSegment.MatchString(u.Path)
		}
		check(valid, "health.readiness.path", "HTTP readiness requires a local absolute path without query, fragment, or traversal.")
	} else {
		check(r.Path == nil, "health.readiness.path", "TCP readiness cannot specify a path.")
	}
	interval := number(r.Interval, "s", "health.readiness.interval", 1, 300)
	timeout := number(r.Timeout, "s", "health.readiness.timeout", 1, 60)
	check(timeout <= interval, "health.readiness.timeout", "Timeout exceeds interval.")
	scratch := number(d.Filesystem.ShmSize, "B", "filesystem.shm_size", 1<<20, 1<<40)
	reserved := []string{"/proc", "/sys", "/dev", "/etc/hosts", "/etc/hostname", "/etc/resolv.conf", "/var/run/secrets", "/run/secrets"}
	overlaps := func(a, b string) bool { return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/") }
	for i, m := range d.Filesystem.Scratch {
		p := fmt.Sprintf("filesystem.scratch[%d]", i)
		valid := absolute(m.Path) && m.Path != "/"
		for _, r := range reserved {
			valid = valid && !overlaps(m.Path, r)
		}
		check(valid, p+".path", "Scratch path overlaps a reserved path or is not canonical.")
		for j := 0; j < i; j++ {
			check(!overlaps(m.Path, d.Filesystem.Scratch[j].Path), p+".path", "Scratch mounts overlap.")
		}
		scratch += number(m.Size, "B", p+".size", 1<<20, 1<<40)
	}
	check(scratch <= limits[1], "filesystem.scratch", "Scratch plus shared memory exceeds the memory limit.")
	number(d.Lifecycle.StartupTimeout, "s", "lifecycle.startup_timeout", 1, 3600)
	number(d.Lifecycle.StopGracePeriod, "s", "lifecycle.stop_grace_period", 0, 300)
	check(d.Instances.Mode != "single-session" || d.Instances.CapacityPerInstance == 1, "instances.capacity_per_instance", "Single-session instances require capacity one.")
	names = map[string]bool{}
	var paths appPathNode
	for n, app := range d.Apps {
		p := fmt.Sprintf("apps[%d]", n)
		validName := appNamePattern.MatchString(app.Name) && !dotSegment.MatchString(app.Name) && !strings.Contains(app.Name, "//") && !strings.HasSuffix(app.Name, "/")
		check(validName && !names[app.Name], p+".name", "Use a unique public app name without traversal or controls.")
		duplicate, overlaps := paths.add(app.Path + "/")
		check(absolute(app.Path) && app.Path != "/" && !strings.ContainsAny(app.Path, "%?#\\") && !duplicate, p+".path", "Use a unique canonical backend prefix.")
		for range min(overlaps, maxValidationFields-len(e.Fields)) {
			e.add(p+".path", "App prefixes cannot overlap.")
		}
		names[app.Name] = true
	}
	return e.err()
}

// Path fragments end in a slash so ancestry is checked at segment boundaries.
// Unshared segments stay in one fragment, keeping the number of nodes linear
// in distinct paths even when each path has many segments.
type appPathNode struct {
	prefix   string
	children map[string]*appPathNode
	terminal bool
	count    int // Distinct paths at or below this node.
}

func (node *appPathNode) add(p string) (duplicate bool, overlaps int) {
	shared := len(node.prefix)
	if !strings.HasPrefix(p, node.prefix) {
		shared = 0
		for i := range min(len(p), len(node.prefix)) {
			if p[i] != node.prefix[i] {
				break
			}
			if p[i] == '/' {
				shared = i + 1
			}
		}
		rest := *node
		rest.prefix = rest.prefix[shared:]
		segment, _, _ := strings.Cut(rest.prefix, "/")
		*node = appPathNode{
			prefix:   node.prefix[:shared],
			count:    rest.count,
			children: map[string]*appPathNode{segment: &rest},
		}
	}
	p = p[shared:]
	if p == "" {
		if node.terminal {
			return true, node.count - 1
		}
		overlaps = node.count
		node.terminal = true
		node.count++
		return false, overlaps
	}
	segment, _, _ := strings.Cut(p, "/")
	if child := node.children[segment]; child != nil {
		duplicate, overlaps = child.add(p)
	} else {
		if node.children == nil {
			node.children = make(map[string]*appPathNode)
		}
		node.children[segment] = &appPathNode{prefix: p, terminal: true, count: 1}
	}
	if node.terminal {
		overlaps++
	}
	if !duplicate {
		node.count++
	}
	return duplicate, overlaps
}

func refDigest(r reference.Reference) string {
	if d, ok := r.(reference.Digested); ok {
		return d.Digest().String()
	}
	return ""
}
func ValidatePolicy(d DefinitionV1, mode PaymentMode) error {
	e := new(ValidationError)
	if mode != Offchain && mode != Onchain {
		e.add("price", "Unknown target Node onchain mode.")
	} else if mode == Onchain && len(d.Apps) == 0 && d.Price.Amount == "0" {
		e.add("price.amount", "Onchain Node assignments require an explicit positive price.")
	}
	if mode == Onchain {
		for n, o := range d.Apps {
			if o.Price.Amount == "0" {
				e.add(fmt.Sprintf("apps[%d].price.amount", n), "Onchain Node apps require a positive price.")
			}
		}
	}
	return e.err()
}
