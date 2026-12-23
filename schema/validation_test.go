package schema_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/livepeer/control-center/schema"
)

func TestDefinitionDecodeCollectionLimits(t *testing.T) {
	base := fixture(t)
	appendTables := func(table string, count int, fields func(int) string) string {
		var source strings.Builder
		source.WriteString(base)
		for i := range count {
			fmt.Fprintf(&source, "\n[[%s]]\n%s\n", table, fields(i))
		}
		return source.String()
	}
	args := func(key string) func(int) string {
		return func(count int) string {
			entry := key + " = [" + strings.Join(slices.Repeat([]string{`"literal"`}, count), ", ") + "]"
			return strings.Replace(base, "[container]\n", "[container]\n"+entry+"\n", 1)
		}
	}

	for _, tc := range []struct {
		path   string
		limit  int
		source func(int) string
		add    func(*schema.DefinitionV1)
	}{
		{"apps", 1024, func(count int) string {
			return appendTables("apps", count, func(i int) string {
				return fmt.Sprintf("name = 'app-%d'\npath = '/services/app-%d'", i, i)
			})
		}, func(d *schema.DefinitionV1) {
			d.Apps = append(d.Apps, d.Apps[0])
		}},
		{"container.environment", 64, func(count int) string {
			var table strings.Builder
			table.WriteString("[container.environment]\n")
			for i := range count - 2 { // The fixture already supplies two entries.
				fmt.Fprintf(&table, "KEY_%d = 'value'\n", i)
			}
			return strings.Replace(base, "[container.environment]\n", table.String(), 1)
		}, func(d *schema.DefinitionV1) {
			d.Container.Environment["EXTRA"] = "value"
		}},
		{"container.secrets", 16, func(count int) string {
			return appendTables("container.secrets", count, func(i int) string {
				return fmt.Sprintf("name = 'TOKEN_%d'\nsecret = 'lp-app-test'\nkey = 'token'", i)
			})
		}, func(d *schema.DefinitionV1) {
			d.Container.Secrets = append(d.Container.Secrets, d.Container.Secrets[0])
		}},
		{"container.command", 64, args("command"), func(d *schema.DefinitionV1) {
			*d.Container.Command = append(*d.Container.Command, "literal")
		}},
		{"container.entrypoint", 64, args("entrypoint"), func(d *schema.DefinitionV1) {
			*d.Container.Entrypoint = append(*d.Container.Entrypoint, "literal")
		}},
		{"filesystem.scratch", 16, func(count int) string {
			return appendTables("filesystem.scratch", count-1, func(i int) string {
				return fmt.Sprintf("path = '/scratch-%d'\nsize = '1MiB'", i)
			})
		}, func(d *schema.DefinitionV1) {
			d.Filesystem.Scratch = append(d.Filesystem.Scratch, d.Filesystem.Scratch[0])
		}},
	} {
		t.Run(tc.path, func(t *testing.T) {
			d := parse(t, tc.source(tc.limit))
			b, err := schema.CanonicalBytes(d)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := schema.DecodeCanonical(b); err != nil {
				t.Fatal(err)
			}

			want := schema.FieldError{
				Path: tc.path, Code: "invalid_field",
				Message: fmt.Sprintf("length %d exceeds max %d", tc.limit+1, tc.limit),
			}
			_, err = schema.ParseTOML([]byte(tc.source(tc.limit + 1)))
			requireDefinitionField(t, err, want)

			tc.add(&d)
			requireDefinitionField(t, schema.Validate(d), want)
			want.Message = fmt.Sprintf("length exceeds max %d", tc.limit)
			checkCanonicalLimit(t, d, want)
			if tc.path == "apps" {
				tc.add(&d)
				checkCanonicalLimit(t, d, want)
			}
		})
	}
}

func checkCanonicalLimit(t *testing.T, definition schema.DefinitionV1, want schema.FieldError) {
	t.Helper()
	wire, err := json.Marshal(definition)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := schema.DecodeCanonical(wire)
	requireDefinitionField(t, err, want)
	if !reflect.DeepEqual(decoded, schema.DefinitionV1{}) {
		t.Fatal("oversized canonical input reached typed decoding")
	}
}

func TestCanonicalMalformedCollectionAtLimit(t *testing.T) {
	args := strings.Join(slices.Repeat([]string{`"literal"`}, 64), ",")
	env := make([]string, 64)
	for i := range env {
		env[i] = fmt.Sprintf(`"KEY_%d":"value"`, i)
	}
	for _, wire := range []string{
		`{"container":{"command":[` + args + ",",
		`{"container":{"environment":{` + strings.Join(env, ",") + ",",
		`{"container":{"environment":{` + strings.Join(env, ",") + `,"KEY_0":"duplicate"}}}`,
	} {
		_, err := schema.DecodeCanonical([]byte(wire))
		requireDefinitionField(t, err, schema.FieldError{
			Path: "$", Code: "invalid_field",
			Message: "Invalid normalized JSON: duplicate, unknown, or wrongly typed field.",
		})
	}
}

func requireDefinitionField(t *testing.T, err error, want schema.FieldError) {
	t.Helper()
	var fields *schema.ValidationError
	if !errors.As(err, &fields) || !slices.Contains(fields.Fields, want) {
		t.Fatalf("expected field error %+v, got %+v", want, fields)
	}
}

func TestAppPathOverlapDiagnostics(t *testing.T) {
	base := parse(t, fixture(t))
	for _, tc := range []struct {
		name  string
		paths []string
		want  []schema.FieldError
	}{
		{"siblings", []string{"/media-tools", "/media", "/media2"}, nil},
		{"ancestor first", []string{"/media", "/media-tools", "/media/clip"}, []schema.FieldError{
			{Path: "apps[2].path", Code: "invalid_field", Message: "App prefixes cannot overlap."},
		}},
		{"descendants first", []string{"/media/clip", "/media/image", "/media", "/media"}, []schema.FieldError{
			{Path: "apps[2].path", Code: "invalid_field", Message: "App prefixes cannot overlap."},
			{Path: "apps[2].path", Code: "invalid_field", Message: "App prefixes cannot overlap."},
			{Path: "apps[3].path", Code: "invalid_field", Message: "Use a unique canonical backend prefix."},
			{Path: "apps[3].path", Code: "invalid_field", Message: "App prefixes cannot overlap."},
			{Path: "apps[3].path", Code: "invalid_field", Message: "App prefixes cannot overlap."},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := base
			d.Apps = make([]schema.App, len(tc.paths))
			for i, path := range tc.paths {
				d.Apps[i] = schema.App{Name: fmt.Sprintf("app-%d", i), Path: path, Capacity: 1, Price: d.Price}
			}
			var fields *schema.ValidationError
			err := schema.Validate(d)
			if tc.want == nil {
				if err != nil {
					t.Fatal(err)
				}
				for i, app := range d.Apps {
					if app.Path != tc.paths[i] {
						t.Fatal("validation changed app order")
					}
				}
			} else if !errors.As(err, &fields) || !slices.Equal(fields.Fields, tc.want) {
				t.Fatalf("expected %+v, got %+v", tc.want, fields)
			}
		})
	}
}

func BenchmarkDefinitionValidation(b *testing.B) {
	for _, paths := range []struct{ name, prefix string }{
		{"short", "/applications/"},
		{"long", "/applications/" + strings.Repeat("x", 90) + "/"},
	} {
		b.Run(paths.name, func(b *testing.B) {
			benchmarkDefinitionPaths(b, paths.prefix)
		})
	}
}

func benchmarkDefinitionPaths(b *testing.B, prefix string) {
	b.Helper()
	for _, count := range []int{16, 256, 1024} {
		d := parse(b, fixture(b))
		d.Apps = make([]schema.App, count)
		for i := range d.Apps {
			name := fmt.Sprintf("app-%04d", i)
			d.Apps[i] = schema.App{
				Name: name, Path: prefix + name + "/backend",
				Capacity: 1, Price: d.Price,
			}
		}
		canonical, err := schema.CanonicalBytes(d)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(fmt.Sprintf("validate/%d", count), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if err := schema.Validate(d); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(fmt.Sprintf("decode/%d", count), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := schema.DecodeCanonical(canonical); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
