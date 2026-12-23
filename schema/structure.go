package schema

import (
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// The decoders use the same field names and collection limits as DefinitionV1.
var definitionShape = shapeFor(reflect.TypeFor[DefinitionV1](), "")

type valueShape struct {
	name      string
	omitEmpty bool
	kind      reflect.Kind
	nullable  bool
	maxItems  int
	fields    []valueShape
	byName    map[string]int
	element   *valueShape
}

func shapeFor(t reflect.Type, maxTag string) valueShape {
	shape := valueShape{nullable: t.Kind() == reflect.Pointer, maxItems: -1}
	if shape.nullable {
		t = t.Elem()
	}
	shape.kind = t.Kind()
	switch shape.kind {
	case reflect.Struct:
		shape.byName = make(map[string]int, t.NumField())
		shape.fields = make([]valueShape, t.NumField())
		for i := range t.NumField() {
			field := t.Field(i)
			name, options, _ := strings.Cut(field.Tag.Get("json"), ",")
			shape.byName[name] = i
			value := shapeFor(field.Type, field.Tag.Get("max"))
			value.name = name
			value.omitEmpty = slices.Contains(strings.Split(options, ","), "omitempty")
			shape.fields[i] = value
		}
	case reflect.Map, reflect.Slice:
		if maxTag != "" {
			var err error
			shape.maxItems, err = strconv.Atoi(maxTag)
			if err != nil {
				panic(err)
			}
		}
		element := shapeFor(t.Elem(), "")
		shape.element = &element
	}
	return shape
}

func (s *valueShape) checkSize(size int, path string, e *ValidationError) bool {
	if s.exceedsSize(size) {
		e.add(path, fmt.Sprintf("length %d exceeds max %d", size, s.maxItems))
		return false
	}
	return true
}

func (s *valueShape) exceedsSize(size int) bool {
	return s.maxItems >= 0 && size > s.maxItems
}
