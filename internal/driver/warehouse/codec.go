package warehouse

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"
)

// A value crosses the session with its type, because a result's native types
// (uint64, time.Time, []string, a nullable) are what callers assert on, and JSON
// alone would hand back float64 and string.
//
// The type is a short descriptor: a scalar name, "time", "[]" + element, or "*" +
// element. A column of any other type is refused by name, never degraded.

var scalars = map[string]reflect.Type{
	"bool": reflect.TypeOf(false), "string": reflect.TypeOf(""),
	"int8": reflect.TypeOf(int8(0)), "int16": reflect.TypeOf(int16(0)), "int32": reflect.TypeOf(int32(0)), "int64": reflect.TypeOf(int64(0)), "int": reflect.TypeOf(0),
	"uint8": reflect.TypeOf(uint8(0)), "uint16": reflect.TypeOf(uint16(0)), "uint32": reflect.TypeOf(uint32(0)), "uint64": reflect.TypeOf(uint64(0)), "uint": reflect.TypeOf(uint(0)),
	"float32": reflect.TypeOf(float32(0)), "float64": reflect.TypeOf(float64(0)),
	"time": reflect.TypeOf(time.Time{}),
}

// maxDepth bounds a descriptor's nesting.
const maxDepth = 4

// describe names t, or says it has no name here.
func describe(t reflect.Type) (string, error) { return describeAt(t, 0) }

func describeAt(t reflect.Type, depth int) (string, error) {
	if depth > maxDepth {
		return "", errors.New("warehouse: a type nested too deep")
	}
	for name, s := range scalars {
		if t == s {
			return name, nil
		}
	}
	switch t.Kind() {
	case reflect.Slice:
		e, err := describeAt(t.Elem(), depth+1)
		return "[]" + e, err
	case reflect.Pointer:
		e, err := describeAt(t.Elem(), depth+1)
		return "*" + e, err
	}
	return "", fmt.Errorf("warehouse: no wire form for a %s column", t)
}

// typeOf is the Go type a descriptor names.
func typeOf(d string) (reflect.Type, error) { return typeAt(d, 0) }

func typeAt(d string, depth int) (reflect.Type, error) {
	if depth > maxDepth {
		return nil, errors.New("warehouse: a type nested too deep")
	}
	switch {
	case strings.HasPrefix(d, "[]"):
		e, err := typeAt(d[2:], depth+1)
		if err != nil {
			return nil, err
		}
		return reflect.SliceOf(e), nil
	case strings.HasPrefix(d, "*"):
		e, err := typeAt(d[1:], depth+1)
		if err != nil {
			return nil, err
		}
		return reflect.PointerTo(e), nil
	}
	if t, ok := scalars[d]; ok {
		return t, nil
	}
	return nil, fmt.Errorf("warehouse: unknown type %q", d)
}

// Val is one value with its type; a nil is the empty type.
type Val struct {
	T string          `json:"t,omitempty"`
	V json.RawMessage `json:"v,omitempty"`
}

func encode(v any) (Val, error) {
	if v == nil {
		return Val{}, nil
	}
	rv := reflect.ValueOf(v)
	d, err := describe(rv.Type())
	if err != nil {
		return Val{}, err
	}
	b, err := json.Marshal(v)
	return Val{T: d, V: b}, err
}

func decode(v Val) (any, error) {
	if v.T == "" {
		return nil, nil
	}
	t, err := typeOf(v.T)
	if err != nil {
		return nil, err
	}
	p := reflect.New(t)
	if err := json.Unmarshal(v.V, p.Interface()); err != nil {
		return nil, err
	}
	return p.Elem().Interface(), nil
}

func encodeAll(vs []any) ([]Val, error) {
	out := make([]Val, len(vs))
	for i, v := range vs {
		var err error
		if out[i], err = encode(v); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func decodeAll(vs []Val) ([]any, error) {
	out := make([]any, len(vs))
	for i, v := range vs {
		var err error
		if out[i], err = decode(v); err != nil {
			return nil, err
		}
	}
	return out, nil
}
