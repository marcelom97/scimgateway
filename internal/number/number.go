// Package number reads and compares JSON numbers. An integer stays an
// integer: as floats, 9007199254740992 and 9007199254740993 are one number.
package number

import (
	"cmp"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
)

// Parse returns the number a text stands for: an int64 when it is an integer
// that fits, also written as 5.0 or 5e0, and else a float64. A number too
// large for that is an infinity.
func Parse(text string) (any, bool) {
	if strings.Trim(text, "+-.eE0123456789") != "" { // ParseFloat also reads "NaN" and "0x10"
		return nil, false
	}
	whole, fraction, _ := strings.Cut(text, ".")
	if strings.Trim(fraction, "0") == "" {
		if i, err := strconv.ParseInt(whole, 10, 64); err == nil {
			return i, true
		}
	}
	f, err := strconv.ParseFloat(text, 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return nil, false
	}
	if inInt64(f) && f == math.Trunc(f) {
		return int64(f), true
	}
	return f, true
}

// Compare orders two numbers, each an int64, a float64 or a json.Number. It
// is false when one of them is none.
func Compare(a, b any) (int, bool) {
	x, okX := value(a)
	y, okY := value(b)
	if !okX || !okY {
		return 0, false
	}
	switch x := x.(type) {
	case int64:
		switch y := y.(type) {
		case int64:
			return cmp.Compare(x, y), true
		case float64:
			return withFloat(x, y), true
		}
	case float64:
		switch y := y.(type) {
		case int64:
			return -withFloat(y, x), true
		case float64:
			return cmp.Compare(x, y), true
		}
	}
	return 0, false
}

func value(v any) (any, bool) {
	switch x := v.(type) {
	case int64, float64:
		return x, true
	case json.Number:
		return Parse(x.String())
	}
	return nil, false
}

// withFloat compares without rounding the integer to a float
func withFloat(i int64, f float64) int {
	if !inInt64(f) {
		return cmp.Compare(0, f) // f is beyond every int64, on one side or the other
	}
	whole := math.Trunc(f)
	return cmp.Or(cmp.Compare(i, int64(whole)), cmp.Compare(whole, f))
}

func inInt64(f float64) bool { return -1<<63 <= f && f < 1<<63 }
