package number_test

import (
	"encoding/json"
	"math"
	"testing"

	"github.com/marcelom97/scimgateway/v2/internal/number"
)

func TestParse(t *testing.T) {
	for text, want := range map[string]any{
		"5": int64(5), "-0": int64(0), "5.0": int64(5), "5e3": int64(5000), "0.5": 0.5, "-1.5": -1.5,
		"9007199254740993": int64(9007199254740993), "9007199254740993.0": int64(9007199254740993), "-9007199254740993.00": int64(-9007199254740993),
		"9223372036854775807": int64(math.MaxInt64), "9223372036854775807.0": int64(math.MaxInt64), "9223372036854775808": float64(1 << 63), "1e400": math.Inf(1), "-1e400": math.Inf(-1),
		// An integer, however it is written, is not rounded on the way
		"9007199254740993e0": int64(9007199254740993), "9.007199254740993E+15": int64(9007199254740993), "90071992547409930e-1": int64(9007199254740993), "-12.50e1": int64(-125),
		"0e999999999999": int64(0), "1e18": int64(1e18), "1e-3": 0.001, "15e-1": 1.5,
		// One that does not fit is no int64
		"-9223372036854775808": int64(math.MinInt64), "-9223372036854775809": -float64(1 << 63), "1e19": 1e19,
	} {
		if got, ok := number.Parse(text); !ok || got != want {
			t.Errorf("%s: %T %v, want %T %v", text, got, got, want, want)
		}
	}
	for _, text := range []string{"", ".", "-", "1.0.0", "x", "0x10", "1_000", "Inf", "NaN"} {
		if got, ok := number.Parse(text); ok {
			t.Errorf("%q is a number: %v", text, got)
		}
	}
}

// One order for every number, whatever Go type a store holds it in: sorting
// needs that a < b and b < c make a < c
func TestCompareIsOneOrder(t *testing.T) {
	groups := [][]any{ // ascending; those in one group are equal
		{json.Number("-1e400")}, {int64(math.MinInt64), -float64(1 << 63)}, {-1.5}, {int64(-1), json.Number("-1.0")}, {int64(0), 0.0, json.Number("0")}, {0.5}, {int64(1)}, {1.5, json.Number("1.5")},
		{int64(1<<53 - 1)}, {int64(1 << 53), float64(1 << 53)}, {int64(1<<53 + 1), json.Number("9007199254740993.0")}, {int64(1<<53 + 2), float64(1<<53 + 2)},
		{int64(math.MaxInt64)}, {float64(1 << 63), json.Number("9223372036854775808")}, {json.Number("1E400")},
	}
	for i, x := range groups {
		for j, y := range groups {
			for _, a := range x {
				for _, b := range y {
					want := 0
					if i < j {
						want = -1
					} else if i > j {
						want = 1
					}
					if got, ok := number.Compare(a, b); !ok || got != want {
						t.Errorf("%T %v with %T %v: %d, want %d", a, a, b, b, got, want)
					}
				}
			}
		}
	}
	for _, none := range []any{nil, "5", true, json.Number("x")} {
		if _, ok := number.Compare(int64(5), none); ok {
			t.Errorf("%T %v is a number", none, none)
		}
	}
}
