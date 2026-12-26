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
// that fits, also written as 5.0 or 5e0, and else the nearest float64, or the
// one beside it when it has more than 19 digits. A number too large for that is
// an infinity.
func Parse(text string) (any, bool) {
	if strings.Trim(text, "+-.eE0123456789") != "" { // ParseFloat also reads "NaN" and "0x10"
		return nil, false
	}
	if i, err := strconv.ParseInt(text, 10, 64); err == nil {
		return i, true
	}
	f, ok := float(text)
	if !ok {
		return nil, false
	}
	if i, ok := integer(text); ok {
		return i, true
	}
	return f, true
}

// float is strconv.ParseFloat in a time that a client cannot choose: that
// takes a hundred times as long for some numbers with many digits, and a filter
// compares a stored one again and again. Digits after the 19th are cut off,
// which keeps the order of all numbers.
func float(text string) (float64, bool) {
	const digits, smallest = 19, -307 // of what ParseFloat reads fast: 0.1e-306 and up
	mantissa, power, exponential := strings.Cut(strings.ToLower(text), "e")
	sign := ""
	if mantissa != "" && (mantissa[0] == '-' || mantissa[0] == '+') {
		sign, mantissa = mantissa[:1], mantissa[1:]
	}
	whole, fraction, _ := strings.Cut(mantissa, ".")
	all := whole + fraction
	significant := strings.TrimLeft(all, "0")
	exponent, err := strconv.Atoi(power)
	exponent += len(whole) - (len(all) - len(significant)) // of 0.significant
	if exponential && err != nil || strings.Trim(significant, "0123456789") != "" ||
		len(significant) <= digits && exponent > smallest || significant == "" || exponent < -400 || exponent > 400 {
		f, err := strconv.ParseFloat(text, 64)
		return f, err == nil || errors.Is(err, strconv.ErrRange)
	}
	scale := 1.0
	if exponent <= smallest {
		exponent, scale = exponent+100, 1e-100
	}
	f, err := strconv.ParseFloat(sign+"0."+significant[:min(len(significant), digits)]+"e"+strconv.Itoa(exponent), 64)
	return f * scale, err == nil || errors.Is(err, strconv.ErrRange)
}

// integer reads a number with a fraction or an exponent by its digits, and
// not through a float, which rounds
func integer(text string) (int64, bool) {
	text, power, exponential := strings.Cut(strings.ToLower(text), "e")
	whole, fraction, _ := strings.Cut(text, ".")
	fraction = strings.TrimRight(fraction, "0")
	digits, exponent := whole+fraction, -len(fraction)
	if strings.Trim(digits, "+-0") == "" {
		return 0, true
	}
	if exponential {
		n, err := strconv.Atoi(power)
		if err != nil || n > 1e6 || n < -1e6 { // no text within the limits has digits for it
			return 0, false
		}
		exponent += n
	}
	for ; exponent < 0 && strings.HasSuffix(digits, "0"); exponent++ {
		digits = digits[:len(digits)-1]
	}
	if exponent < 0 || exponent > 18 {
		return 0, false
	}
	i, err := strconv.ParseInt(digits+strings.Repeat("0", exponent), 10, 64)
	return i, err == nil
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
