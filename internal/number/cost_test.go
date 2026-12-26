package number_test

import (
	"math"
	"math/rand/v2"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/marcelom97/scimgateway/v2/internal/number"
)

// A filter can compare one stored number a hundred times, and a client chooses
// both. strconv takes a hundred times as long for some numbers as for others.
func TestEveryNumberIsReadFast(t *testing.T) {
	cost := func(text string) time.Duration {
		least := time.Hour
		for range 7 {
			start := time.Now()
			for range 300 {
				number.Parse(text)
			}
			least = min(least, time.Since(start))
		}
		return least
	}
	ordinary := cost("1234567.890123e-7")
	for name, text := range map[string]string{
		"below the normal range": "5e-324", "long and below it": "2.4703282292062327208299656143803211803451845589e-324",
		"between two floats": strconv.FormatFloat(math.Pow(2, 200)+math.Pow(2, 148), 'f', -1, 64) + ".5",
		"half of a last bit": between(40) + "1", "too small": "1e-400", "too large": "9e400",
	} {
		if c := cost(text); c > 12*ordinary {
			t.Errorf("%s: %.0f times as long as an ordinary number", name, float64(c)/float64(ordinary))
		}
	}
}

// between returns 1 + 2^-53, which lies between two floats, with more digits
func between(zeros int) string {
	return "1.00000000000000011102230246251565404236316680908203125" + strings.Repeat("0", zeros)
}

func TestLongAndTinyNumbers(t *testing.T) {
	parse := func(text string) float64 {
		n, ok := number.Parse(text)
		if !ok {
			t.Fatalf("%.60s is no number", text)
		}
		if i, isInt := n.(int64); isInt {
			return float64(i)
		}
		return n.(float64)
	}
	r := rand.New(rand.NewPCG(1, 2))
	for range 20_000 {
		digits := ""
		for range 1 + r.IntN(40) {
			digits += string(rune('0' + r.IntN(10)))
		}
		sign := []string{"", "-"}[r.IntN(2)]
		text := sign + "3." + digits + "e" + strconv.Itoa(r.IntN(660)-340)
		want, _ := strconv.ParseFloat(text, 64)
		got := parse(text)
		if got != want && got != math.Nextafter(want, math.Inf(1)) && got != math.Nextafter(want, math.Inf(-1)) {
			t.Fatalf("%s: %g, want %g", text, got, want)
		}
		if len(digits) < 19 && math.Abs(want) > 1e-300 && got != want {
			t.Fatalf("%s: %g, want exactly %g", text, got, want)
		}
		if more := parse(strings.Replace(text, "e", "000e", 1)); more != got {
			t.Fatalf("%s is another number with zeros behind it: %g", text, more)
		}
	}
	for _, text := range []string{"1-2", "1e", "e5", ".", "-", "", "1.2.3", "--1", "1e5e5", strings.Repeat("1", 30) + "-1", strings.Repeat("1", 30) + "e"} {
		if n, ok := number.Parse(text); ok {
			t.Errorf("%q is the number %v", text, n)
		}
	}
}
