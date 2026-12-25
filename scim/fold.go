package scim

import (
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// Fold returns the form of a string that compares without case: Fold(a) and
// Fold(b) are the same exactly when strings.EqualFold(a, b), which is how
// the gateway compares every attribute that is not case-exact. For most
// text that is lower case.
//
// A store that keeps the folded form of such an attribute beside it, in a
// column of its own with an index, finds exactly what the gateway would
// find. The lower function of a database does not: it leaves out letters
// that are not ASCII, or changes them by the rules of one language.
//
// A store that leaves comparing to such a database, or to a directory, is
// right for the letters that have an upper and a lower case, if the database
// knows more than ASCII. It differs for the few with a third form, such as
// the long s, which Fold takes for an s. The test kit does not ask for those.
//
// The result follows the Unicode version of the Go release: a letter that a
// new version gives a second case may fold in another way. That has been
// letters of rare scripts, and a store that has them writes the column anew.
func Fold(s string) string {
	for i := range len(s) {
		if s[i] >= utf8.RuneSelf {
			return fold(s)
		}
	}
	return strings.ToLower(s)
}

func fold(s string) string {
	low, high := lowFolded(), highFolded()
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < foldedEnd {
			r = low[r]
		} else if other, has := high[r]; has {
			r = other
		}
		b.WriteRune(r)
	}
	return b.String()
}

// The forms are looked up once and kept: a client chooses how long a text
// is, and the tables of package unicode take many times as long. The low
// ones, from Latin to Georgian, are what most texts with case are made of.
// Of the others only those that change are kept.
var (
	lowFolded = sync.OnceValue(func() *[foldedEnd]rune {
		var table [foldedEnd]rune
		for r := range table {
			table[r] = foldRune(rune(r))
		}
		return &table
	})
	highFolded = sync.OnceValue(func() map[rune]rune {
		table := map[rune]rune{}
		for r := rune(foldedEnd); r < 0x20000; r++ { // what follows is Chinese, Japanese and Korean, without case
			if unicode.SimpleFold(r) == r {
				continue
			}
			if folded := foldRune(r); folded != r {
				table[r] = folded
			}
		}
		return table
	})
)

const foldedEnd = 0x2000

// foldRune returns one character for all that are equal without case: the
// lower case of the smallest, when that is one of them
func foldRune(r rune) rune {
	smallest := r
	for { // SimpleFold goes round the equal characters in ascending order
		next := unicode.SimpleFold(smallest)
		if next <= smallest {
			smallest = next
			break
		}
		smallest = next
	}
	lower := unicode.ToLower(smallest)
	for r := unicode.SimpleFold(smallest); r != smallest; r = unicode.SimpleFold(r) {
		if r == lower {
			return lower
		}
	}
	return smallest
}
