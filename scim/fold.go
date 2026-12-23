package scim

import (
	"strings"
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
			return strings.Map(foldRune, s)
		}
	}
	return strings.ToLower(s)
}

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
