// Package words is narc's English: counts with the right noun form, so the
// output reads "1 neighbour" and "6 neighbours" rather than "1 neighbour(s)".
package words

import "strconv"

// Count returns "n noun", pluralised for n != 1. The plural is noun+"s"
// unless an irregular form is given: Count(n, "address", "addresses").
func Count(n int, noun string, pluralForm ...string) string {
	return strconv.Itoa(n) + " " + Noun(n, noun, pluralForm...)
}

// Noun returns the noun alone, in the form that agrees with n.
func Noun(n int, noun string, pluralForm ...string) string {
	if n == 1 {
		return noun
	}
	if len(pluralForm) > 0 {
		return pluralForm[0]
	}
	return noun + "s"
}
