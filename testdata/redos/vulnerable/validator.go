package validator

import "regexp"

var tokenPattern = regexp.MustCompile(`(a+)+$`)

func IsValidToken(value string) bool {
	return tokenPattern.MatchString(value)
}
