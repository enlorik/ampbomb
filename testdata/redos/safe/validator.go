package validator

import "regexp"

var tokenPattern = regexp.MustCompile(`^a{1,50}$`)

func IsValidToken(value string) bool {
	return tokenPattern.MatchString(value)
}
