//go:build !linux

package installerrelease

import "fmt"

func DevelopmentSession(string, ...string) (string, error) {
	return "", fmt.Errorf("development execution needs a dedicated non-root Linux lab runner")
}
