package edge

import "time"

// SetRefetchFloor changes the least time between two fetches of one JWKS and returns
// what restores it. A test needs a floor it can cross; production keeps ten seconds.
func SetRefetchFloor(d time.Duration) (restore func()) {
	old := refetchFloor
	refetchFloor = d
	return func() { refetchFloor = old }
}
