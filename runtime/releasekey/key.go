// Package releasekey provides the pinned public identity used for fork releases.
package releasekey

import _ "embed"

//go:embed release.pub
var PublicKey string
