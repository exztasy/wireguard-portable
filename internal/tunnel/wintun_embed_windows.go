//go:build windows && embed_wintun

package tunnel

import _ "embed"

//go:embed wintun_embed/wintun.dll
var embeddedWintunDLL []byte
