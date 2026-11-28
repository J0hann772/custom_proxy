package assets

import _ "embed"

//go:embed app_catalog.json
var AppCatalogJSON []byte

//go:embed ai_packs.json
var AIPacksJSON []byte
