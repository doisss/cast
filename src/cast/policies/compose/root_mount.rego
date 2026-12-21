# METADATA
# title: Подключена корневая файловая система хоста
# custom:
#   id: CAST-CMP-013
#   severity: CRITICAL
#   recommended_action: "Монтируйте только нужный каталог."
package cast.compose.root_mount

import rego.v1

mount_source(v) := split(v, ":")[0] if { is_string(v); contains(v, ":") }
mount_source(v) := v.source if { v.type == "bind" }

deny contains msg if {
    some name, svc in input.services
    some volume in svc.volumes
    mount_source(volume) == "/"
    msg := sprintf("Сервис %s", [name])
}
