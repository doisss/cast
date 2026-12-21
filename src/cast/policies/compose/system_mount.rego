# METADATA
# title: Подключён системный каталог хоста
# custom:
#   id: CAST-CMP-014
#   severity: HIGH
#   recommended_action: "Ограничьте доступ к каталогам хоста."
package cast.compose.system_mount

import rego.v1

mount_source(v) := split(v, ":")[0] if { is_string(v); contains(v, ":") }
mount_source(v) := v.source if { v.type == "bind" }

deny contains msg if {
    some name, svc in input.services
    some volume in svc.volumes
    trim_right(mount_source(volume), "/") in {"/etc", "/proc", "/sys", "/dev", "/root", "/home", "/var/lib/docker", "/run", "/var/run", "/boot"}
    msg := sprintf("Сервис %s", [name])
}
