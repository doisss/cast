# METADATA
# title: Подключён сокет Docker
# custom:
#   id: CAST-CMP-002
#   severity: CRITICAL
#   recommended_action: "Уберите подключение Docker-сокета из volumes."
package cast.compose.docker_socket

import rego.v1

mount_source(v) := split(v, ":")[0] if { is_string(v); contains(v, ":") }
mount_source(v) := v.source if { v.type == "bind" }

deny contains msg if {
    some name, svc in input.services
    some volume in svc.volumes
    source := mount_source(volume)
    endswith(source, "/docker.sock")
    msg := sprintf("Сервис %s", [name])
}
