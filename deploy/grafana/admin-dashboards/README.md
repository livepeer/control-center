Grafana provisions every `*.json` dashboard in this directory into the
read-only **Administrators** folder. Change dashboards here, not in the Grafana
UI. They show Control Center's own components (the API, the secrets host),
whose series carry no orchestrator address, so members see no data in them.
Provisioning does not restrict the folder; see "Administrators folder" in
`deploy/README.md` for hiding it from members.
