# Copy to hosts.yaml. Replace these examples with your own addresses and audit pin.
format: ok-byoh-quickstart/v1
cluster: first-byoh
ssh_user: ubuntu
collector:
  ssh_host: audit.example.test
  fingerprint: "SHA256:<verified ED25519 fingerprint>"
  path: /srv/okx-audit
management:
  guest_ip: 192.0.2.10
  # ssh_endpoint: management-vpn.example.test
api_ip: 10.40.0.30
control_plane:
  - guest_ip: 192.0.2.11
  - guest_ip: 192.0.2.12
  - guest_ip: 192.0.2.13
worker:
  guest_ip: 192.0.2.14
