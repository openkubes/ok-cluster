# Copy to hosts.yaml. Replace these examples with your own addresses and keep host-local audit by default.
format: ok-byoh-quickstart/v1
cluster: first-byoh
ssh_user: ubuntu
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
# Optional: enable the No-Replacement Guard for this cluster (default none). Choose before make generate.
# protection: guard
