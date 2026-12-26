# Trainer input. Copy to hosts.yaml and replace the example guest IPs.
format: ok-byoh-quickstart/v1
cluster: first-byoh
ssh_user: ubuntu
management:
  guest_ip: 192.0.2.10
  # ssh_endpoint: management-vpn.example.test
control_plane:
  guest_ip: 192.0.2.11
  # ssh_endpoint: control-plane-vpn.example.test
worker:
  guest_ip: 192.0.2.12
  # ssh_endpoint: worker-vpn.example.test
